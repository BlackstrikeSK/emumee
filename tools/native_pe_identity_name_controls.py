"""Compile counted persona computer and user name controls."""

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed


SYSINFO = 'api-ms-win-core-sysinfo-l1-1-0'
HOSTNAME = 'PARITY-BOX'
DOMAIN = 'Lab.Example'
USER = 'Élan'
FILL = b'\xa5' * 48


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for suffix in ('A', 'W'):
            for base, modules, profiles in (
                ('GetComputerName', ('kernel32', SYSINFO), ('counts',)),
                ('GetComputerNameEx', ('kernel32', SYSINFO), ('counts', 'domain', 'workgroup')),
                ('GetUserName', ('advapi32',), ('counts',)),
            ):
                for module in modules:
                    for profile in profiles:
                        yield f'{arch}-{module}-{base}{suffix}-{profile}', dict(
                            width=width, architecture=arch, export=base + suffix, module=module, profile=profile)


def persona(case):
    return {'hostname': HOSTNAME, 'domain': 'WORKGROUP' if case['profile'] == 'workgroup' else DOMAIN,
            'user_name': USER, 'clock_utc': '2025-03-04T05:06:07Z'}


def program(case, header):
    export = case['export']
    profile = case['profile']
    wide = export.endswith('W')
    extended = 'Ex' in export
    user = export.startswith('GetUserName')
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    sampled = []
    unit = 2 if wide else 1
    encoding = 'utf-16le' if wide else 'cp1252'
    name = USER if user else HOSTNAME
    short = 234 if extended else 122 if user else 111

    def text(value):
        return (value + '\0').encode(encoding)

    def length(value):
        return len(text(value)) // unit

    def test(output, count, result, error, *, kind=0, data=None, size=None):
        args = [output, count]
        if extended:
            args.insert(0, kind)
        probe.call(0, [POISON])
        probe.call(2, args)
        probe.expect(result)
        probe.call(1, [])
        probe.expect(error)
        memory = []
        if size is not None:
            memory.append((count, packed(size, 4)))
        if data is not None:
            memory.append((output, data))
        for address, raw in memory:
            for offset in range(0, len(raw), 4):
                read_dword(probe, address + offset, int.from_bytes(raw[offset:offset + 4], 'little'))
        sampled.append(dict(arguments=args, result=result, last_error=error,
                            memory=[(address, raw.hex()) for address, raw in memory]))

    def count(value):
        return probe.blob(packed(value, 4))

    def result_bytes(value):
        return (text(value) + FILL)[:len(FILL)]

    if profile == 'counts':
        required = length(name)
        target = probe.blob(FILL)
        test(target, count(required - 1), 0, short, data=FILL, size=required)
        test(target, count(required), 1, 0, data=result_bytes(name), size=required - int(not user))
        test(target, 0, 0, 87, data=result_bytes(name))
        test(target, 1, 0, 998, data=result_bytes(name))
        test(0, count(required), 0, 87, size=required)
        test(1, count(required), 0, 998, size=required)
        if extended:
            test(0, count(0), 0, 234, size=required)
            test(target, count(required), 0, 87, kind=8, size=required)
    else:
        domain = DOMAIN if profile == 'domain' else ''
        fqdn = HOSTNAME + '.' + domain if domain else HOSTNAME
        values = (HOSTNAME, HOSTNAME, domain, fqdn) * 2
        target = probe.blob(FILL)
        contents = bytearray(FILL)
        for kind, value in enumerate(values):
            raw = text(value)
            contents[:len(raw)] = raw
            test(target, count(length(value)), 1, 0, kind=kind, size=length(value) - 1,
                 data=bytes(contents))
    return probe.finish(), sampled
