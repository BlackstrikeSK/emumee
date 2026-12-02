"""Build benign temporary-path and temporary-name observations."""

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe


DIRECTORY = r'C:\Users\Alex\Downloads'
TEMP = 'C:\\Scratch café\\\\'
FILL = b'\xa5' * 100


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for tag in ('A', 'W'):
            for export, profiles in (('GetTempPath', ('precedence', 'relative')),
                                     ('GetTempFileName', ('provided', 'created', 'denied'))):
                for profile in profiles:
                    yield f'{arch}-{export}{tag}-{profile}', dict(
                        module='kernel32', export=export + tag, architecture=arch, width=width, profile=profile)


def invocation(case):
    tmp = 'relative' if case['profile'] == 'relative' else TEMP
    return {'schema': 1, 'invocation': {'environment': [
        ['tmp', tmp], ['temp', r'C:\Fallback'], ['userprofile', r'C:\Profile'],
    ]}}


def program(case, header):
    export = case['export']
    profile = case['profile']
    tag = export[-1]
    helpers = ('SetLastError', 'GetLastError')
    names = export.startswith('GetTempFileName')
    if names:
        helpers += ('GetFileAttributes' + tag,)
    probe = Probe(case, header, helpers=helpers)
    encoding = 'utf-16le' if tag == 'W' else 'cp1252' if names else 'utf-8'
    entries = []

    def text(value):
        return (value + '\0').encode(encoding)

    def output(value):
        return (text(value) + FILL)[:len(FILL)]

    def check(arguments, result, error, memory=(), slot=len(helpers)):
        probe.call(0, [POISON])
        probe.call(slot, arguments)
        probe.expect(result)
        probe.call(1, [])
        probe.expect(error)
        for address, raw in memory:
            for offset in range(0, len(raw), 4):
                read_dword(probe, address + offset, int.from_bytes(raw[offset:offset+4], 'little'))
        if slot == len(helpers):
            entries.append(dict(arguments=arguments, result=result, last_error=error,
                memory=[(address, raw.hex()) for address, raw in memory]))

    destination = probe.blob(FILL)
    if not names:
        path = TEMP.rstrip('\\') + '\\'
        required = len(text(path)) // (2 if tag == 'W' else 1)
        if profile == 'relative':
            check([100, destination], 0, 87, [(destination, FILL)])
        else:
            check([0, 0], required, POISON)
            check([required - 1, destination], required, POISON, [(destination, FILL)])
            check([required, destination], required - 1, 0, [(destination, output(path))])
            check([required, 0], 0, 87)
            check([required, 1], 0, 998)
    else:
        path = probe.blob(text(DIRECTORY))
        prefix = probe.blob(text('prefix'))
        if profile == 'provided':
            check([path, prefix, 0x12345, destination], 0x2345, 0,
                  [(destination, output(DIRECTORY + r'\pre2345.tmp'))])
            check([destination], 0xffffffff, 2, slot=2)
        elif profile == 'created':
            for unique in (1, 2):
                check([path, prefix, 0, destination], unique, 0,
                      [(destination, output(DIRECTORY + f'\\pre{unique:04x}.tmp'))])
                check([destination], 0x80, 0, slot=2)
        else:
            missing = probe.blob(text(r'C:\nonexistent'))
            check([missing, prefix, 0, destination], 0, 3, [(destination, FILL)])
            check([path, prefix, 0, 1], 0, 998)
            check([path, 1, 0, destination], 0, 998, [(destination, FILL)])
            check([path, prefix, 0, destination], 1, 0,
                  [(destination, output(DIRECTORY + r'\pre0001.tmp'))])
            check([destination], 0x80, 0, slot=2)
    return probe.finish(), entries
