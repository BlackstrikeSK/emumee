"""Build cdecl conversion controls for the invariant ASCII CRT profile."""

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe


FILL = b'\xa5' * 16
EXPORTS = ('wcstombs', 'mbstowcs_s')


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export in EXPORTS:
            profiles = ['capacities', 'query', 'denied-input', 'denied-output', 'non-ascii']
            if export == 'mbstowcs_s':
                profiles.extend(('truncate', 'denied-count', 'overlap'))
            for profile in profiles:
                yield f'{arch}-{export}-{profile}', dict(
                    module='msvcrt', export=export, architecture=arch, width=width, profile=profile,
                )


def program(case, header):
    width, export, profile = (case[key] for key in ('width', 'export', 'profile'))
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    marker = (1 << (8 * width)) - 1
    calls = []

    def check(args, result, memory=()):
        probe.call(0, [POISON])
        probe.call(2, args, cdecl=True)
        if result is not None:
            probe.expect(result, pointer=export == 'wcstombs')
            probe.call(1, [])
            probe.expect(POISON)
            for address, raw in memory:
                for offset in range(0, len(raw), 4):
                    read_dword(probe, address + offset, int.from_bytes(raw[offset:offset + 4], 'little'))
        calls.append(dict(arguments=args, result=result, memory=[(address, raw.hex()) for address, raw in memory]))

    def fresh(raw=FILL):
        return probe.blob(raw)

    def counted(value):
        return (value.to_bytes(width, 'little') + FILL)[:16]

    def output(prefix):
        return (prefix + FILL)[:16]

    if export == 'wcstombs':
        source = fresh('abc\0'.encode('utf-16le'))
        if profile == 'capacities':
            for capacity, result, raw in ((8, 3, b'abc\0'), (3, 3, b'abc'), (2, 2, b'ab'), (0, 0, b'')):
                destination = fresh()
                check([destination, source, capacity], result, [(destination, output(raw))])
        elif profile == 'query':
            check([0, source, 0], 3)
            check([0, source, 1], 3)
            check([0, fresh(bytes(2)), 0], 0)
        elif profile == 'denied-input':
            check([fresh(), 1, 2], None)
        elif profile == 'denied-output':
            check([1, source, 8], None)
        else:
            check([fresh(), fresh('é\0'.encode('utf-16le')), 8], None)
    else:
        source = fresh(b'abc\0')

        def convert(capacity, count, result, expected_count, converted):
            count_out, destination = fresh(), fresh()
            raw = converted.encode('utf-16le')
            check([count_out, destination, capacity, source, count], result,
                  [(count_out, counted(expected_count)), (destination, output(raw))])

        if profile == 'capacities':
            convert(4, 12, 0, 4, 'abc\0')
            convert(3, 2, 0, 3, 'ab\0')
            convert(4, 0, 0, 1, '\0')
            convert(3, 12, 34, 0, '\0')
            if width == 8:
                convert(3, 0xffffffff, 34, 0, '\0')
        elif profile == 'query':
            for conversion_source, size in ((source, 4), (fresh(b'\0'), 1)):
                count_out = fresh()
                check([count_out, 0, 0, conversion_source, 0], 0, [(count_out, counted(size))])
            count_out = fresh()
            check([count_out, 0, 1, source, 2], 22, [(count_out, counted(0))])
        elif profile == 'truncate':
            convert(3, marker, 80, 3, 'ab\0')
            convert(4, marker, 0, 4, 'abc\0')
            convert(1, marker, 80, 1, '\0')
        elif profile == 'denied-input':
            check([fresh(), fresh(), 8, 1, 3], None)
        elif profile == 'denied-output':
            check([fresh(), 1, 8, source, 3], None)
        elif profile == 'denied-count':
            check([1, fresh(), 8, source, 3], None)
        elif profile == 'overlap':
            address = fresh()
            check([address, address, 8, source, 3], None)
        else:
            check([fresh(), fresh(), 8, fresh(b'\xe9\0'), 3], None)
    return probe.finish(), calls
