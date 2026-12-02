"""Build cdecl fixtures for bounded secure CRT string operations."""

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe


HELPERS = ('SetLastError', 'GetLastError', 'VirtualAlloc', 'WriteProcessMemory')
ARENA = 0x16000000
PAGE = 0x1000
FILL = b'\xa5' * 16


def controls():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export in ('strncpy_s', 'strncat_s'):
            for profile in ('ordinary', 'capacity', 'inaccessible', 'bounded_read'):
                yield f'{arch}-{export}-{profile}', dict(
                    module='msvcrt', export=export, architecture=arch, width=width, profile=profile,
                )


def program(case, template):
    probe = Probe(case, template, helpers=HELPERS)
    append = case['export'] == 'strncat_s'
    initial = (b'A\0' + FILL)[:16] if append else FILL
    prefix = b'A' if append else b''
    marker = (1 << (case['width'] * 8)) - 1
    calls = []

    def check(args, status, destination, memory):
        probe.call(0, [POISON])
        probe.call(len(HELPERS), args, cdecl=True)
        probe.expect(status)
        probe.call(1, [])
        probe.expect(POISON)
        if memory is not None:
            for offset in range(0, 16, 4):
                value = int.from_bytes(memory[offset:offset + 4], 'little')
                read_dword(probe, destination + offset, value)
        calls.append(dict(arguments=args, result=status, destination=destination,
                          memory=None if memory is None else memory.hex()))

    def run(value, count, status, expected, *, capacity=8, starting=initial):
        destination = probe.blob(starting)
        source = probe.blob(value) if isinstance(value, bytes) else value
        check([destination, capacity, source, count], status, destination, expected)

    def filled(fragment):
        return (prefix + fragment + b'\0' + FILL)[:16]

    if case['profile'] == 'ordinary':
        run(b'XY\0', 6, 0, filled(b'XY'))
        run(b'XYZ\0', 2, 0, filled(b'XY'))
        run(b'XYZ\0', 0, 0, filled(b''))
        run(b'\xe9\0', 1, 0, filled(b'\xe9'))
    elif case['profile'] == 'capacity':
        run(b'XYZ\0', 3, 34, b'\0' + initial[1:], capacity=len(prefix) + 2)
        run(b'XYZ\0', marker, 80, filled(b'XY'), capacity=len(prefix) + 3)
        run(b'XY\0', marker, 0, filled(b'XY'), capacity=len(prefix) + 3)
        if case['width'] == 8:
            run(b'XYZ\0', 0xffffffff, 34, b'\0' + initial[1:], capacity=len(prefix) + 2)
        if append:
            run(b'X\0', 1, 22, FILL, capacity=8, starting=FILL)
    elif case['profile'] == 'inaccessible':
        run(0, 2, 22, initial)
        run(1, 2, 22, initial)
        run(b'X\0', 1, 22, initial, capacity=0)
        check([1, 8, probe.blob(b'X\0'), 1], 22, 1, None)
    else:
        assert case['profile'] == 'bounded_read'
        probe.call(2, [ARENA, PAGE, 0x3000, 4])
        probe.expect(ARENA, pointer=True)
        start = ARENA + PAGE - 1
        value = probe.blob(b'X')
        probe.call(3, [-1, start, value, 1, 0])
        probe.expect(1)
        run(start, 1, 0, filled(b'X'))
        run(start, 0, 0, filled(b''))
        run(start, marker, 22, initial, capacity=len(prefix) + 2)
    return probe.finish(), calls
