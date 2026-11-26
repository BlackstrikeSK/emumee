"""Compile contained wide-character controls for the submitted PE route."""
from native_pe_winstrings_guest import HELPERS, Probe, packed
from native_pe_wide_reference import BASE, PAGE, POISON, SIZE

MEMORY_PATH = r'C:\Users\Alex\Downloads\wide-memory.bin'
CDECL_EXPORTS = {'wcschr', 'wcsncmp'}


def fill(probe, pattern):
    """Write the whole arena from the guest itself.

    A 64 KiB non-zero arena is what reaches the frozen 32768-unit bound, and
    no bounded import-table blob can carry it. One string store does.
    """
    if probe.wide:
        probe.code += bytes.fromhex('48bf') + packed(BASE, 8)
    else:
        probe.code += b'\xbf' + packed(BASE, 4)
    probe.code += b'\xb9' + packed(SIZE // 4, 4)
    probe.code += b'\xb8' + packed(pattern, 4)
    probe.code += bytes.fromhex('f3ab')


def program(case, template):
    assert case['protection'] in (0, 1, 3), 'Windows cannot represent write-only pages'
    probe = Probe(case, template)
    old, handle, count = (probe.base + rva for rva in (0x3400, 0x3410, 0x3420))
    probe.call(0, [BASE, SIZE, 0x3000, 4])
    probe.expect(BASE, pointer=True)
    if case['split']:
        probe.call(0, [BASE + SIZE, PAGE, 0x3000, 4])
        probe.expect(BASE + SIZE, pointer=True)
    arena_size = SIZE + (PAGE if case['split'] else 0)
    if case['fill'] is not None:
        fill(probe, case['fill'])
    for patch in case['patches']:
        raw = bytes.fromhex(patch['hex'])
        source = probe.blob(raw)
        # The pseudo handle writes fixture bytes into this guest's own arena.
        probe.call(1, [-1, patch['address'], source, len(raw), 0])
        probe.expect(1)
    if case['protection'] != 3:
        probe.call(2, [BASE, SIZE, 1 if case['protection'] == 0 else 2, old])
        probe.expect(1)
    probe.call(3, [POISON])
    probe.call(len(HELPERS), case['arguments'], cdecl=case['export'] in CDECL_EXPORTS)
    probe.expect(case['result'], pointer=case['pointer_result'])
    probe.call(4, [])
    probe.expect(case['last_error'])
    if case['protection'] != 3:
        probe.call(2, [BASE, SIZE, 4, old])
        probe.expect(1)
    path = probe.blob(MEMORY_PATH.encode('ascii') + b'\0')
    probe.call(5, [path, 0x40000000, 0, 0, 2, 0x80, 0])
    probe.save(handle)
    probe.call(6, [(handle,), BASE, arena_size, count, 0])
    probe.expect(1)
    probe.code += b'\xa1' + packed(count, probe.width)
    probe.expect(arena_size)
    probe.call(7, [(handle,)])
    probe.expect(1)
    return probe.finish()
