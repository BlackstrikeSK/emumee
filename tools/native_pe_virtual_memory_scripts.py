"""Self-checking kernel32 virtual-memory guests: one script per export and architecture.

Every expected value is what the installed Windows returns; the guests' native twins exit 1 on it.
"""
from native_pe_probe_scripts import NONZERO, ZERO, Buffer, ProbeScript, Rel, Slot
from native_pe_script_guest import POISON

EXPORTS = {
    'VirtualAlloc': dict(argc=4, returns='pointer', parts=2),
    'VirtualAllocEx': dict(argc=5, returns='pointer', parts=2),
    'VirtualAllocExNuma': dict(argc=6, returns='pointer', parts=2),
    'VirtualFree': dict(argc=3),
    'VirtualFreeEx': dict(argc=4),
    'VirtualProtect': dict(argc=4),
    'VirtualProtectEx': dict(argc=5),
    'VirtualQuery': dict(argc=3, returns='pointer'),
}
POINTER_RESULTS = {'VirtualAlloc', 'VirtualAllocEx', 'VirtualAllocExNuma', 'VirtualQuery'}
IMPORTS = tuple(EXPORTS)
COMMIT, RESERVE, DECOMMIT, RELEASE, FREE, PRIVATE, IMAGE = 0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x1000000
TOP_DOWN = 0x100000
NOACCESS, READONLY, READWRITE, EXECUTE, EXECUTE_READ, EXECUTE_READWRITE, GUARD = 1, 2, 4, 0x10, 0x20, 0x40, 0x100
INVALID_ADDRESS, INVALID_PARAMETER, INVALID_HANDLE, NOACCESS_ERROR, BAD_LENGTH = 487, 87, 6, 998, 24
SELF = -1
BOGUS = 0x1234


class Layout:
    def __init__(self, width):
        self.size = 28 if width == 4 else 48
        p = width
        self.base, self.allocation_base, self.allocation_protect = 0, p, 2 * p
        self.region = 12 if width == 4 else 24
        self.state, self.protect, self.kind = self.region + p, self.region + p + 4, self.region + p + 8


def build(case, header):
    s = ProbeScript(case, header, IMPORTS)
    export, width = case['export'], case['width']
    m = Layout(width)
    image = s.guest.base

    def call(api, arguments, **checks):
        s.call(api, arguments, pointer=api in POINTER_RESULTS, **checks)

    def alloc(arguments, **checks):
        """VirtualAlloc through the case's own spelling when the case is an allocation export."""
        if export == 'VirtualAllocEx':
            call('VirtualAllocEx', [SELF, *arguments], **checks)
        elif export == 'VirtualAllocExNuma':
            call('VirtualAllocExNuma', [SELF, *arguments, 0], **checks)
        else:
            call('VirtualAlloc', arguments, **checks)

    def free(arguments, **checks):
        if export == 'VirtualFreeEx':
            call('VirtualFreeEx', [SELF, *arguments], **checks)
        else:
            call('VirtualFree', arguments, **checks)

    def protect(arguments, **checks):
        if export == 'VirtualProtectEx':
            call('VirtualProtectEx', [SELF, *arguments], **checks)
        else:
            call('VirtualProtect', arguments, **checks)

    def query(address, buffer, *, base=None, allocation=None, allocation_protect=None, size=None, state=None,
              protection=None, kind=None):
        call('VirtualQuery', [address, Buffer(buffer), m.size], result=m.size, error=POISON)
        for offset, expected, wide in ((m.base, base, True), (m.allocation_base, allocation, True),
                                       (m.allocation_protect, allocation_protect, False),
                                       (m.region, size, True), (m.state, state, False),
                                       (m.protect, protection, False), (m.kind, kind, False)):
            if expected is not None:
                s.field(buffer, offset, expected, size=width if wide else 4)

    part = case['part']
    if export in ('VirtualAlloc', 'VirtualAllocEx', 'VirtualAllocExNuma') and part == 1:
        alloc([0, 0x20000, RESERVE, READWRITE], result=NONZERO, error=POISON, save=0)
        s.aligned(0, 0xFFFF)
        query(Slot(0), 0, base=Rel(0), allocation=Rel(0), allocation_protect=READWRITE, size=0x20000,
              state=RESERVE, protection=0, kind=PRIVATE)
        s.derive(1, 0, 0x1234)
        alloc([Slot(1), 0x10, COMMIT, READWRITE], result=Rel(0, 0x1000), error=POISON, save=2)
        s.store(2, 0x10, 0x5A5A5A5A)
        s.deref(2, 0x10, 0x5A5A5A5A)
        s.deref(2, 0, 0)
        query(Slot(1), 1, base=Rel(0, 0x1000), allocation=Rel(0), allocation_protect=READWRITE, size=0x1000,
              state=COMMIT, protection=READWRITE, kind=PRIVATE)
        query(Slot(0), 2, base=Rel(0), size=0x1000, state=RESERVE, protection=0)
        alloc([Slot(0), 0x1000, RESERVE, READWRITE], result=ZERO, error=INVALID_ADDRESS)
        alloc([0, 0, COMMIT | RESERVE, READWRITE], result=ZERO, error=INVALID_PARAMETER)
        alloc([0, 0x1000, 0, READWRITE], result=ZERO, error=INVALID_PARAMETER)
        alloc([0, 0x1000, COMMIT | RESERVE, 0], result=ZERO, error=INVALID_PARAMETER)
        alloc([0, 0x1000, COMMIT | RESERVE, READONLY | READWRITE], result=ZERO, error=INVALID_PARAMETER)
        alloc([0, 0x1000, COMMIT | RESERVE, READWRITE | 0x80000000], result=ZERO, error=INVALID_PARAMETER)
        alloc([0, 0xF0000000 if width == 4 else 0xFFFF0000_00000000, RESERVE, READWRITE], result=ZERO,
              error=INVALID_PARAMETER if width == 8 else 8)
    elif export in ('VirtualAlloc', 'VirtualAllocEx', 'VirtualAllocExNuma'):
        alloc([0, 0x20000, RESERVE, READWRITE], result=NONZERO, error=POISON, save=0)
        alloc([0, 0x1000, COMMIT, EXECUTE_READWRITE], result=NONZERO, error=POISON, save=3)
        s.aligned(3, 0xFFFF)
        query(Slot(3), 3, base=Rel(3), allocation=Rel(3), allocation_protect=EXECUTE_READWRITE, size=0x1000,
              state=COMMIT, protection=EXECUTE_READWRITE, kind=PRIVATE)
        s.store(3, 0xFFC, 7)
        s.deref(3, 0xFFC, 7)
        alloc([0, 0x1800, COMMIT | RESERVE | TOP_DOWN, READONLY], result=NONZERO, error=POISON, save=4)
        query(Slot(4), 4, base=Rel(4), size=0x2000, state=COMMIT, protection=READONLY)
        s.derive(5, 0, 0x1F000)
        alloc([Slot(5), 0x2000, COMMIT, READWRITE], result=ZERO, error=INVALID_ADDRESS)
        alloc([Slot(5), 0x1000, COMMIT, READWRITE | GUARD], result=Rel(0, 0x1F000), error=POISON)
        query(Slot(5), 5, base=Rel(0, 0x1F000), size=0x1000, state=COMMIT, protection=READWRITE | GUARD)
        alloc([Slot(0), 0x20000, COMMIT, READONLY], result=Rel(0), error=POISON)
        query(Slot(0), 6, base=Rel(0), size=0x20000, state=COMMIT, protection=READONLY)
        alloc([0, 0x10000, RESERVE, READWRITE], result=NONZERO, error=POISON, save=6)
        call('VirtualFree', [Slot(6), 0, RELEASE], result=1, error=POISON)
        alloc([Slot(6), 0x1000, COMMIT, READWRITE], result=ZERO, error=INVALID_ADDRESS)
        s.derive(7, 6, 0x1234)
        alloc([Slot(7), 0x10, RESERVE, READWRITE], result=Rel(6), error=POISON)
        query(Slot(6), 7, base=Rel(6), allocation=Rel(6), size=0x2000, state=RESERVE, protection=0)
        alloc([0, 0x1000, COMMIT | RESERVE, 8], result=ZERO, error=INVALID_PARAMETER)
        alloc([0, 0x1000, COMMIT | RESERVE, NOACCESS | GUARD], result=ZERO, error=INVALID_PARAMETER)
        alloc([0, 0x1000, COMMIT | RESERVE | 0x80000, READWRITE], result=ZERO, error=INVALID_PARAMETER)
        alloc([0, 0x1000, 0x80000, READWRITE], result=ZERO, error=INVALID_ADDRESS)
        alloc([0, 0x1000, COMMIT | RESERVE, READWRITE | 0x200], result=NONZERO, error=POISON)
        if export == 'VirtualAllocEx':
            call('VirtualAllocEx', [BOGUS, 0, 0x1000, COMMIT, READWRITE], result=ZERO, error=INVALID_HANDLE)
            call('VirtualAllocEx', [0, 0, 0x1000, COMMIT, READWRITE], result=ZERO, error=INVALID_HANDLE)
        if export == 'VirtualAllocExNuma':
            call('VirtualAllocExNuma', [SELF, 0, 0x1000, COMMIT, READWRITE, 0xFFFFFFFF], result=NONZERO,
                 error=POISON)
            call('VirtualAllocExNuma', [SELF, 0, 0x1000, COMMIT, READWRITE, 64], result=ZERO,
                 error=INVALID_PARAMETER)
            call('VirtualAllocExNuma', [SELF, 0, 0x1000, COMMIT, READWRITE, 0x80000000], result=ZERO,
                 error=INVALID_PARAMETER)
            call('VirtualAllocExNuma', [BOGUS, 0, 0x1000, COMMIT, READWRITE, 0], result=ZERO, error=INVALID_HANDLE)
    elif export in ('VirtualFree', 'VirtualFreeEx'):
        call('VirtualAlloc', [0, 0x20000, COMMIT | RESERVE, READWRITE], result=NONZERO, error=POISON, save=0)
        s.derive(1, 0, 0x1000)
        free([Slot(1), 0x1000, DECOMMIT], result=1, error=POISON)
        query(Slot(1), 0, base=Rel(0, 0x1000), allocation=Rel(0), size=0x1000, state=RESERVE, protection=0,
              kind=PRIVATE)
        query(Slot(0), 1, base=Rel(0), size=0x1000, state=COMMIT, protection=READWRITE)
        free([Slot(0), 0x1000, RELEASE], result=ZERO, error=INVALID_PARAMETER)
        free([Slot(1), 0, RELEASE], result=ZERO, error=INVALID_ADDRESS)
        free([Slot(0), 0, DECOMMIT | RELEASE], result=ZERO, error=INVALID_PARAMETER)
        free([Slot(0), 0, 0], result=ZERO, error=INVALID_PARAMETER)
        free([Slot(0), 0, 0x10000], result=ZERO, error=INVALID_PARAMETER)
        free([Slot(1), 0x800, DECOMMIT], result=1, error=POISON)
        s.derive(2, 0, 0x1F800)
        free([Slot(2), 0x1000, DECOMMIT], result=ZERO, error=INVALID_PARAMETER)
        free([Slot(2), 0x800, DECOMMIT], result=1, error=POISON)
        free([Slot(0), 0, DECOMMIT], result=1, error=POISON)
        query(Slot(0), 2, base=Rel(0), allocation=Rel(0), size=0x20000, state=RESERVE, protection=0)
        free([Slot(0), 0, RELEASE], result=1, error=POISON)
        query(Slot(0), 3, base=Rel(0), allocation=0, allocation_protect=0, state=FREE, protection=NOACCESS,
              kind=0)
        free([Slot(0), 0, RELEASE], result=ZERO, error=INVALID_ADDRESS)
        free([Slot(0), 0x1000, DECOMMIT], result=ZERO, error=INVALID_ADDRESS)
        call('VirtualAlloc', [0, 0x10000, RESERVE, READWRITE], result=NONZERO, error=POISON, save=3)
        free([Slot(3), 0x1000, DECOMMIT], result=1, error=POISON)
        free([Slot(3), 0, RELEASE], result=1, error=POISON)
        free([image, 0, RELEASE], result=ZERO, error=INVALID_PARAMETER)
        if export == 'VirtualFreeEx':
            call('VirtualAlloc', [0, 0x1000, COMMIT, READWRITE], result=NONZERO, error=POISON, save=4)
            call('VirtualFreeEx', [BOGUS, Slot(4), 0, RELEASE], result=ZERO, error=INVALID_HANDLE)
            call('VirtualFreeEx', [0, Slot(4), 0, RELEASE], result=ZERO, error=INVALID_HANDLE)
            call('VirtualFreeEx', [SELF, Slot(4), 0, RELEASE], result=1, error=POISON)
    elif export in ('VirtualProtect', 'VirtualProtectEx'):
        call('VirtualAlloc', [0, 0x3000, COMMIT | RESERVE, READWRITE], result=NONZERO, error=POISON, save=0)
        s.fill(0, b'\xee' * 8)
        protect([Slot(0), 0x1000, READONLY, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, READWRITE)
        query(Slot(0), 1, base=Rel(0), allocation_protect=READWRITE, size=0x1000, state=COMMIT,
              protection=READONLY)
        s.derive(1, 0, 0x800)
        protect([Slot(1), 0x1000, EXECUTE_READ, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, READONLY)
        query(Slot(0), 2, base=Rel(0), size=0x2000, protection=EXECUTE_READ)
        protect([Slot(0), 0x3000, READWRITE | GUARD, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, EXECUTE_READ)
        protect([Slot(0), 0x3000, READWRITE, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, READWRITE | GUARD)
        s.store(0, 0x2FFC, 9)
        s.deref(0, 0x2FFC, 9)
        protect([Slot(0), 0x1000, 0, Buffer(0)], result=ZERO, error=INVALID_PARAMETER)
        protect([Slot(0), 0x1000, READONLY | READWRITE, Buffer(0)], result=ZERO, error=INVALID_PARAMETER)
        protect([Slot(0), 0x1000, READONLY, 0], result=ZERO, error=NOACCESS_ERROR)
        protect([Slot(0), 0x4000, READONLY, Buffer(0)], result=ZERO, error=INVALID_ADDRESS)
        protect([Slot(0), 0, READONLY, Buffer(0)], result=ZERO, error=INVALID_PARAMETER)
        protect([Slot(0), 0x10000, READONLY, Buffer(0)], result=ZERO, error=INVALID_ADDRESS)
        call('VirtualAlloc', [0, 0x10000, RESERVE, READWRITE], result=NONZERO, error=POISON, save=2)
        protect([Slot(2), 0x1000, READWRITE, Buffer(0)], result=ZERO, error=INVALID_ADDRESS)
        call('VirtualFree', [Slot(2), 0, RELEASE], result=1, error=POISON)
        protect([Slot(2), 0x1000, READWRITE, Buffer(0)], result=ZERO, error=INVALID_ADDRESS)
        # The submitted image's own pages: a sample may change its code or header protection.
        protect([image + 0x1000, 0x1000, EXECUTE_READWRITE, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, EXECUTE_READ)
        query(image + 0x1000, 3, base=image + 0x1000, allocation=image, allocation_protect=0x80, size=0x1000,
              state=COMMIT, protection=0x80, kind=IMAGE)
        protect([image + 0x1000, 0x1000, EXECUTE_READ, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, 0x80)
        protect([image, 0x1000, READWRITE, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, READONLY)
        query(image, 4, base=image, allocation=image, allocation_protect=0x80, size=0x1000, state=COMMIT,
              protection=8, kind=IMAGE)
        protect([image, 0x1000, READONLY, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, 8)
        if export == 'VirtualProtectEx':
            call('VirtualProtectEx', [BOGUS, Slot(0), 0x1000, READONLY, Buffer(0)], result=ZERO,
                 error=INVALID_HANDLE)
            call('VirtualProtectEx', [0, Slot(0), 0x1000, READONLY, Buffer(0)], result=ZERO, error=INVALID_HANDLE)
    elif export == 'VirtualQuery':
        query(image, 0, base=image, allocation=image, allocation_protect=0x80, size=0x1000, state=COMMIT,
              protection=READONLY, kind=IMAGE)
        query(image + 0x1234, 1, base=image + 0x1000, allocation=image, allocation_protect=0x80, size=0x1000,
              state=COMMIT, protection=EXECUTE_READ, kind=IMAGE)
        call('VirtualAlloc', [0, 0x10000, RESERVE, NOACCESS], result=NONZERO, error=POISON, save=0)
        query(Slot(0), 2, base=Rel(0), allocation=Rel(0), allocation_protect=NOACCESS, size=0x10000,
              state=RESERVE, protection=0, kind=PRIVATE)
        s.derive(1, 0, 0x4321)
        query(Slot(1), 3, base=Rel(0, 0x4000), allocation=Rel(0), size=0xC000, state=RESERVE)
        call('VirtualQuery', [Slot(0), Buffer(4), m.size - 1], result=ZERO, error=BAD_LENGTH)
        call('VirtualQuery', [Slot(0), Buffer(4), m.size + 8], result=m.size, error=POISON)
        # The WoW64 query skips a null x86 buffer; the native x64 query probes it.
        call('VirtualQuery', [Slot(0), 0, m.size], result=m.size if width == 4 else ZERO,
             error=POISON if width == 4 else NOACCESS_ERROR)
        call('VirtualQuery', [Slot(0), 1, m.size], result=ZERO, error=NOACCESS_ERROR)
        query(0, 5, base=0, allocation=0, allocation_protect=0, state=FREE, protection=NOACCESS, kind=0)
        kernel = 0xFFFF0000 if width == 4 else 0xFFFF800000000000
        call('VirtualQuery', [kernel, Buffer(6), m.size], result=ZERO, error=INVALID_PARAMETER)
        query(0x7FFE0000, 7, base=0x7FFE0000, allocation=0x7FFE0000, allocation_protect=READONLY, size=0x1000,
              state=COMMIT, protection=READONLY, kind=PRIVATE)
        call('VirtualFree', [Slot(0), 0, RELEASE], result=1, error=POISON)
        query(Slot(0), 8, base=Rel(0), allocation=0, state=FREE, protection=NOACCESS, kind=0)
    else:
        raise AssertionError(export)
    return s
