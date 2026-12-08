"""Self-checking kernel32 Global*/Local* memory guests: one script per export and architecture.

Every expected value is what the installed Windows returns; the guests' native twins exit 1 on it. The x64
kernel32 dereferences unknown handles and faults, so unknown-handle checks run only in the x86 guests.
"""
from native_pe_probe_scripts import NONZERO, ZERO, Buffer, ProbeScript, Rel, Slot
from native_pe_script_guest import POISON

EXPORTS = {
    'GlobalAlloc': dict(argc=2, returns='pointer'),
    'GlobalFlags': dict(argc=1),
    'GlobalFree': dict(argc=1, returns='pointer'),
    'GlobalHandle': dict(argc=1, returns='pointer'),
    'GlobalLock': dict(argc=1, returns='pointer'),
    'GlobalSize': dict(argc=1, returns='pointer'),
    'GlobalUnlock': dict(argc=1),
    'LocalAlloc': dict(argc=2, returns='pointer'),
    'LocalFree': dict(argc=1, returns='pointer'),
    'LocalLock': dict(argc=1, returns='pointer'),
    'LocalReAlloc': dict(argc=3, returns='pointer'),
}
POINTER_RESULTS = {name for name, spec in EXPORTS.items() if spec.get('returns') == 'pointer'}
IMPORTS = tuple(EXPORTS)
FIXED, MOVEABLE, ZEROINIT, MODIFY = 0, 2, 0x40, 0x80
DISCARDED_FLAG, INVALID_FLAG = 0x4000, 0x8000
INVALID_HANDLE, NOT_ENOUGH_MEMORY, INVALID_PARAMETER, DISCARDED, NOT_LOCKED = 6, 8, 87, 157, 158
BOGUS = 0x1234
HUGE = -1


def build(case, header):
    s = ProbeScript(case, header, IMPORTS)
    export, width = case['export'], case['width']
    x86 = width == 4

    def call(api, arguments, **checks):
        s.call(api, arguments, pointer=api in POINTER_RESULTS, **checks)

    if export == 'GlobalAlloc':
        call('GlobalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        s.aligned(0, 7)
        s.store(0, 12, 0x5A5A5A5A)
        s.deref(0, 12, 0x5A5A5A5A)
        call('GlobalSize', [Slot(0)], result=16, error=POISON)
        call('GlobalAlloc', [MOVEABLE, 16], result=NONZERO, error=POISON, save=1)
        call('GlobalLock', [Slot(1)], result=NONZERO, error=POISON, save=2)
        s.compare(1, 2, equal=False)
        call('GlobalAlloc', [ZEROINIT, 32], result=NONZERO, error=POISON, save=3)
        s.deref(3, 0, 0)
        s.deref(3, 28, 0)
        call('GlobalAlloc', [MOVEABLE | ZEROINIT, 32], result=NONZERO, error=POISON, save=4)
        call('GlobalLock', [Slot(4)], result=NONZERO, error=POISON, save=5)
        s.deref(5, 28, 0)
        call('GlobalAlloc', [FIXED, 0], result=NONZERO, error=POISON)
        call('GlobalAlloc', [MOVEABLE, 0], result=NONZERO, error=POISON, save=6)
        call('GlobalLock', [Slot(6)], result=ZERO, error=DISCARDED)
        call('GlobalFlags', [Slot(6)], result=DISCARDED_FLAG, error=POISON)
        call('GlobalAlloc', [FIXED, HUGE], result=ZERO, error=NOT_ENOUGH_MEMORY)
        call('GlobalAlloc', [0x8000, 16], result=ZERO, error=INVALID_PARAMETER)
        call('GlobalAlloc', [0x10000, 16], result=ZERO, error=INVALID_PARAMETER)
    elif export == 'GlobalFlags':
        call('GlobalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        call('GlobalFlags', [Slot(0)], result=0, error=POISON)
        call('GlobalAlloc', [MOVEABLE, 16], result=NONZERO, error=POISON, save=1)
        call('GlobalFlags', [Slot(1)], result=0, error=POISON)
        call('GlobalLock', [Slot(1)], result=NONZERO, error=POISON)
        call('GlobalFlags', [Slot(1)], result=1, error=POISON)
        call('GlobalLock', [Slot(1)], result=NONZERO, error=POISON)
        call('GlobalFlags', [Slot(1)], result=2, error=POISON)
        call('GlobalUnlock', [Slot(1)], result=1, error=POISON)
        call('GlobalFlags', [Slot(1)], result=1, error=POISON)
        call('GlobalAlloc', [MOVEABLE, 0], result=NONZERO, error=POISON, save=2)
        call('GlobalFlags', [Slot(2)], result=DISCARDED_FLAG, error=POISON)
        call('GlobalFlags', [0], result=INVALID_FLAG, error=INVALID_HANDLE)
        if x86:
            call('GlobalFlags', [BOGUS], result=INVALID_FLAG, error=INVALID_HANDLE)
    elif export == 'GlobalFree':
        call('GlobalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        call('GlobalFree', [Slot(0)], result=ZERO, error=POISON)
        call('GlobalAlloc', [MOVEABLE, 16], result=NONZERO, error=POISON, save=1)
        call('GlobalLock', [Slot(1)], result=NONZERO, error=POISON)
        call('GlobalFree', [Slot(1)], result=ZERO, error=POISON)
        call('GlobalAlloc', [MOVEABLE, 0], result=NONZERO, error=POISON, save=2)
        call('GlobalFree', [Slot(2)], result=ZERO, error=POISON)
        call('GlobalFree', [0], result=ZERO, error=POISON)
        if x86:
            call('GlobalFree', [BOGUS], result=BOGUS, error=INVALID_HANDLE)
    elif export == 'GlobalHandle':
        call('GlobalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        call('GlobalHandle', [Slot(0)], result=Rel(0), error=POISON)
        call('GlobalAlloc', [MOVEABLE, 16], result=NONZERO, error=POISON, save=1)
        call('GlobalLock', [Slot(1)], result=NONZERO, error=POISON, save=2)
        call('GlobalHandle', [Slot(2)], result=Rel(1), error=POISON)
        call('GlobalHandle', [0], result=ZERO, error=INVALID_HANDLE)
    elif export == 'GlobalLock':
        call('GlobalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        call('GlobalLock', [Slot(0)], result=Rel(0), error=POISON)
        call('GlobalAlloc', [MOVEABLE, 16], result=NONZERO, error=POISON, save=1)
        call('GlobalLock', [Slot(1)], result=NONZERO, error=POISON, save=2)
        s.compare(1, 2, equal=False)
        s.store(2, 12, 0x12345678)
        call('GlobalLock', [Slot(1)], result=Rel(2), error=POISON)
        s.deref(2, 12, 0x12345678)
        call('GlobalLock', [0], result=ZERO, error=POISON)
    elif export == 'GlobalSize':
        call('GlobalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        call('GlobalSize', [Slot(0)], result=16, error=POISON)
        call('GlobalAlloc', [MOVEABLE, 0x123], result=NONZERO, error=POISON, save=1)
        call('GlobalSize', [Slot(1)], result=0x123, error=POISON)
        call('GlobalAlloc', [ZEROINIT, 32], result=NONZERO, error=POISON, save=2)
        call('GlobalSize', [Slot(2)], result=32, error=POISON)
        call('GlobalAlloc', [MOVEABLE, 0], result=NONZERO, error=POISON, save=3)
        call('GlobalSize', [Slot(3)], result=ZERO, error=POISON)
        call('GlobalSize', [0], result=ZERO, error=INVALID_HANDLE)
        if x86:
            call('GlobalSize', [BOGUS], result=ZERO, error=INVALID_HANDLE)
    elif export == 'GlobalUnlock':
        call('GlobalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        call('GlobalUnlock', [Slot(0)], result=1, error=POISON)
        call('GlobalAlloc', [MOVEABLE, 16], result=NONZERO, error=POISON, save=1)
        call('GlobalLock', [Slot(1)], result=NONZERO, error=POISON)
        call('GlobalLock', [Slot(1)], result=NONZERO, error=POISON)
        call('GlobalUnlock', [Slot(1)], result=1, error=POISON)
        call('GlobalUnlock', [Slot(1)], result=ZERO, error=0)
        call('GlobalUnlock', [Slot(1)], result=ZERO, error=NOT_LOCKED)
        call('GlobalUnlock', [0], result=1, error=POISON)
    elif export == 'LocalAlloc':
        call('LocalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        s.aligned(0, 7)
        s.store(0, 12, 0x5A5A5A5A)
        s.deref(0, 12, 0x5A5A5A5A)
        call('LocalAlloc', [MOVEABLE | ZEROINIT, 8], result=NONZERO, error=POISON, save=1)
        call('LocalLock', [Slot(1)], result=NONZERO, error=POISON, save=2)
        s.compare(1, 2, equal=False)
        s.deref(2, 4, 0)
        call('LocalAlloc', [ZEROINIT, 32], result=NONZERO, error=POISON, save=3)
        s.deref(3, 28, 0)
        call('LocalAlloc', [FIXED, 0], result=NONZERO, error=POISON)
        call('LocalAlloc', [FIXED, HUGE], result=ZERO, error=NOT_ENOUGH_MEMORY)
    elif export == 'LocalFree':
        call('LocalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        call('LocalFree', [Slot(0)], result=ZERO, error=POISON)
        call('LocalAlloc', [MOVEABLE, 16], result=NONZERO, error=POISON, save=1)
        call('LocalLock', [Slot(1)], result=NONZERO, error=POISON)
        call('LocalFree', [Slot(1)], result=ZERO, error=POISON)
        call('LocalFree', [0], result=ZERO, error=POISON)
        if x86:
            call('LocalFree', [BOGUS], result=BOGUS, error=INVALID_HANDLE)
    elif export == 'LocalLock':
        call('LocalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        call('LocalLock', [Slot(0)], result=Rel(0), error=POISON)
        call('LocalAlloc', [MOVEABLE, 16], result=NONZERO, error=POISON, save=1)
        call('LocalLock', [Slot(1)], result=NONZERO, error=POISON, save=2)
        s.compare(1, 2, equal=False)
        call('LocalLock', [Slot(1)], result=Rel(2), error=POISON)
        call('LocalLock', [0], result=ZERO, error=POISON)
        if x86:
            call('LocalLock', [BOGUS], result=ZERO, error=INVALID_HANDLE)
    elif export == 'LocalReAlloc':
        call('LocalAlloc', [FIXED, 16], result=NONZERO, error=POISON, save=0)
        s.store(0, 12, 0x5A5A5A5A)
        # Without LMEM_MOVEABLE a fixed block can only grow in place; 64 KB never fits behind a small block.
        call('LocalReAlloc', [Slot(0), 0x10000, 0], result=ZERO, error=NOT_ENOUGH_MEMORY)
        call('LocalReAlloc', [Slot(0), 0x10000, MOVEABLE], result=NONZERO, error=POISON, save=1)
        s.deref(1, 12, 0x5A5A5A5A)
        call('LocalReAlloc', [Slot(1), 8, 0], result=Rel(1), error=POISON)
        call('GlobalSize', [Slot(1)], result=8, error=POISON)
        call('LocalReAlloc', [Slot(1), 128, MOVEABLE | ZEROINIT], result=NONZERO, error=POISON, save=2)
        s.deref(2, 100, 0)
        s.deref(2, 124, 0)
        call('LocalAlloc', [MOVEABLE | ZEROINIT, 8], result=NONZERO, error=POISON, save=3)
        call('LocalReAlloc', [Slot(3), 32, MOVEABLE], result=Rel(3), error=POISON)
        call('GlobalSize', [Slot(3)], result=32, error=POISON)
        call('LocalReAlloc', [Slot(3), 0, MODIFY | MOVEABLE], result=Rel(3), error=POISON)
        call('LocalReAlloc', [0, 16, MOVEABLE], result=ZERO, error=NOT_ENOUGH_MEMORY)
        if x86:
            call('LocalReAlloc', [BOGUS, 16, MOVEABLE], result=ZERO, error=INVALID_HANDLE)
    else:
        raise AssertionError(export)
    return s
