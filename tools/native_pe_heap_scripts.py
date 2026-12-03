"""Self-checking kernel32 heap guests: one script per export and architecture."""
import struct

from native_pe_script_guest import NONZERO, POISON, ZERO, Script, Slot
from native_pe_winstrings_guest import packed

EXPORTS = {'GetProcessHeap': 0, 'HeapAlloc': 3, 'HeapCreate': 3, 'HeapDestroy': 1, 'HeapFree': 3,
           'HeapReAlloc': 4, 'HeapSize': 3}
POINTER_RESULTS = {'GetProcessHeap', 'HeapAlloc', 'HeapCreate', 'HeapReAlloc', 'HeapSize'}
IMPORTS = tuple(EXPORTS)
ZERO_MEMORY, NO_SERIALIZE, IN_PLACE, EXECUTE = 0x8, 0x1, 0x10, 0x40000
FILL = 0x5A5A5A5A


class HeapScript(Script):
    """Adds checks on saved pointers: compare two slots, read or write through one, and the PEB heap."""

    def __init__(self, case, header, imports):
        super().__init__(case, header, imports)
        self.relations = []

    def _branch(self, test, jump, label):
        tail = self._fail(label)
        self.guest.code += test + jump + bytes([len(tail)]) + tail

    def _load(self, index):
        address = self.slot(index)
        self.guest.code += (b'\x48\xa1' + packed(address, 8)) if self.guest.wide else (b'\xa1' + packed(address, 4))

    def _against(self, index):
        address = self.slot(index)
        return (b'\x48\xba' + packed(address, 8) + bytes.fromhex('483b02')) if self.guest.wide else \
            (b'\x3b\x05' + packed(address, 4))

    def compare(self, first, second, *, equal=True):
        """Check that two saved results are equal (or differ)."""
        self.relations.append(dict(after=len(self.calls), first=first, second=second, equal=equal))
        self._load(first)
        self._branch(self._against(second), b'\x74' if equal else b'\x75',
                     f'slot {first} {"==" if equal else "!="} slot {second}')

    def peek(self, index, offset, expected, *, byte=False):
        """Check the dword (or byte) at a saved pointer plus an offset."""
        self._load(index)
        self.guest.code += (b'\x0f\xb6\x80' if byte else b'\x8b\x80') + struct.pack('<i', offset)
        self._check(expected, f'slot {index}+{offset:#x}', False)

    def poke(self, index, offset, value):
        """Store a dword at a saved pointer plus an offset."""
        self._load(index)
        self.guest.code += b'\xc7\x80' + struct.pack('<i', offset) + packed(value, 4)

    def aligned(self, index, mask):
        self._load(index)
        self._branch(b'\x25' + packed(mask, 4), b'\x74', f'slot {index} & {mask:#x}')

    def peb_heap(self, index):
        """Check that PEB.ProcessHeap equals a saved handle."""
        if self.guest.wide:
            load = bytes.fromhex('65488b042560000000488b4030')
        else:
            load = bytes.fromhex('64a130000000' '8b4018')
        self.guest.code += load
        self._branch(self._against(index), b'\x74', f'PEB.ProcessHeap == slot {index}')


def build(case, header):
    s = HeapScript(case, header, IMPORTS)
    export, width = case['export'], case['width']
    huge = (1 << 62) if width == 8 else 0x7FFFFFF0
    most = (1 << (8 * width)) - 1

    def call(api, arguments, **checks):
        s.call(api, arguments, pointer=api in POINTER_RESULTS, **checks)

    def process(save):
        call('GetProcessHeap', [], result=NONZERO, error=POISON, save=save)

    def size(heap, block, expected, flags=0):
        call('HeapSize', [Slot(heap), flags, Slot(block)], result=expected, error=POISON)

    if export == 'GetProcessHeap':
        call('HeapCreate', [0, 0, 0], result=NONZERO, error=POISON, save=0)
        process(1)
        s.compare(0, 1, equal=False)  # The process heap is never a heap the caller created.
        process(2)
        s.compare(1, 2)
        s.peb_heap(1)
        call('HeapAlloc', [Slot(1), 0, 16], result=NONZERO, error=POISON, save=3)
        size(1, 3, 16)
        call('HeapFree', [Slot(1), 0, Slot(3)], result=1, error=POISON)
        call('HeapDestroy', [Slot(0)], result=1, error=POISON)
    elif export == 'HeapAlloc':
        process(0)
        call('HeapAlloc', [Slot(0), 0, 0], result=NONZERO, error=POISON, save=1)
        s.aligned(1, 2 * width - 1)
        size(0, 1, 0)
        call('HeapFree', [Slot(0), 0, Slot(1)], result=1, error=POISON)
        call('HeapAlloc', [Slot(0), ZERO_MEMORY, 37], result=NONZERO, error=POISON, save=1)
        s.aligned(1, 2 * width - 1)
        for offset in (0, 4, 32):
            s.peek(1, offset, 0)
        s.peek(1, 36, 0, byte=True)
        size(0, 1, 37)
        call('HeapAlloc', [Slot(0), 0, huge], result=ZERO, error=8)
        call('HeapAlloc', [Slot(0), 0, most], result=ZERO, error=8)
        call('HeapAlloc', [Slot(0), 0, 64 << 20], result=NONZERO, error=POISON, save=2)
        size(0, 2, 64 << 20)
        call('HeapFree', [Slot(0), 0, Slot(2)], result=1, error=POISON)
        call('HeapCreate', [EXECUTE, 0, 0], result=NONZERO, error=POISON, save=3)
        call('HeapAlloc', [Slot(3), 0, 100], result=NONZERO, error=POISON, save=4)
        size(3, 4, 100)
        call('HeapCreate', [NO_SERIALIZE, 0, 0], result=NONZERO, error=POISON, save=5)
        call('HeapAlloc', [Slot(5), NO_SERIALIZE | ZERO_MEMORY, 16], result=NONZERO, error=POISON, save=6)
        s.peek(6, 12, 0)
        size(5, 6, 16, NO_SERIALIZE)
        call('HeapDestroy', [Slot(3)], result=1, error=POISON)
        call('HeapDestroy', [Slot(5)], result=1, error=POISON)
    elif export == 'HeapCreate':
        call('HeapCreate', [0, 0, 0], result=NONZERO, error=POISON, save=0)
        process(1)
        s.compare(0, 1, equal=False)
        call('HeapAlloc', [Slot(0), 0, 8], result=NONZERO, error=POISON, save=2)
        size(0, 2, 8)
        call('HeapDestroy', [Slot(0)], result=1, error=POISON)
        call('HeapCreate', [0, 0x10000, 0], result=NONZERO, error=POISON, save=3)
        call('HeapAlloc', [Slot(3), 0, 0x30000], result=NONZERO, error=POISON, save=4)
        size(3, 4, 0x30000)
        call('HeapDestroy', [Slot(3)], result=1, error=POISON)
        call('HeapCreate', [0, huge, 0], result=ZERO, error=8)
        call('HeapCreate', [EXECUTE | NO_SERIALIZE, 0, 0], result=NONZERO, error=POISON, save=5)
        call('HeapAlloc', [Slot(5), 0, 1], result=NONZERO, error=POISON, save=6)
        call('HeapDestroy', [Slot(5)], result=1, error=POISON)
    elif export == 'HeapDestroy':
        call('HeapCreate', [0, 0, 0], result=NONZERO, error=POISON, save=0)
        call('HeapAlloc', [Slot(0), 0, 64], result=NONZERO, error=POISON, save=1)
        call('HeapDestroy', [Slot(0)], result=1, error=POISON)  # Outstanding blocks go with the heap.
        call('HeapDestroy', [0], result=1, error=POISON)
        process(2)
        call('HeapDestroy', [Slot(2)], result=0, error=6)  # The process heap cannot be destroyed.
        call('HeapAlloc', [Slot(2), 0, 8], result=NONZERO, error=POISON, save=3)
        size(2, 3, 8)
    elif export == 'HeapFree':
        process(0)
        call('HeapAlloc', [Slot(0), 0, 24], result=NONZERO, error=POISON, save=1)
        call('HeapFree', [Slot(0), 0, Slot(1)], result=1, error=POISON)
        call('HeapFree', [Slot(0), 0, 0], result=1, error=POISON)
        call('HeapCreate', [NO_SERIALIZE, 0, 0], result=NONZERO, error=POISON, save=2)
        call('HeapAlloc', [Slot(2), 0, 5000], result=NONZERO, error=POISON, save=3)
        call('HeapFree', [Slot(2), NO_SERIALIZE, Slot(3)], result=1, error=POISON)
        call('HeapFree', [Slot(2), 0, 0], result=1, error=POISON)
        call('HeapDestroy', [Slot(2)], result=1, error=POISON)
    elif export == 'HeapReAlloc':
        process(0)
        call('HeapAlloc', [Slot(0), ZERO_MEMORY, 37], result=NONZERO, error=POISON, save=1)
        s.poke(1, 0, FILL)
        s.poke(1, 33, FILL)
        call('HeapReAlloc', [Slot(0), ZERO_MEMORY, Slot(1), 5000], result=NONZERO, error=POISON, save=2)
        s.peek(2, 0, FILL)
        s.peek(2, 33, FILL)
        s.peek(2, 37, 0)
        s.peek(2, 4996, 0)
        size(0, 2, 5000)
        call('HeapReAlloc', [Slot(0), 0, Slot(2), 10], result=NONZERO, error=POISON, save=3)
        s.peek(3, 0, FILL)
        size(0, 3, 10)
        call('HeapReAlloc', [Slot(0), IN_PLACE, Slot(3), 4], result=NONZERO, error=POISON, save=4)
        s.compare(3, 4)
        size(0, 3, 4)
        call('HeapReAlloc', [Slot(0), IN_PLACE, Slot(3), 1 << 20], result=ZERO, error=8)
        size(0, 3, 4)
        call('HeapReAlloc', [Slot(0), 0, Slot(3), huge], result=ZERO, error=8)
        call('HeapReAlloc', [Slot(0), 0, 0, 10], result=ZERO, error=0)
        call('HeapReAlloc', [Slot(0), 0, Slot(3), 0], result=NONZERO, error=POISON, save=5)
        size(0, 5, 0)
        call('HeapFree', [Slot(0), 0, Slot(5)], result=1, error=POISON)
    elif export == 'HeapSize':
        process(0)
        for index, amount in enumerate((0, 1, 37, 4096, 4097, 64 << 20), 1):
            call('HeapAlloc', [Slot(0), 0, amount], result=NONZERO, error=POISON, save=index)
            size(0, index, amount)
            call('HeapFree', [Slot(0), 0, Slot(index)], result=1, error=POISON)
        call('HeapCreate', [NO_SERIALIZE, 0, 0], result=NONZERO, error=POISON, save=7)
        call('HeapAlloc', [Slot(7), 0, 300], result=NONZERO, error=POISON, save=8)
        size(7, 8, 300, NO_SERIALIZE)
        call('HeapDestroy', [Slot(7)], result=1, error=POISON)
    else:
        raise AssertionError(export)
    return s
