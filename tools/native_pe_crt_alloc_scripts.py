"""Self-checking guests for the msvcrt allocators and the operator new and delete exports.

Each guest sets errno and the last error to values of its own before a call, so it sees which failures change
them. Every expected value is what the installed msvcrt.dll does.
"""
from native_pe_format_scripts import FormatScript, twin
from native_pe_script_guest import NONZERO, POISON, ZERO, Slot

__all__ = ['EXPORTS', 'build', 'twin']

NEW, DELETE32, DELETE64 = '??2@YAPAXI@Z', '??3@YAXPAX@Z', '??3@YAXPEAX@Z'
SHARED = dict(modules=('msvcrt',), convention='cdecl')
EXPORTS = {
    'malloc': dict(argc=1, returns='pointer', **SHARED),
    'calloc': dict(argc=2, returns='pointer', **SHARED),
    'free': dict(argc=1, returns='void', **SHARED),
    NEW: dict(label='operator-new', argc=1, returns='pointer', architectures=('x86',), **SHARED),
    DELETE32: dict(label='operator-delete', argc=1, returns='void', architectures=('x86',), **SHARED),
    DELETE64: dict(label='operator-delete', argc=1, returns='void', architectures=('x64',), **SHARED),
}
ERRNO, FIRST = 0, 1  # Slots: the address of errno, then the blocks.
UNSET, ENOMEM, NOT_ENOUGH_MEMORY = 77, 12, 8
FILL = 0x5A5A5A5A


class AllocScript(FormatScript):
    companions = frozenset({'_errno', 'malloc', 'calloc', 'free'})

    def __init__(self, case, header):
        super().__init__(case, header, ('_errno', 'malloc', 'calloc', 'free'))
        self.call('_errno', [], result=NONZERO, save=ERRNO, pointer=True, cdecl=True)
        self.most = (1 << 8 * self.width) - 1

    def allocate(self, api, arguments, save, *, errno=None, error=POISON):
        """A block goes to slot `save`; `errno` names the failure."""
        self.poke(ERRNO, 0, UNSET)
        self.call(api, arguments, result=NONZERO if errno is None else ZERO, error=error, save=save, pointer=True,
                  cdecl=True)
        self.peek(ERRNO, 0, UNSET if errno is None else errno)
        if errno is None:
            self.aligned(save, 2 * self.width - 1)

    def release(self, api, block):
        self.poke(ERRNO, 0, UNSET)
        self.call(api, [block], error=POISON, cdecl=True)
        self.peek(ERRNO, 0, UNSET)


def build(case, header):
    s = AllocScript(case, header)
    export, most = case['export'], s.most
    if export in ('malloc', NEW):
        for index, size in enumerate((0, 1, 24, 4097, 1 << 20), FIRST):
            s.allocate(export, [size], index)
            if size >= 4:
                s.poke(index, 0, FILL + index)
                s.poke(index, size - 4, FILL - index)
        s.compare(FIRST, FIRST + 1, equal=False)  # An empty block is still a block.
        for index, size in enumerate((24, 4097, 1 << 20), FIRST + 2):
            s.peek(index, 0, FILL + index)
            s.peek(index, size - 4, FILL - index)
        # The heap refuses these, up to the largest size the CRT passes on.
        for size in (most >> 1, most - 0x1F):
            s.allocate(export, [size], 7, errno=ENOMEM, error=NOT_ENOUGH_MEMORY)
        for size in (most - 0x1E, most):
            s.allocate(export, [size], 7, errno=ENOMEM)
        for index in range(FIRST, FIRST + 5):
            s.release('free', Slot(index))
    elif export == 'calloc':
        for index, (count, size) in enumerate(((3, 5), (1, 64), (4096, 2), (0, 5), (5, 0)), FIRST):
            s.allocate(export, [count, size], index)
            for offset in range(0, count * size - 3, max(4, count * size // 4 & ~3)):
                s.peek(index, offset, 0)
        s.peek(FIRST, 14, 0, byte=True)
        # A released block is cleared before it is handed out again.
        s.poke(FIRST + 1, 0, FILL)
        s.poke(FIRST + 1, 60, FILL)
        s.release('free', Slot(FIRST + 1))
        s.allocate(export, [64, 1], 6)
        s.peek(6, 0, 0)
        s.peek(6, 60, 0)
        half = 1 << 4 * s.width
        s.allocate(export, [1 << 8 * s.width - 4, 8], 7, errno=ENOMEM, error=NOT_ENOUGH_MEMORY)
        for count, size in ((half, half), (most, 2), (most, 1), (1, most)):
            s.allocate(export, [count, size], 7, errno=ENOMEM)
        for index in (1, 3, 4, 5, 6):
            s.release('free', Slot(index))
    else:
        for size in (0, 1, 24, 5000):
            s.allocate('malloc', [size], FIRST)
            s.release(export, Slot(FIRST))
        s.allocate('calloc', [4, 4], FIRST)
        s.allocate('malloc', [16], FIRST + 1)
        s.release(export, Slot(FIRST))
        s.poke(FIRST + 1, 12, FILL)  # The other block is unharmed.
        s.peek(FIRST + 1, 12, FILL)
        s.release(export, Slot(FIRST + 1))
        s.release(export, 0)
    return s
