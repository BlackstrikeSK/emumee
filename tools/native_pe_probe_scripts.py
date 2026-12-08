"""Script guests that also check output fields against saved results.

ProbeScript extends the heap family's script with slot arithmetic and with checks of buffer fields, so a
guest can verify an output structure against values it saved earlier (for example a region base
returned by VirtualAlloc), all inside the guest and identically on Windows and in the contained runner.
"""
import struct

from native_pe_heap_scripts import HeapScript
from native_pe_script_guest import BUFFERS, NONZERO, ZERO, Buffer, Slot
from native_pe_winstrings_guest import Probe, packed

__all__ = ['ProbeScript', 'Rel', 'Buffer', 'Slot', 'NONZERO', 'ZERO']


class Rel:
    """A saved slot value plus a constant, as an expected value."""

    def __init__(self, index, delta=0):
        self.index, self.delta = index, delta

    def __repr__(self):
        return f'Rel({self.index}, {self.delta:#x})'


class CompactProbe(Probe):
    """The same probe with short argument encodings, so long scripts fit the 4 KiB code page."""

    REGISTERS = ('c', 'd', '8', '9')  # rcx, rdx, r8, r9

    def _immediate(self, register, value):
        value &= (1 << 64) - 1
        signed = value - (1 << 64) if value >> 63 else value
        extended = register in '89'
        if value == 0:
            return {'c': '31c9', 'd': '31d2', '8': '4531c0', '9': '4531c9'}[register]
        if value < 1 << 32:
            opcode = {'c': 'b9', 'd': 'ba', '8': '41b8', '9': '41b9'}[register]
            return opcode + packed(value, 4).hex()
        if -(1 << 31) <= signed < 0:
            prefix = '49c7' if extended else '48c7'
            return prefix + {'c': 'c1', 'd': 'c2', '8': 'c0', '9': 'c1'}[register] + packed(signed, 4).hex()
        opcode = {'c': '48b9', 'd': '48ba', '8': '49b8', '9': '49b9'}[register]
        return opcode + packed(value, 8).hex()

    def _relative_load(self, register, address, extra):
        """mov reg, [rip + address]; `extra` is the instruction length after the displacement start."""
        rva = address - self.base
        opcode = {'c': '488b0d', 'd': '488b15', '8': '4c8b05', '9': '4c8b0d', 'a': '488b05'}[register]
        end = 0x1000 + len(self.code) + len(opcode) // 2 + 4
        return opcode + struct.pack('<i', rva - end).hex()

    def call(self, index, arguments, *, cdecl=False):
        if not self.wide:
            for argument in reversed(arguments):
                if isinstance(argument, tuple):
                    self.code += b'\xff\x35' + packed(argument[0], 4)
                elif -128 <= ((argument + (1 << 31)) % (1 << 32)) - (1 << 31) < 128:
                    self.code += b'\x6a' + bytes([argument & 0xFF])
                else:
                    self.code += b'\x68' + packed(argument, 4)
            thunk = 0x2080 + self.slots[index] * self.width
            self.code += b'\xff\x15' + packed(self.base + thunk, 4)
            if cdecl:
                self.code += b'\x83\xc4' + bytes([len(arguments) * 4])
            return
        for position, argument in enumerate(arguments):
            indirect = isinstance(argument, tuple)
            if position < 4:
                register = self.REGISTERS[position]
                if indirect:
                    self.code += bytes.fromhex(self._relative_load(register, argument[0], 0))
                else:
                    self.code += bytes.fromhex(self._immediate(register, argument))
            else:
                if indirect:
                    self.code += bytes.fromhex(self._relative_load('a', argument[0], 0))
                else:
                    value = argument & ((1 << 64) - 1)
                    self.code += b'\x48\xb8' + packed(value, 8)
                self.code += bytes.fromhex('48894424') + bytes([32 + 8 * (position - 4)])
        thunk = 0x2080 + self.slots[index] * self.width
        displacement = thunk - (0x1000 + len(self.code) + 6)
        self.code += b'\xff\x15' + struct.pack('<i', displacement)


class ProbeScript(HeapScript):
    def __init__(self, case, header, imports):
        super().__init__(case, header, imports)
        self.guest.__class__ = CompactProbe
        self.wide = self.guest.wide

    # Primitive loads -------------------------------------------------------------------------------------

    def _load_absolute(self, address, size):
        """rax/eax = the value at an absolute address (size 4 zero-extends on x64)."""
        if self.wide:
            self.guest.code += (b'\x48\xa1' if size == 8 else b'\xa1') + packed(address, 8)
        else:
            assert size == 4
            self.guest.code += b'\xa1' + packed(address, 4)

    def _edx_rel(self, expected):
        """rdx/edx = a slot value plus a constant."""
        address = self.slot(expected.index)
        if self.wide:
            self.guest.code += b'\x48\xba' + packed(address, 8) + bytes.fromhex('488b12')
            if expected.delta:
                self.guest.code += bytes.fromhex('4881c2') + struct.pack('<i', expected.delta)
        else:
            self.guest.code += b'\x8b\x15' + packed(address, 4)
            if expected.delta:
                self.guest.code += bytes.fromhex('81c2') + struct.pack('<i', expected.delta)

    def _check(self, expected, label, pointer):
        if isinstance(expected, Rel):
            self._edx_rel(expected)
            test = bytes.fromhex('4839d0' if self.wide and pointer else '39d0')
            self._branch(test, b'\x74', f'{label} == {expected!r}')
        else:
            super()._check(expected, label, pointer)

    def _expect(self, expected, label, size):
        self._check(expected, label, self.wide and size == 8)

    # Public checks ---------------------------------------------------------------------------------------

    def derive(self, target, source, delta=0):
        """Slot target = slot source + delta."""
        self._edx_rel(Rel(source, delta))
        address = self.slot(target)
        self.guest.code += (b'\x48\xb8' + packed(address, 8) + bytes.fromhex('488910')) if self.wide else \
            (b'\x89\x15' + packed(address, 4))

    def set_slot(self, target, value):
        address = self.slot(target)
        if self.wide:
            self.guest.code += b'\x48\xb8' + packed(address, 8) + b'\x48\xc7\x00' + struct.pack('<i', value)
        else:
            self.guest.code += b'\xc7\x05' + packed(address, 4) + packed(value, 4)

    def field(self, buffer, offset, expected, *, size=4):
        """Check a dword (or qword on x64) inside a scratch buffer."""
        address = self.buffer(buffer) + offset
        self._load_absolute(address, size)
        self._expect(expected, f'buffer {buffer}+{offset:#x}', size)

    def pointer_field(self, buffer, offset, expected):
        """Check a pointer-sized field inside a scratch buffer."""
        self.field(buffer, offset, expected, size=self.width)

    def slot_is(self, index, expected):
        """Check a saved slot against a constant or another slot plus a constant."""
        self._load_absolute(self.slot(index), self.width)
        self._expect(expected, f'slot {index}', self.width)

    def deref(self, index, offset, expected, *, size=4):
        """Check memory at a saved pointer plus an offset."""
        self._load(index)
        if size == 8:
            assert self.wide
            self.guest.code += b'\x48\x8b\x80' + struct.pack('<i', offset)
        elif size == 1:
            self.guest.code += b'\x0f\xb6\x80' + struct.pack('<i', offset)
        elif size == 2:
            self.guest.code += b'\x0f\xb7\x80' + struct.pack('<i', offset)
        else:
            self.guest.code += b'\x8b\x80' + struct.pack('<i', offset)
        self._expect(expected, f'slot {index}+{offset:#x}', size)

    def store(self, index, offset, value):
        """Store a dword through a saved pointer plus an offset (faults if the page is not writable)."""
        self.poke(index, offset, value)
