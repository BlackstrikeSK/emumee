"""Build self-checking script guests that run both in the contained runner and on the installed Windows.

A guest is a list of calls. Before each call the guest sets the last error to a poison value; after it the
guest checks the result and the last error. A failed check returns its check number (2 and up) from the
entry point instead of 1, so the native twin's exit code and the contained run's entry return both name
the first failing check.
"""
import ctypes
import struct
import subprocess

from native_pe_semantic_ordinals import POISON
from native_pe_winstrings_guest import Probe, packed

SLOTS = 0x3400   # Saved results, one pointer-sized slot each.
BUFFERS = 0x3800  # Scratch buffers, 0x40 bytes each.
NONZERO, ZERO = 'nonzero', 'zero'


class Slot:
    def __init__(self, index):
        self.index = index

    def __repr__(self):
        return f'Slot({self.index})'


class Buffer:
    def __init__(self, index):
        self.index = index

    def __repr__(self):
        return f'Buffer({self.index})'


class Script:
    def __init__(self, case, header, imports):
        names = ['SetLastError', 'GetLastError', *(name for name in imports if name != case['export'])]
        self.names = [*names, case['export']]
        self.guest = Probe(case, header, helpers=tuple(names))
        self.width = case['width']
        self.checks = []
        self.calls = []
        self.strings = {}

    def address(self, rva):
        return self.guest.base + rva

    def slot(self, index):
        return self.address(SLOTS + index * self.width)

    def buffer(self, index):
        return self.address(BUFFERS + index * 0x40)

    def string(self, text, wide):
        key = (text, wide)
        if key not in self.strings:
            data = text.encode('utf-16-le' if wide else 'ascii') + (b'\0\0' if wide else b'\0')
            self.strings[key] = self.guest.blob(data)
        return self.strings[key]

    def data(self, raw):
        return self.guest.blob(raw)

    def fill(self, index, raw):
        self.guest.write(BUFFERS + index * 0x40, raw)

    def _argument(self, value):
        if isinstance(value, Slot):
            return (self.slot(value.index),)
        if isinstance(value, Buffer):
            return self.buffer(value.index)
        return value

    def _fail(self, label):
        """Emit a conditional-exit tail: the caller has already emitted the comparison and a short jump."""
        self.checks.append(label)
        code = len(self.checks) + 1
        tail = b'\xb8' + struct.pack('<I', code) + (bytes.fromhex('4883c478') if self.guest.wide else b'') + b'\xc3'
        return tail

    def _check(self, expected, label, pointer):
        g = self.guest
        if expected is None:
            return
        if expected in (NONZERO, ZERO):
            test = bytes.fromhex('4885c0' if g.wide and pointer else '85c0')
            tail = self._fail(label)
            jump = b'\x75' if expected == NONZERO else b'\x74'
        elif pointer and g.wide:
            test = b'\x48\xba' + packed(expected, 8) + bytes.fromhex('4839d0')
            tail = self._fail(label)
            jump = b'\x74'
        else:
            test = b'\x3d' + packed(expected, 4)
            tail = self._fail(label)
            jump = b'\x74'
        g.code += test + jump + bytes([len(tail)]) + tail

    def call(self, api, arguments=(), *, result=None, error=None, save=None, pointer=False, cdecl=False):
        """Call `api`; check its result and last error (None skips a check; POISON means untouched)."""
        g = self.guest
        label = f'{len(self.calls)}:{api}'
        g.call(0, [POISON])
        g.call(self.names.index(api), [self._argument(value) for value in arguments], cdecl=cdecl)
        for index in () if save is None else (save,) if isinstance(save, int) else save:
            g.save(self.slot(index))
        self._check(result, f'{label} result', pointer)
        g.call(1, [])
        self._check(error, f'{label} last error', False)
        self.calls.append(dict(api=api, arguments=list(arguments), save=save, result=result, error=error))

    def memory(self, address, expected, *, pointer=False):
        g = self.guest
        if g.wide and pointer:
            g.code += b'\x48\xa1' + packed(address, 8)
        else:
            g.code += b'\xa1' + packed(address, g.width)
        self._check(expected, f'memory {address:#x}', pointer)

    def finish(self):
        return self.guest.finish()


def twin(sample, width):
    """The same image with the OS, subsystem, stack and heap fields the Windows loader requires."""
    data = bytearray(sample)
    optional = struct.unpack_from('<I', data, 0x3c)[0] + 24
    struct.pack_into('<HH', data, optional + 0x28, 6, 0)
    struct.pack_into('<HH', data, optional + 0x30, 6, 0)
    struct.pack_into('<IIII' if width == 4 else '<QQQQ', data, optional + 0x48, 0x100000, 0x1000, 0x100000, 0x1000)
    return bytes(data)


def native_exit(path):
    ctypes.windll.kernel32.SetErrorMode(0x8003)  # No loader or fault dialogs; children inherit the mode.
    completed = subprocess.run([str(path)], capture_output=True, timeout=60, cwd=path.parent)
    assert completed.stdout == completed.stderr == b''
    return completed.returncode & 0xFFFFFFFF
