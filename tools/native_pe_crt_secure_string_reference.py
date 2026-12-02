"""Observe the pinned secure CRT callbacks with bounded synthetic memory."""

from functools import cache
import hashlib
import json
from types import MethodType

from native_pe_crt_secure_string_controls import ARENA, PAGE, controls, program
from native_pe_crt_string_reference import CRT, EXTENSION, INVENTORY, ROOT, Guest, functions
from native_pe_semantic_winstrings import templates


@cache
def callbacks():
    sources = json.loads(INVENTORY.read_bytes())['sources']
    baseline, extension = ((ROOT / path).read_bytes() for path in (CRT, EXTENSION))
    assert hashlib.sha256(baseline).hexdigest() == sources[CRT]
    assert hashlib.sha256(extension).hexdigest() == sources[EXTENSION]
    append = functions(CRT, baseline, {'strncat_s'}, {'_TRUNCATE': 0xffffffff, 'EINVAL': 22})
    return append['strncat_s'], functions(
        EXTENSION, extension, {'_strncpy_s'}, {'_MAX_OUTPUT_CHARS': 65536},
    )['_strncpy_s']


class SecureGuest(Guest):
    def __init__(self, case, image):
        super().__init__(case, image)
        self.pointer_width = case['width']
        self.write_guard = lambda _, address, size: self.permits_write(address, size)
        self.arena = bytes(PAGE - 1) + b'X'
        # The pinned code passes an emulator explicitly to the extension reader.
        self._read = MethodType(self.extension['_read'], self)

    def get_ptr_size(self):
        return self.pointer_width

    def permits_write(self, address, size):
        try:
            self._slice(address, size)
        except MemoryError:
            return False
        return True

    def mem_read(self, address, size):
        if ARENA <= address < ARENA + PAGE and address + size <= ARENA + PAGE:
            offset = address - ARENA
            return self.arena[offset:offset + size]
        return super().mem_read(address, size)

    def mem_string_len(self, address, width):
        for offset in range(0, PAGE, width):
            if self.mem_read(address + offset, width) == bytes(width):
                return offset // width
        raise MemoryError('unterminated string')

    def mem_copy(self, destination, source, size):
        self.mem_write(destination, self.mem_read(source, size))

    def invoke(self, export, args):
        self.unsupported.clear()
        append, copy = callbacks()
        if export == 'strncpy_s':
            return copy(self, self, 'msvcrt.' + export, None, list(args))
        return append(self, self, list(args))


def observations(root):
    headers = templates(root)
    reports = []
    for name, case in controls():
        image, expected = program(case, headers[case['width']])
        guest = SecureGuest(case, image)
        results = []
        for call in expected:
            try:
                result = guest.invoke(case['export'], call['arguments'])
            except MemoryError:
                result = None
            address = call['destination']
            memory = guest.mem_read(address, 16).hex() if call['memory'] is not None else None
            results.append(dict(result=result, memory=memory, diagnostics=list(guest.unsupported)))
        reports.append(dict(case=name, results=results, expected=expected))
    return reports
