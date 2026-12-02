"""Execute the pinned legacy CRT service callbacks on bounded synthetic memory."""

import ast
from functools import cache
import hashlib
import json
from types import MethodType, SimpleNamespace

from native_pe_crt_service_controls import BLOCK, BOUNDARY, CLOCK, LEFT, RIGHT, cases, program
from native_pe_crt_string_reference import CRT, EXTENSION, INVENTORY, ROOT, Guest, functions
from native_pe_semantic_winstrings import templates


VM = 'src/emumee/virtualprocess.py'
ARTIFACTS = 'src/emumee/artifacts.py'


@cache
def callbacks():
    sources = json.loads(INVENTORY.read_bytes())['sources']

    def read(path):
        raw = (ROOT / path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == sources[path]
        return raw

    def load(path, names, constants=None):
        return functions(path, read(path), names, constants)

    limit, = [node for node in ast.parse(read(ARTIFACTS)).body
              if isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'MAX_ARTIFACT']
    constants = {}
    exec(compile(ast.Module(body=[limit], type_ignores=[]), ARTIFACTS, 'exec'), constants)

    return (
        load(CRT, {'_strdate', '_strtime'}),
        load(EXTENSION, {'_wcstok', '_mbtowc', '_setlocale', '_read', '_string'},
             {'common': SimpleNamespace(PERM_MEM_WRITE=2, PERM_MEM_RW=3),
              '_MAX_FORMAT_CHARS': 8192, '_MAX_OUTPUT_CHARS': 65536}),
        load(VM, {'_bulk_memory_api'}, {'MAX_ARTIFACT': constants['MAX_ARTIFACT']}),
    )


class ServiceGuest(Guest):
    def __init__(self, case, image):
        super().__init__(case, image)
        self.pointer_width = case['width']
        self.persona_locale = CLOCK['locale']
        self.oem_code_page = 850
        self.write_guard = lambda _, address, size: self.get_address_map(address) is not None
        self._wcstok_by_thread = {}
        self._locale_by_process = {}
        self._locale_buffer_by_process = {}
        self._wlocale_buffer_by_process = {}
        self._next_allocation = self.base + 0x4000
        self._process = object()
        self._thread = object()
        for name, method in callbacks()[1].items():
            setattr(self, name, MethodType(method, self))

    def get_current_process(self):
        return self._process

    def get_current_thread(self):
        return self._thread

    def get_ptr_size(self):
        return self.pointer_width

    def get_address_map(self, address):
        try:
            self._slice(address, 1)
        except MemoryError:
            return None
        return SimpleNamespace(base=self.base + 0x2000, size=0x5000, free=False, prot=3)

    def mem_map(self, length, **_):
        address = self._next_allocation
        self._slice(address, length)
        self._next_allocation += length
        return address

    def _released_range(self, address, length):
        return False

    def _owner_conflict(self, emu, address, length, process):
        return False

    def mem_read(self, address, size):
        for base, value in ((LEFT, b'Z'), (RIGHT, b'a')):
            if base <= address < base + BLOCK and address + size <= base + BLOCK:
                start = address - base
                if not start <= BOUNDARY < start + size:
                    return bytes(size)
                prefix = BOUNDARY - start
                return bytes(prefix) + value + bytes(size - prefix - 1)
        return super().mem_read(address, size)

    def invoke(self, case, args):
        self.unsupported.clear()
        export = case['export']
        api = case['module'] + '.' + export
        baseline, hooks, vm = callbacks()
        if export in baseline:
            return baseline[export](self, self, list(args))
        if export.endswith('memicmp'):
            return vm['_bulk_memory_api'](self, self, api, None, list(args)) & 0xffffffff
        hook = '_setlocale' if export.endswith('setlocale') else '_' + export
        result = hooks[hook](self, self, api, None, list(args))
        return result & 0xffffffff if export == 'mbtowc' else result


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, expected = program(case, headers[case['width']])
        guest = ServiceGuest(case, image)
        actual = []
        for call in expected:
            result = guest.invoke(case, call['arguments'])
            raw = call['locale']
            locale = guest.mem_read(result, len(raw) // 2).hex() if raw is not None and result else None
            memory = [(address, guest.mem_read(address, len(value) // 2).hex())
                      for address, value in call['memory']]
            actual.append(dict(result=result, locale=locale, memory=memory, diagnostics=list(guest.unsupported)))
        yield dict(case=name, expected=expected, observed=actual)
