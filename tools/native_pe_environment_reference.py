"""Observe the frozen environment registration and its bounded callbacks."""

from functools import cache
import hashlib
import json
from types import MethodType, SimpleNamespace

from native_pe_crt_string_reference import Guest, INVENTORY, ROOT, functions
from native_pe_environment_controls import ENVIRONMENT, ZERO, cases, program
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_oleaut32 import READER, READER_SHA256
from native_pe_semantic_winstrings import templates


ENV = 'src/emumee/winenvironment.py'
KERNEL32 = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
COMMON = '.venv/Lib/site-packages/speakeasy/common.py'
WINEMU = '.venv/Lib/site-packages/speakeasy/windows/winemu.py'
SUPPORT = {
    COMMON: 'be6c2a47eeae45bcd269aa9260bd4e5b7d7cfadf76009e472d4dffdb4f56307e',
    WINEMU: 'a0c855bc7b80c8557e5dd2bb1bb9b7b3f8c758d9cf7cea37e3192d8ce1fd3580',
}
MUTATION = {'ExpandEnvironmentStrings', 'SetEnvironmentVariable'}


@cache
def callbacks():
    inventory = json.loads(INVENTORY.read_bytes())['sources']

    def read(path):
        raw = (ROOT / path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == (SUPPORT[path] if path in SUPPORT else inventory[path])
        return raw

    assert hashlib.sha256((ROOT / READER).read_bytes()).hexdigest() == READER_SHA256
    assert b'PERM_MEM_RW = PERM_MEM_READ | PERM_MEM_WRITE' in read(COMMON)
    env = functions(ENV, read(ENV), {'_get', '_free', '_get_variable', '_encode', '_wide'},
                    {'common': SimpleNamespace(PERM_MEM_RW=6), 'MAX_ENVIRONMENT_ENTRIES': 256,
                     'MAX_ENVIRONMENT_BYTES': 1 << 20})
    return env, functions(KERNEL32, read(KERNEL32), MUTATION), functions(WINEMU, read(WINEMU), {'get_env', 'set_env'})


class EnvironmentGuest(Guest):
    def __init__(self, case, image):
        super().__init__(case, image)
        self.env = {'USERPROFILE': ENVIRONMENT[2][1], **{key.lower(): value for key, value in ENVIRONMENT[:2]}}
        self.last_error = POISON
        self.process = object()
        self.maps = {}
        self.next = self.base + 0x4000
        self._blocks = {}
        self.events = []
        self.width = 2 if case['export'].endswith('W') else 1
        env, _, setters = callbacks()
        for name, method in {**env, **setters}.items():
            setattr(self, name, method if name == '_wide' else MethodType(method, self))

    def get_current_process(self):
        return self.process

    def get_char_width(self, context):
        return self.width

    def set_last_error(self, error):
        self.last_error = error

    def mem_map(self, length, *, perms, **_):
        address = self.next
        self._slice(address, length)
        self.maps[address] = (length, perms)
        self.next += length
        return address

    def mem_free(self, address):
        del self.maps[address]

    def invoke(self, export, arguments):
        name = 'kernel32.' + export
        if export.startswith('GetEnvironmentVariable'):
            return self._get_variable(self, name, None, arguments)
        if export.startswith('GetEnvironmentStrings'):
            return self._get(self, name, None, arguments)
        if export.startswith('FreeEnvironmentStrings'):
            return self._free(self, name, None, arguments)
        return callbacks()[1][export[:-1]](self, self, arguments, {'func_name': name})


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, vectors = program(case, headers[case['width']])
        guest = EnvironmentGuest(case, image)
        export = case['export']
        observed = []
        for index, vector in enumerate(vectors):
            guest.last_error = POISON
            args = vector['arguments'].copy()
            if vector['indirect']:
                if index < 2:
                    width = guest.width if index else 3 - guest.width
                    args[0] = guest.invoke('GetEnvironmentStrings' + ('W' if width == 2 else 'A'), [])
                else:
                    args[0] = observed[-1]['block_address']
            failure = None
            try:
                result = guest.invoke(export, args)
            except MemoryError:
                result, failure = None, 'inaccessible guest buffer'
            if isinstance(result, bool):
                result = int(result)
            block_info = {}
            if vector['result'] == ZERO and result:
                length, protections = guest.maps[result]
                data = guest.mem_read(result, length)
                block_info = dict(block_hex=data.hex(), protections=protections)
                result = ZERO
            observed.append(dict(result=result, last_error=guest.last_error, failure=failure,
                block_address=args[0] if vector['indirect'] else None,
                memory=[(address, guest.mem_read(address, len(raw) // 2).hex())
                        for address, raw in vector['memory']], **block_info))
        yield dict(case=name, expected=vectors, observed=observed,
                   final_environment=dict(guest.env), block_events=guest.events)
