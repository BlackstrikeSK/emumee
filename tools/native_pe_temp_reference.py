"""Observe frozen temp path and name callbacks with deterministic input."""

import builtins
from functools import cache
import hashlib
import json
import ntpath
from types import SimpleNamespace

from native_pe_crt_string_reference import Guest, INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_winstrings import templates
from native_pe_temp_controls import cases, invocation, program


VFS = 'src/emumee/virtualfs.py'
KERNEL32 = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
FROZEN_TIME = 1731036099876543210


def imports(name, *args, **kwargs):
    assert name == 'time', name
    return SimpleNamespace(time_ns=lambda: FROZEN_TIME)


@cache
def callbacks():
    inventory = json.loads(INVENTORY.read_bytes())['sources']

    def read(path):
        raw = (ROOT / path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == inventory[path]
        return raw

    return (
        functions(VFS, read(VFS), {'_get_temp_path'}, {'ntpath': ntpath})['_get_temp_path'],
        functions(KERNEL32, read(KERNEL32), {'GetTempFileName'},
                  {'__builtins__': {**vars(builtins), '__import__': imports}})['GetTempFileName'],
    )


class TempGuest(Guest):
    def __init__(self, case, image):
        super().__init__(case, image)
        self.environment = dict(invocation(case)['invocation']['environment'])
        self.width = 2 if case['export'].endswith('W') else 1
        self.last_error = POISON

    def get_env(self):
        return self.environment

    def set_last_error(self, error):
        self.last_error = error

    def get_char_width(self, _):
        return self.width


def observations(root):
    headers = templates(root)
    temp_path, temp_name = callbacks()
    for name, case in cases():
        image, expected = program(case, headers[case['width']])
        guest = TempGuest(case, image)
        export = case['export']
        api = 'kernel32.' + export
        observed = []
        for vector in expected:
            args = vector['arguments'].copy()
            guest.last_error = POISON
            failure = None
            try:
                if export.startswith('GetTempPath'):
                    result = temp_path(guest, guest, api, None, args)
                else:
                    result = temp_name(guest, guest, args, {'func_name': api})
            except MemoryError:
                result, failure = None, 'inaccessible guest buffer'
            observed.append(dict(result=result, last_error=guest.last_error, failure=failure,
                memory=[(address, guest.mem_read(address, len(raw) // 2).hex())
                        for address, raw in vector['memory']]))
        yield dict(case=name, observed=observed, expected=expected)
