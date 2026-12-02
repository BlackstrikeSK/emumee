"""Observe pinned User32 text callbacks over bounded in-memory fixtures."""

from functools import cache
import hashlib
import json

from native_pe_crt_string_reference import Guest, INVENTORY, ROOT, functions
from native_pe_semantic_winstrings import templates
from native_pe_user32_text_controls import cases, program


USER32 = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/user32.py'
EXACT = {'CharPrevW', 'OemToCharA'}


def handler_name(export):
    return export if export in EXACT else export[:-1]


@cache
def callbacks():
    inventory = json.loads(INVENTORY.read_bytes())['sources']
    source = (ROOT / USER32).read_bytes()
    assert hashlib.sha256(source).hexdigest() == inventory[USER32]
    return functions(USER32, source, {handler_name(case['export']) for _, case in cases()})


class User32Guest(Guest):
    def __init__(self, case, image):
        super().__init__(case, image)
        self.width = 2 if case['export'].endswith('W') else 1

    def get_char_width(self, _):
        return self.width

    def mem_map(self, address, size):
        raise MemoryError('unmapped in the bounded fixture')


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, expected = program(case, headers[case['width']])
        guest = User32Guest(case, image)
        export = case['export']
        callback = callbacks()[handler_name(export)]
        observed = []
        for vector in expected:
            failure = None
            try:
                result = callback(guest, guest, vector['arguments'].copy(), {'func_name': 'user32.' + export})
            except (MemoryError, UnicodeError) as error:
                result, failure = None, type(error).__name__
            observed.append(dict(result=result, failure=failure,
                memory=[(address, guest.mem_read(address, len(raw) // 2).hex())
                        for address, raw in vector['memory']]))
        yield dict(case=name, expected=expected, observed=observed)
