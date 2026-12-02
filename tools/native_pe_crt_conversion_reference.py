"""Observe the frozen CRT conversion callbacks on bounded guest memory."""

from functools import cache
import hashlib
import json
import struct

from native_pe_crt_conversion_controls import EXPORTS, cases, program
from native_pe_crt_string_reference import CRT, INVENTORY, ROOT, Guest, functions
from native_pe_semantic_winstrings import templates


@cache
def callbacks():
    source = (ROOT / CRT).read_bytes()
    inventory = json.loads(INVENTORY.read_bytes())
    assert hashlib.sha256(source).hexdigest() == inventory['sources'][CRT]
    return functions(CRT, source, set(EXPORTS), {'struct': struct, 'EINVAL': 22, 'ERANGE': 34,
                                                '_TRUNCATE': 0xffffffff})


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, expected = program(case, headers[case['width']])
        guest = Guest(case, image)
        callback = callbacks()[case['export']]
        observed = []
        for call in expected:
            failure = None
            try:
                result = callback(guest, guest, list(call['arguments']))
            except (MemoryError, UnicodeError, struct.error) as error:
                result = None
                failure = type(error).__name__
            memory = [(address, guest.mem_read(address, len(raw) // 2).hex()) for address, raw in call['memory']]
            observed.append(dict(result=result, memory=memory, failure=failure))
        yield dict(case=name, expected=expected, observed=observed)
