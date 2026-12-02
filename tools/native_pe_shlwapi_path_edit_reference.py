"""Reproduce the pinned SHLWAPI path callbacks over the guest fixtures."""

import ast
from functools import cache
import hashlib
import json

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_shlwapi_path_edit_controls import BUFFER_BYTES, PROFILES, buffer_pair, cases, program
from native_pe_shlwapi_path_void_controls import PathGuest, SOURCE
from native_pe_semantic_winstrings import templates


@cache
def baselines():
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(INVENTORY.read_bytes())['sources'][SOURCE]
    limits = [
        ast.literal_eval(node.value)
        for node in ast.parse(raw).body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == 'MAX_PATH' for target in node.targets)
    ]
    assert limits == [260]
    return functions(SOURCE, raw, set(PROFILES), {'MAX_PATH': limits[0]})


def frozen_controls(root):
    headers = templates(root)
    for name, case in cases():
        image, arguments, expected_result = program(case, headers[case['width']])
        guest = PathGuest(dict(case, wide=case['unit_bytes'] == 2), image)
        callback = baselines()[case['operation']]
        result = callback(guest, guest, list(arguments), {'func_name': 'shlwapi.' + case['export']})
        observed = guest.mem_read(arguments[0], BUFFER_BYTES)
        _, expected = buffer_pair(case)
        yield dict(case=name, result=result, memory=observed.hex(),
                   differs=result != expected_result or observed != expected)
