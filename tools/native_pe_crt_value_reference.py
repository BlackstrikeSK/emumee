"""Observe the frozen callbacks selected for scalar CRT qualification."""

import ast
from functools import cache
import hashlib
import json
from types import MethodType, SimpleNamespace

from native_pe_crt_secure_string_reference import SecureGuest
from native_pe_crt_string_reference import CRT, EXTENSION, INVENTORY, ROOT, functions
from native_pe_crt_value_controls import controls, program
from native_pe_semantic_winstrings import templates


EXTENSIONS = {'_ultow': '_ultow', '_strupr': '_strupr', '_wcsupr': '_wcsupr', 'towupper': '_towupper'}
WRITE = 0x04


@cache
def callbacks():
    inventory = json.loads(INVENTORY.read_bytes())
    baseline, extension = ((ROOT / path).read_bytes() for path in (CRT, EXTENSION))
    assert hashlib.sha256(baseline).hexdigest() == inventory['sources'][CRT]
    assert hashlib.sha256(extension).hexdigest() == inventory['sources'][EXTENSION]
    names = {case['export'] for _, case in controls()} - EXTENSIONS.keys()
    tree = ast.parse(baseline)
    effective = {node.name: node for node in ast.walk(tree)
                 if isinstance(node, ast.FunctionDef) and node.name in names}
    assert effective.keys() == names
    for name, node in effective.items():
        assert any(ref['source'] == CRT and ref['export'] == name and ref['line'] == node.lineno
                   for ref in inventory['entries'])
        node.decorator_list.clear()
        for argument in node.args.args:
            argument.annotation = None
    env = {}
    exec(compile(ast.Module(body=list(effective.values()), type_ignores=[]), CRT, 'exec'), env)
    common = SimpleNamespace(PERM_MEM_WRITE=WRITE)
    overrides = functions(EXTENSION, extension, set(EXTENSIONS.values()), {
        'common': common, '_MAX_FORMAT_CHARS': 8192,
    })
    return {name: env[name] for name in names}, overrides


class ScalarGuest(SecureGuest):
    def __init__(self, case, image):
        super().__init__(case, image)
        self.scalar, self.overrides = callbacks()
        for name, callback in self.overrides.items():
            setattr(self, name, MethodType(callback, self))

    def get_address_map(self, address):
        if self.permits_write(address, 1):
            return SimpleNamespace(base=self.base + 0x2000, size=0x5000, free=False, prot=WRITE)
        return None

    def invoke(self, export, args):
        self.unsupported.clear()
        if export in EXTENSIONS:
            return self.overrides[EXTENSIONS[export]](self, self, 'msvcrt.' + export, None, list(args))
        return self.scalar[export](self, self, list(args))


def observations(root):
    headers = templates(root)
    for name, case in controls():
        image, expected = program(case, headers[case['width']])
        guest = ScalarGuest(case, image)
        results = []
        for call in expected:
            try:
                result = guest.invoke(case['export'], call['arguments'])
            except (MemoryError, UnicodeError):
                result = None
            if result is not None and case['group'] in ('compare', 'scalar'):
                result &= 0xffffffff
            memory = call['memory']
            actual = None if memory is None else guest.mem_read(call['destination'], len(memory) // 2).hex()
            results.append(dict(result=result, memory=actual, diagnostics=list(guest.unsupported)))
        yield dict(case=name, results=results, expected=expected)
