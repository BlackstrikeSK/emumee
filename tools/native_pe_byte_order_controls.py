"""Verify Winsock byte-order helpers through named and numbered guest imports."""

import argparse
import ast
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe, packed


SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/ws2_32.py'
EXPORTS = {'htonl': (8, 32), 'htons': (9, 16), 'ntohl': (14, 32), 'ntohs': (15, 16)}
UPPER = 0x517293B400000000
HELPERS = ('SetLastError', 'GetLastError')
# The x86 stack slot is a full DWORD, so the 16-bit helpers also receive the
# upper half of the slot. Only the typed width is significant to Windows.
VECTORS = {
    32: (('ordered', 0x12345678), ('zero', 0), ('all-set', 0xFFFFFFFF),
         ('sign-and-low', 0x80000001), ('palindrome', 0xA55AA55A)),
    16: (('ordered', 0x1234), ('zero', 0), ('all-set', 0xFFFF), ('sign', 0x8000),
         ('upper-dword-bits', 0xABCD1234), ('upper-only', 0xFFFF0000)),
}


def swap(value, bits):
    return int.from_bytes((value & ((1 << bits) - 1)).to_bytes(bits // 8, 'little'), 'big')


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for export, (ordinal, bits) in EXPORTS.items():
            for route in ('name', 'ordinal'):
                yield f'{architecture}-{export}-{route}', dict(
                    module='ws2_32', export=export, ordinal=ordinal, route=route, bits=bits,
                    architecture=architecture, width=width)


def identity(case):
    export = case['export'] if case['route'] == 'name' else f'#{case["ordinal"]}'
    return 'ws2_32', export, 'function', case['architecture']


def vectors(case):
    for label, value in VECTORS[case['bits']]:
        argument = value | UPPER if case['width'] == 8 else value
        yield label, argument, swap(value, case['bits'])


def program(case, header):
    p = Probe(case, header, helpers=HELPERS)
    if case['route'] == 'ordinal':
        slot = p.slots[len(HELPERS)]
        thunk = packed((1 << (p.width * 8 - 1)) | case['ordinal'], p.width)
        for table in (0x2080, 0x2180):
            p.write(table + slot * p.width, thunk)
    calls = []
    for label, argument, expected in vectors(case):
        p.call(0, [POISON])
        p.call(len(HELPERS), [argument])
        p.expect(expected)
        p.call(1, [])
        p.expect(POISON)
        calls.append(dict(name=label, arguments=[argument], result=expected))
    return p.finish(), calls


def frozen_callbacks():
    raw = (ROOT / SOURCE).read_bytes()
    inventory = json.loads(INVENTORY.read_bytes())
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    tree = ast.parse(raw)
    # Bind the helpers through the frozen module's own import statement.
    imports = [node for node in tree.body if isinstance(node, ast.ImportFrom) and node.module == 'socket']
    assert len(imports) == 1 and set(EXPORTS) <= {alias.name for alias in imports[0].names}
    nodes = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name in EXPORTS]
    assert len(nodes) == len(EXPORTS)
    declared = {row['export']: row for row in inventory['entries']
                if row['module'] == 'ws2_32' and row['export'] in EXPORTS and row['source'] == SOURCE}
    assert declared.keys() == EXPORTS.keys()
    for node in nodes:
        row = declared[node.name]
        assert node.lineno == row['line'] and (row['argc'], row['ordinal']) == (1, EXPORTS[node.name][0])
        node.decorator_list.clear()
        for argument in node.args.args:
            argument.annotation = None
    # Like the frozen class body, the methods resolve the helper names in the
    # module globals rather than in the namespace that holds the methods.
    module, methods = {}, {}
    exec(compile(ast.Module(body=imports, type_ignores=[]), SOURCE, 'exec'), module)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), SOURCE, 'exec'), module, methods)
    return {name: methods[name] for name in EXPORTS}


def frozen_controls():
    callbacks = frozen_callbacks()
    results = []
    for _, case in cases():
        if case['route'] != 'name':
            continue
        for label, argument, expected in vectors(case):
            try:
                observed, error = callbacks[case['export']](None, None, [argument]), None
            except OverflowError as exc:
                observed, error = None, f'{type(exc).__name__}: {exc}'
            results.append(dict(architecture=case['architecture'], export=case['export'], name=label,
                                argument=argument, frozen=observed, error=error, expected=expected))
    return results


def native_controls():
    library = ctypes.WinDLL('ws2_32')
    results = []
    for export, (ordinal, bits) in EXPORTS.items():
        for route, function in (('name', getattr(library, export)), ('ordinal', library[ordinal])):
            function.argtypes = [ctypes.c_uint64]
            function.restype = ctypes.c_uint32 if bits == 32 else ctypes.c_uint16
            for label, value in VECTORS[bits]:
                for argument in (value, value | UPPER):
                    observed = function(argument)
                    assert observed == swap(value, bits), (export, route, label, argument, observed)
                    results.append(dict(export=export, route=route, name=label, argument=argument,
                                        observed=observed))
    return results


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, calls = program(case, header)
    assert sample.read_bytes() == image
    # Both thunk tables name the import only by ordinal on the numbered route.
    probe = Probe(case, header, helpers=HELPERS)
    slot = probe.slots[len(HELPERS)]
    width = case['width']
    for table in (0x2080, 0x2180):
        raw = table - 0xe00 + slot * width
        thunk = int.from_bytes(image[raw:raw + width], 'little')
        flag = 1 << (8 * width - 1)
        assert (thunk == flag | case['ordinal']) == (case['route'] == 'ordinal'), (case, hex(thunk))
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    helpers = {f'kernel32.{name}' for name in HELPERS}
    events = [event for event in execution['api_events'] if event['api'] not in helpers]
    for event, call in zip(events, calls, strict=True):
        # The runtime reports the numbered import under its canonical name.
        assert event['api'] == f'ws2_32.{case["export"]}', event
        assert event['arguments'] == call['arguments'] and event['result'] == call['result'], (event, call)
        assert event['last_error'] == POISON and not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events)


def run(output, fixtures, bundle):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        directory = output / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--max-instructions', str(BUDGET),
            '--timeout-us', str(TIMEOUT_US)], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.stderr)
        verify_case(directory, case, header, receipt)
        print(f'{name} verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(dict(frozen=frozen_controls(), native=native_controls()), indent=1))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve())
