"""Verify signed MulDiv arithmetic and the three-argument guest ABI."""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
MASK = (1 << 32) - 1
MIN, MAX = -(1 << 31), (1 << 31) - 1
VECTORS = (
    ('exact', 9, 4, 3, 12),
    ('round-down', 7, 1, 3, 2),
    ('round-up', 8, 1, 3, 3),
    ('positive-tie', 5, 1, 2, 3),
    ('negative-tie', -5, 1, 2, -3),
    ('negative-divisor', 5, 1, -2, -3),
    ('negative-multiplier-and-divisor', 5, -1, -2, 3),
    ('wide-product', MAX, MAX, MAX, MAX),
    ('wide-product-negative', MAX, MAX, MIN, -(MAX - 1)),
    ('highest-valid-negative', -1, MAX, 1, -MAX),
    ('reserved-minimum', MIN, 1, 1, -1),
    ('minimum-input-with-small-quotient', MIN, 1, 2, -1),
    ('minimum-multiplier-with-zero', 0, MIN, 2, 0),
    ('minimum-divisor', 1, 1, MIN, 0),
    ('overflow-positive', MAX, 2, 1, -1),
    ('overflow-negative', MAX, -2, 1, -1),
    ('zero-denominator', 0, MIN, 0, -1),
    ('zero-numerator', 0, MAX, -1, 0),
)


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        yield architecture, dict(module='kernel32', export='MulDiv', architecture=architecture, width=pointer_width)


def program(case, header):
    p = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    calls = []
    for name, a, b, c, expected in VECTORS:
        args = [value & MASK for value in (a, b, c)]
        if case['width'] == 8:
            args = [value | 0x517293B400000000 for value in args]
        p.call(0, [POISON])
        p.call(2, args)
        p.expect(expected & MASK)
        p.call(1, [])
        p.expect(POISON)
        calls.append(dict(name=name, arguments=args, result=expected & MASK))
    return p.finish(), calls


def frozen_controls():
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(INVENTORY.read_bytes())['sources'][SOURCE]
    callback = functions(SOURCE, raw, {'MulDiv'})['MulDiv']
    return [dict(name=name, frozen=callback(None, None, [a, b, c]), expected=expected)
            for name, a, b, c, expected in VECTORS]


def native_controls():
    fn = ctypes.WinDLL('kernel32', use_last_error=True).MulDiv
    fn.argtypes = [ctypes.c_int32] * 3
    fn.restype = ctypes.c_int32
    results = []
    for name, a, b, c, expected in VECTORS:
        ctypes.set_last_error(POISON)
        observed = fn(a, b, c)
        assert observed == expected and ctypes.get_last_error() == POISON
        results.append(dict(name=name, observed=observed, last_error=POISON))
    return results


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, vectors = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    events = [event for event in execution['api_events'] if event['api'] == 'kernel32.MulDiv']
    for event, vector in zip(events, vectors, strict=True):
        assert event['arguments'] == vector['arguments'] and event['result'] == vector['result'], (event, vector)
        assert event['last_error'] == POISON and not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events)


def run(output, fixtures, bundle, *, negative=False):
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
        if negative:
            facts = check_submitted(directory, sample, case['architecture'], receipt, None)
            assert facts['completion_reason'] == 'error' and facts['guest_entry_return'] is None
            assert facts['error'] == 'Unsupported Windows API: kernel32.MulDiv'
        else:
            assert completed.returncode == 0, (name, completed.stderr)
            verify_case(directory, case, header, receipt)
        print(f'{name} ' + ('caught the unmodeled contract' if negative else 'verified'), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--negative', action='store_true')
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(dict(frozen=frozen_controls(), native=native_controls()), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), negative=args.negative)
