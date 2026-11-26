"""Qualify the frozen MSVCRT floating hooks using the existing ABI replay."""
import argparse
import json
import math
from pathlib import Path
import struct

from native_pe_abi_reference import capture
from native_pe_m6 import build_gate
from native_pe_semantic_strlen import load, record
from native_pe_staging_seal import binding
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = next(path for path in Path(__file__).resolve().parents if (path/'Cargo.toml').exists())
CORPUS = ROOT / 'rust/api-parity/abi-float-reference.json'
SOURCE = ROOT / '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/msvcrt.py'
DOCUMENTATION = ROOT / 'docs/native-pe/floating-math-contracts.md'
OUTPUT = 'qualification'
PROFILE = 'emumee.native-semantic.crt-float.v1'
TESTS = (
    'api::crt_math::tests::abi_floating_math_matches_isolated_frozen_handler_vectors',
    'pe_abi_tests::submitted_abi_imports_and_callbacks_are_independently_qualified',
)
SPECS = {
    'Pow': ('pow', (2.0, 3.0), 8.0),
    'Floor': ('floor', (-1.25,), -2.0),
    'FloorZero': ('floor', (-0.0,), 0.0),
    'Sin': ('sin', (0.0,), 0.0),
    'SinZero': ('sin', (-0.0,), -0.0),
    'PowDomain': ('pow', (-2.0, 0.5), 'complex result'),
    'PowZero': ('pow', (0.0, -1.0), 'negative power'),
    'PowOverflow': ('pow', (1e308, 2.0), 'overflow'),
    'FloorNan': ('floor', (math.nan,), 'nonfinite'),
    'FloorInfinity': ('floor', (math.inf,), 'nonfinite'),
    'SinInfinity': ('sin', (-math.inf,), 'domain error'),
}


def bits(number):
    return struct.unpack('<Q', struct.pack('<d', number))[0]


def controls():
    frozen = load(CORPUS)
    assert capture(SOURCE) == frozen
    assert len(frozen['vectors']) == 143
    vectors = {(row['api'], tuple(int(value, 16) for value in row['arguments'])): row
               for row in frozen['vectors']}
    controls = {}
    for architecture in ('x86', 'x64'):
        for label, (export, values, expected) in SPECS.items():
            arguments = [bits(value) for value in values]
            oracle = vectors.get((export, tuple(arguments)))
            if isinstance(expected, str):
                assert oracle is not None and 'error' in oracle
                result = None
            else:
                result = bits(expected)
                if oracle is None:
                    assert label == 'Floor' and result == bits(float(math.floor(values[0])))
                else:
                    assert int(oracle['result'], 16) == result
            name = f'{architecture.upper()}-abi-{label}'
            controls[name] = dict(export=export, architecture=architecture, arguments=arguments,
                                  expected=result, error=expected if result is None else None)
    return controls


def observations(root, name, case):
    source = root/'fixtures-final'/name/'abi.exe'
    output = root/OUTPUT/name
    manifest = binding(output, source)
    receipt = load(root/'bundle/rust-worker-build.json')
    assert manifest['bundle_receipt'] == receipt and manifest['source_tree_sha256'] == receipt['source_tree_sha256']
    execution = manifest['result']['execution']
    assert execution['architecture'] == case['architecture'] and execution['api_events_omitted'] == 0
    assert execution['configuration']['initialized'] and not execution['configuration']['generated_only']
    event, = execution['api_events']
    assert event['api'] == f'msvcrt.{case["export"]}'
    assert not event['pending'] and event['last_error'] == 0
    assert event['arguments'] == case['arguments'] and event['result'] == case['expected']
    if case['error']:
        assert case['error'] in event['error'] and execution['error'] == event['error']
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
    else:
        assert execution['error'] is None and event['error'] is None
        assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    stop = load(output/'worker-stop.json')
    assert stop['cleanup'] == 'restored' and stop['worker']['reason'] == 'exited'
    return dict(case=name, **case)


def proof_path(root):
    return root/f'qualified-semantic-crt-float-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    test_run, = [run for run in load(index)['runs'] if run['suite'] == 'rust-tests']
    assert test_run['exit_code'] == 0
    log = (ROOT/test_run['log']).read_text(encoding='utf-8')
    assert all(f'test {name} ... ok' in log for name in TESTS)
    cases = controls()
    observed = [observations(root,name,case) for name,case in cases.items()]
    paths = {CORPUS, SOURCE, DOCUMENTATION}
    for name in cases:
        paths.add(root/'fixtures-final'/name/'abi.exe')
        paths.update(path for path in (root/OUTPUT/name).rglob('*') if path.is_file())
    paths.update(path for path in (root/'bundle').iterdir() if path.is_file())
    identities = sorted({('msvcrt', case['export'], 'function', case['architecture'])
                         for case in cases.values()})
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root/'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in identities], controls=observed,
                    oracle_observations=143, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    path = proof_path(root)
    if check:
        assert load(path) == document, 'Floating contract proof differs'
    else:
        assert not path.exists(), 'Preserve sealed evidence'
        atomic_write(path, json.dumps(document,indent=2)+'\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(observed), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Use atomic family publication'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    cases = controls()
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        related = [(name,case) for name,case in cases.items()
                   if key == ('msvcrt', case['export'], 'function', case['architecture'])]
        if not related:
            continue
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['return_type'] == 'f64' and dispatch['convention'] == 'float'
        assert {len(case['arguments']) for _,case in related} == {dispatch['argc']}
        claim = {field:row[field] for field in ('module','export','kind','architecture','source_fingerprint')}
        claim.update(semantic_status='verified_model', submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'frozen-{row["export"]}-float-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='143 frozen numerical observations, actual x87/XMM return and domain/overflow failure controls',
                         baseline=record(CORPUS), limits=dict(value_bits=64, argument_count=dispatch['argc']),
                         tests=[*TESTS, *(name for name,_ in related)],
                         negative_controls=[name for name,case in related if case['error']],
                         artifacts=[record(path) for path in (proof_path(root),CORPUS,SOURCE,DOCUMENTATION)],
                     )])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == 6
    return claims


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--source-index', type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--seal', action='store_true')
    modes.add_argument('--check', action='store_true')
    args = parser.parse_args()
    seal(args.root.resolve(), args.source_index.resolve(), check=args.check)
