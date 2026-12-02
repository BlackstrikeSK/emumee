"""Qualify bounded guest environment variables and snapshot ownership."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, READER, ROOT
from native_pe_environment_controls import cases
from native_pe_environment_reference import ENV, KERNEL32, SUPPORT, observations
from native_pe_environment_submission import observe, run
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.environment.v1'
OUTPUT = 'semantic-environment'
REVIEW = ROOT / 'docs/native-pe/environment-contracts.md'
CHANGES = {
    'GetEnvironmentStrings': 'Return read-only process-owned snapshots with dedicated matching release calls.',
    'SetEnvironmentVariable': 'Delete existing variables for NULL values and validate guest input before mutation.',
    'ExpandEnvironmentStrings': 'Expand every reference once and check the required size before writing any bytes.',
}


def family(case):
    return case['export'].removesuffix('A').removesuffix('W')


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-environment-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    output = root / OUTPUT
    selected = dict(cases())
    assert {item.name for item in output.iterdir()} == selected.keys()
    receipt = load(root / 'bundle/rust-worker-build.json')
    headers = templates(root)
    controls = [observe(output / name, case, headers[case['width']], receipt) for name, case in selected.items()]
    frozen = {item['case']: item for item in observations(root)}
    assert frozen.keys() == selected.keys()
    difference = {name for name, item in frozen.items()
                  if any(actual.get('protections') == 6 or actual['failure']
                         or any(actual[field] != expected[field] for field in ('result', 'last_error', 'memory'))
                         for actual, expected in zip(item['observed'], item['expected'], strict=True))}
    assert difference == {name for name, case in selected.items() if family(case) in CHANGES}
    tools = ('native_pe_environment_controls.py', 'native_pe_environment_reference.py',
             'native_pe_environment_submission.py')
    paths = {INVENTORY, REVIEW, DECISION, *template_paths(root).values(),
             *(ROOT / path for path in (ENV, KERNEL32, READER, *SUPPORT)),
             *(ROOT / 'tools' / name for name in tools)}
    for directory in (root / 'bundle', output):
        paths.update(item for item in directory.rglob('*') if item.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(identity(case)) for _, case in sorted(selected.items(),
                        key=lambda item: identity(item[1]))],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == json.loads(json.dumps(document)), 'Environment seal differs'
    else:
        assert not destination.exists(), 'Preserve sealed evidence'
        atomic_write(destination, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(selected), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    policy = load(DECISION)
    selected = {identity(case): (name, case) for name, case in cases()}
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in selected:
            continue
        name, case = selected[key]
        operation = family(case)
        export = case['export']
        source = KERNEL32 if operation in ('SetEnvironmentVariable', 'ExpandEnvironmentStrings') or export == 'FreeEnvironmentStrings' else ENV
        assert source in {declaration['source'] for declaration in row['reference_sources']}
        expected = {'GetEnvironmentVariable': (3, 'u32'), 'SetEnvironmentVariable': (2, 'u32'),
                    'ExpandEnvironmentStrings': (3, 'u32'), 'GetEnvironmentStrings': (0, 'pointer'),
                    'FreeEnvironmentStrings': (1, 'u32')}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == 'stdcall'
        assert (dispatch['argc'], dispatch['return_type']) == expected[operation]
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change' if operation in CHANGES else 'verified_model',
                     submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-environment-{name}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned environment callbacks, contained ABI and checked output, environment and snapshot state',
            baseline=record(ROOT / source), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=[name], negative_controls=[name],
            artifacts=[record(path) for path in (proof_path(root), ROOT / source, REVIEW, DECISION)],
        )])
        if operation in CHANGES:
            claim['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                policy=record(DECISION), change=CHANGES[operation])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == 22
    return claims


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--source-index', type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ('run', 'seal', 'check'):
        modes.add_argument(f'--{mode}', action='store_true')
    args = parser.parse_args()
    root, index = args.root.resolve(), args.source_index.resolve()
    if args.run:
        build_gate(root, index)
        run(root / OUTPUT, root, root / 'bundle')
    else:
        seal(root, index, check=args.check)
