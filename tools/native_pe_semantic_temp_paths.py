"""Qualify guest temporary directories and deterministic temporary files."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, READER, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_temp_controls import cases
from native_pe_temp_reference import KERNEL32, VFS, observations
from native_pe_temp_submission import observe, run
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.temp-paths.v1'
OUTPUT = 'semantic-temp-paths'
REVIEW = ROOT / 'docs/native-pe/temp-path-contracts.md'


def key(case):
    return case['module'], case['export'], 'function', case['architecture']


def temporary_file(case):
    return case['export'].startswith('GetTempFileName')


def proof_path(root):
    return root / f'qualified-semantic-temp-paths-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    differences = {name for name, item in frozen.items()
                   if any(actual['failure'] or any(actual[field] != expected[field]
                          for field in ('result', 'last_error', 'memory'))
                          for actual, expected in zip(item['observed'], item['expected'], strict=True))}
    assert differences == {name for name, case in selected.items() if temporary_file(case)}
    tools = ('native_pe_temp_controls.py', 'native_pe_temp_reference.py', 'native_pe_temp_submission.py')
    paths = {INVENTORY, REVIEW, DECISION, *template_paths(root).values(),
             *(ROOT / path for path in (VFS, KERNEL32, READER)), *(ROOT / 'tools' / name for name in tools)}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted({key(case) for case in selected.values()})],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == json.loads(json.dumps(document)), 'Temporary paths proof differs'
    else:
        assert not destination.exists(), 'Preserve sealed evidence'
        atomic_write(destination, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(document['contract_identities']), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    policy = load(DECISION)
    groups = {}
    for name, case in cases():
        groups.setdefault(key(case), {})[name] = case
    claims = []
    for row in ledger['entries']:
        identity = contract_key(row)
        if identity not in groups:
            continue
        group = groups[identity]
        case = next(iter(group.values()))
        file = temporary_file(case)
        source = KERNEL32 if file else VFS
        assert source in {item['source'] for item in row['reference_sources']}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == (
            'stdcall', 4 if file else 2, 'u32')
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change' if file else 'verified_model',
                     submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-temp-{case["export"]}-{case["architecture"]}-v1',
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned temp path and naming callbacks with checked guest outputs and file existence',
            baseline=record(ROOT / source), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=list(group), negative_controls=[name for name, item in group.items()
                                                   if item['profile'] in ('relative', 'denied')],
            artifacts=[record(path) for path in (proof_path(root), ROOT / source, REVIEW, DECISION)],
        )])
        if file:
            claim['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'], policy=record(DECISION),
                change='Use deterministic names and create an empty guest file only when choosing a unique suffix.')
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(groups) == 8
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
