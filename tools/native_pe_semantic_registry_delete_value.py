"""Verify exact registry value deletion bindings in the submitted worker."""

import argparse
import json
from pathlib import Path

from native_pe_m6 import build_gate
from native_pe_reg_delete_value_controls import ADVAPI, STATUSES, cases, frozen_controls, run, verify_case
from native_pe_registry_key_reference import INVENTORY, MANAGER, ROOT, SOURCE
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.registry-delete-value.v1'
OUTPUT = 'semantic-registry-delete-value'
REVIEW = ROOT / 'docs/native-pe/registry-delete-value-contracts.md'


def key(case):
    return 'advapi32', case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-registry-delete-value-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    directory = root / OUTPUT
    selected = dict(cases())
    assert {path.name for path in directory.iterdir()} == selected.keys()
    bundle = root / 'bundle'
    receipt = load(bundle / 'rust-worker-build.json')
    headers = templates(root)
    controls = [verify_case(directory / name, case, headers[case['width']], receipt)
                for name, case in selected.items()]
    frozen = {item['case']: item['statuses'] for item in frozen_controls()}
    assert frozen.keys() == selected.keys()
    assert all(status[1] == 0 and status[5] == 2 and status != list(STATUSES) for status in frozen.values())
    identities = {key(case) for case in selected.values()}
    paths = {INVENTORY, REVIEW, ROOT / ADVAPI, ROOT / MANAGER, ROOT / SOURCE,
             Path(__file__).resolve(), *template_paths(root).values()}
    paths.update(ROOT / 'tools' / name for name in (
        'native_pe_reg_delete_value_controls.py', 'native_pe_registry_key_reference.py',
        'native_pe_registry_value_reference.py', 'native_pe_registry_value_controls.py',
    ))
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    assert len(identities) == len(controls) == 4
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'Registry delete-value seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=4, controls=4, fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    selected = {key(case): (name, case) for name, case in cases()}
    artifacts = [record(path) for path in (proof_path(root), ROOT / ADVAPI, REVIEW)]
    claims = []
    for row in ledger['entries']:
        identity = contract_key(row)
        if identity not in selected:
            continue
        name, case = selected[identity]
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', 2, 'u32')
        assert any(ref['source'] == ADVAPI and ref['module'] == 'advapi32'
                   and ref['export'] == 'RegDeleteValue' and ref['argc'] == 2
                   and ref['character_width_dispatch'] for ref in row['reference_sources'])
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified',
                     behavioral_evidence=[dict(
            id=f'frozen-reg-delete-value-{name}-v1',
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned effective Advapi32 callback and contained registry state transitions',
            baseline=record(ROOT / ADVAPI),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US, pointer_bytes=case['width']),
            tests=[name], negative_controls=[f'{name}: invalid handle, read-only handle and missing value'],
            artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(decision='Enforce guest registry access and preserve default identity',
                                           policy=record(REVIEW),
                                           change='Require write access and delete the actual unnamed value on a null name.')
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == 4
    assert {contract_key(claim) for claim in claims} == selected.keys()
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
