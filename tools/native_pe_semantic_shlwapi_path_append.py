"""Verify the frozen path join on the submitted PathAppend A and W routes."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_shlwapi_path_append_controls import SOURCE, cases, frozen_controls, run, verify_case
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.shlwapi-path-append.v1'
OUTPUT = 'semantic-shlwapi-path-append'
REVIEW = ROOT / 'docs/native-pe/shlwapi-path-append-contracts.md'


def key(case):
    return 'shlwapi', case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-shlwapi-path-append-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    frozen = {report['case']: report for report in frozen_controls(root)}
    assert frozen.keys() == selected.keys()
    for control in controls:
        name = control['case']
        expected = 0 if frozen[name]['result'] == 'inaccessible_child' else 1
        assert control['event']['result'] == expected and control['output'] == frozen[name]['output']
    identities = {key(case) for case in selected.values()}
    assert len(identities) == 4 and len(controls) == 40
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, Path(__file__).resolve(), *template_paths(root).values(),
             ROOT / 'tools/native_pe_shlwapi_path_append_controls.py',
             ROOT / 'tools/native_pe_shlwapi_path_void_controls.py'}
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'SHLWAPI path append seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=4, controls=40, fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    groups = {}
    for name, case in cases():
        groups.setdefault(key(case), {})[name] = case
    artifacts = [record(path) for path in (proof_path(root), ROOT / SOURCE, REVIEW)]
    claims = []
    for row in ledger['entries']:
        identity = contract_key(row)
        if identity not in groups:
            continue
        group = groups[identity]
        case = next(iter(group.values()))
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', 2, 'u32')
        assert any(ref['source'] == SOURCE and ref['module'] == 'shlwapi' and ref['export'] == 'PathAppend'
                   and ref['argc'] == 2 and ref['character_width_dispatch'] for ref in row['reference_sources'])
        negatives = [name for name, item in group.items() if item['child'] is None]
        assert len(negatives) == 1
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-shlwapi-path-append-{case["export"]}-{case["architecture"]}-v1',
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned SHLWAPI join and contained checks of exact output bytes and statuses',
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US, pointer_bytes=case['width']),
            tests=list(group), negative_controls=negatives, artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(decision='Bound the guest join and handle a null child',
                                           policy=record(REVIEW),
                                           change='Return failure without mutating the destination for a null child.')
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(groups) == 4
    assert {contract_key(claim) for claim in claims} == groups.keys()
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
