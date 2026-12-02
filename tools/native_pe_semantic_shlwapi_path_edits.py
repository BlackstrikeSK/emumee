"""Verify SHLWAPI bounded path edits through the packaged guest worker."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_shlwapi_path_edit_controls import BUFFER_BYTES, cases, run, verify_case
from native_pe_shlwapi_path_edit_reference import SOURCE, frozen_controls
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.shlwapi-path-edits.v1'
OUTPUT = 'semantic-shlwapi-path-edits'
REVIEW = ROOT / 'docs/native-pe/shlwapi-path-edit-contracts.md'
CHANGES = {
    'PathAddBackslash': 'Return the terminator address, preserve empty paths, and enforce MAX_PATH.',
    'PathRemoveFileSpec': 'Preserve the drive or root prefix when removing the final path component.',
    'PathRenameExtension': 'Find the extension after the last backslash or space and enforce MAX_PATH.',
}


def key(case):
    return case['module'], case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-shlwapi-path-edits-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    identities = {key(case) for case in selected.values()}
    assert len(identities) == 12 and len(controls) == 84
    assert {key(selected[name]) for name, report in frozen.items() if report['differs']} == identities
    tools = ('native_pe_shlwapi_path_edit_controls.py', 'native_pe_shlwapi_path_edit_reference.py',
             'native_pe_shlwapi_path_void_controls.py')
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, Path(__file__).resolve(), *template_paths(root).values(),
             *(ROOT / 'tools' / name for name in tools)}
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'SHLWAPI path edit seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(controls), fingerprint=document['fingerprint'])))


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
        argc = len(case['inputs'])
        returned = 'pointer' if case['pointer'] else 'u32'
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', argc, returned)
        assert any(ref['source'] == SOURCE and ref['module'] == 'shlwapi'
                   and ref['export'] == case['operation'] and ref['argc'] == argc
                   and (ref['convention'] or 'stdcall') == 'stdcall' for ref in row['reference_sources'])
        negatives = [name for name, item in group.items() if item['negative']]
        assert negatives
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified',
                     behavioral_evidence=[dict(
            id=f'frozen-shlwapi-path-edit-{case["export"]}-{case["architecture"]}-v1',
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned SHLWAPI callbacks and guest checks of bounded native path behavior',
            baseline=record(ROOT / SOURCE),
            limits=dict(buffer_bytes=BUFFER_BYTES, max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                        pointer_bytes=case['width']),
            tests=list(group), negative_controls=negatives, artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(decision='Match bounded native SHLWAPI path edits',
                                           policy=record(REVIEW), change=CHANGES[case['operation']])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(groups) == 12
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
