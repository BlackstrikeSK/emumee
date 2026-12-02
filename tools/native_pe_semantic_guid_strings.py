"""Verify exact Ole32 and Rpcrt4 GUID generation and string bindings."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_guid_controls import ABI, DEPENDENCIES, cases, frozen_controls, run, source, verify_case
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.guid-strings.v1'
OUTPUT = 'semantic-guid-strings'
REVIEW = ROOT / 'docs/native-pe/guid-string-contracts.md'
CHANGES = {
    'CoCreateGuid': 'Emit distinct synthetic GUIDs and report invalid output pointers.',
    'UuidCreate': 'Emit repeatable version-4-shaped GUIDs and report invalid output pointers.',
    'StringFromCLSID': 'Initialize the allocated UTF-16 output and publish its guest pointer.',
    'UuidToStringA': 'Allocate and publish a null-terminated string using the Windows GUID field order.',
}


def key(case):
    return case['module'], case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-guid-strings-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    frozen = {item['case']: item for item in frozen_controls()}
    assert frozen.keys() == selected.keys()
    identities = {key(case) for case in selected.values()}
    paths = {INVENTORY, REVIEW, Path(__file__).resolve(), *template_paths(root).values(),
             ROOT / 'tools/native_pe_guid_controls.py', ROOT / 'tools/native_pe_crt_string_reference.py'}
    paths.update(ROOT / source(case['module']) for case in selected.values())
    paths.update(ROOT / path for path in DEPENDENCIES)
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    assert len(identities) == len(controls) == 8
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'GUID seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=8, controls=8, fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    selected = {key(case): (name, case) for name, case in cases()}
    claims = []
    for row in ledger['entries']:
        identity = contract_key(row)
        if identity not in selected:
            continue
        name, case = selected[identity]
        export = case['export']
        baseline = source(case['module'])
        argc = ABI[export]
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', argc, 'u32')
        assert any(ref['source'] == baseline and ref['module'] == case['module']
                   and ref['export'] == export and ref['argc'] == argc for ref in row['reference_sources'])
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified',
                     behavioral_evidence=[dict(
            id=f'frozen-guid-strings-{name}-v1',
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned COM/RPC callbacks and exact submitted output layout, bytes and last error',
            baseline=record(ROOT / baseline),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US, pointer_bytes=case['width']),
            tests=[name], negative_controls=[f'{name}: null argument and unchanged surrounding bytes'],
            artifacts=[record(path) for path in (proof_path(root), ROOT / baseline, REVIEW)],
        )])
        claim['accepted_deviation'] = dict(decision='Use bounded synthetic GUID contracts',
                                           policy=record(REVIEW), change=CHANGES[export])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == 8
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
