"""Verify ADVAPI32 privilege value, name and display-name lookups through submitted guests."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_privilege_controls import BASELINE, EXPORTS, TOKENS, cases, frozen_controls, identity, run, verify_case
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.privilege-lookups.v1'
OUTPUT = 'semantic-privilege-lookups'
REVIEW = ROOT / 'docs/native-pe/privilege-lookup-contracts.md'
COUNT = 12
CONTROLS = 92
CHANGES = {
    'value': 'Open the named system first, answer ERROR_NO_SUCH_PRIVILEGE and a zero LUID for an unknown or null '
             'name, fault on a null LUID pointer and clear the last error on success.',
    'name': 'Open the named system first, answer RPC_X_NULL_REF_POINTER for a null LUID pointer and '
            'ERROR_NO_SUCH_PRIVILEGE for an unknown LUID, and size the buffer by the length plus terminator.',
    'display': 'Answer the English display text, store the thread UI language before the size check and answer '
               'ERROR_NO_SUCH_PRIVILEGE for an unknown or null name.',
}


def proof_path(root):
    return root / f'qualified-semantic-privilege-lookups-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    frozen = frozen_controls(root)
    # The pinned token hooks diverge for every export and architecture: they refuse every system
    # name, answer ERROR_INVALID_PARAMETER instead of faulting and report fixed display text.
    assert {(item['export'], item['architecture']) for item in frozen if item['diverges']} == {
        (export, architecture) for export in EXPORTS for architecture in ('x86', 'x64')}
    paths = {INVENTORY, REVIEW, ROOT / TOKENS, ROOT / BASELINE, Path(__file__).resolve(),
             *template_paths(root).values(), ROOT / 'tools/native_pe_privilege_controls.py',
             ROOT / 'tools/native_pe_crt_string_reference.py'}
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    identities = {identity(case) for case in selected.values()}
    assert len(identities) == COUNT and len(controls) == len(selected) == CONTROLS
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'Privilege-lookup seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=COUNT, controls=len(controls), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    selected = {}
    for name, case in cases():
        selected.setdefault(identity(case), []).append(name)
    artifacts = [record(path) for path in (proof_path(root), ROOT / TOKENS, ROOT / BASELINE, REVIEW)]
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in selected:
            continue
        names = selected[key]
        operation, argc, _ = EXPORTS[row['export']]
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', argc, 'u32')
        assert any(ref['source'] == TOKENS and ref['export'] == row['export'] and ref['argc'] == argc
                   for ref in row['reference_sources'])
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-privilege-lookups-{row["architecture"]}-{row["export"]}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned emumee token hooks, installed x86 and x64 advapi32 vectors and fault samples, '
                   'and contained guest checks',
            baseline=record(ROOT / TOKENS),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                        pointer_bytes=4 if row['architecture'] == 'x86' else 8),
            tests=names,
            negative_controls=[f'{name}: system names, unknown and null names or LUIDs, short and exact '
                               'capacities, null pointers, case folding, the language and the last error'
                               for name in names],
            artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(
            decision='Use the installed Windows privilege lookup semantics', policy=record(REVIEW),
            change=CHANGES[operation])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == COUNT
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
