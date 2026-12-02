"""Verify the ADVAPI32 SID helpers through submitted x86 and x64 guests."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_sid_helper_controls import BASELINE, EXPORTS, EXTENSION, cases, frozen_controls, identity, run, verify_case
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.sid-helpers.v1'
OUTPUT = 'semantic-sid-helpers'
REVIEW = ROOT / 'docs/native-pe/sid-helper-contracts.md'
COUNT = 20
# The pinned FreeSid callback already returns null and keeps the last error.
MODELS = {'FreeSid'}


def proof_path(root):
    return root / f'qualified-semantic-sid-helpers-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    divergent = {item['export'] for item in frozen if item['diverges']}
    assert divergent == set(EXPORTS) - MODELS, divergent
    assert all(not item['diverges'] for item in frozen if item['export'] in MODELS)
    paths = {INVENTORY, REVIEW, ROOT / BASELINE, ROOT / EXTENSION, Path(__file__).resolve(),
             *template_paths(root).values(), ROOT / 'tools/native_pe_sid_helper_controls.py',
             ROOT / 'tools/native_pe_crt_string_reference.py'}
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    identities = {identity(case) for case in selected.values()}
    assert len(identities) == COUNT and len(controls) == len(selected) == 36
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'SID helper seal differs'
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
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in selected:
            continue
        export = row['export']
        argc, pointer, source, _ = EXPORTS[export]
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc']) == ('stdcall', argc)
        assert dispatch['return_type'] == ('pointer' if pointer else 'u32')
        assert any(ref['source'] == source and ref['module'] == 'advapi32' and ref['export'] == export
                   and ref['argc'] == argc for ref in row['reference_sources'])
        tests = selected[key]
        model = export in MODELS
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_model' if model else 'verified_intentional_change',
                     submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-sid-helpers-{export}-{row["architecture"]}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned callbacks, installed x86 and x64 SID helpers and contained guest SID checks',
            baseline=record(ROOT / source),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                        pointer_bytes=8 if row['architecture'] == 'x64' else 4),
            tests=tests, negative_controls=[f'{tests[0]}: invalid counts, upper slot bits and preserved last error',
                                            *(f'{name}: native null-pointer fault' for name in tests[1:])],
            artifacts=[record(path) for path in (proof_path(root), ROOT / source, REVIEW)],
        )])
        if not model:
            claim['accepted_deviation'] = dict(
                decision='Use the installed Windows SID helper semantics', policy=record(REVIEW),
                change='Follow native counts, errors, field addresses and last-error handling.')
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
