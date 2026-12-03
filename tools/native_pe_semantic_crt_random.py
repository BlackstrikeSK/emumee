"""Verify msvcrt rand, srand and abs and ntdll RtlGetLastWin32Error through submitted guests."""

import argparse
import json
from pathlib import Path

from native_pe_crt_random_controls import EXPORTS, cases, frozen_controls, identity, run, verify_case
from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.crt-random.v1'
OUTPUT = 'semantic-crt-random'
REVIEW = ROOT / 'docs/native-pe/crt-random-contracts.md'
COUNT = 8
CONTROLS = 12
RETURNS = {'rand': 'u32', 'srand': 'void', 'abs': 'u32', 'RtlGetLastWin32Error': 'u32'}
# The pinned RtlGetLastWin32Error hook answers the last error, as Windows does.
MODEL = {'RtlGetLastWin32Error'}
CHANGES = {
    'rand': 'Answer the Microsoft CRT linear congruential sequence from a per-thread state that starts at seed 1, '
            'instead of a process-wide counter.',
    'srand': "Store the seed in the calling thread's generator state, leaving other threads alone.",
    'abs': 'Answer the absolute value of the 32-bit int argument, with abs(INT_MIN) == INT_MIN, ignoring the upper '
           'register bits on x64.',
}


def proof_path(root):
    return root / f'qualified-semantic-crt-random-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    # The pinned CRT hooks count rand calls up from 1, ignore srand and take abs of the raw register;
    # the pinned ntdll hook answers the last error.
    assert {(item['export'], item['architecture']) for item in frozen if item['diverges']} == {
        (export, architecture) for export in EXPORTS if export not in MODEL for architecture in ('x86', 'x64')}
    sources = {ROOT / source for *_, source in EXPORTS.values()}
    paths = {INVENTORY, REVIEW, *sources, Path(__file__).resolve(), *template_paths(root).values(),
             ROOT / 'tools/native_pe_crt_random_controls.py', ROOT / 'tools/native_pe_crt_string_reference.py'}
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
        assert load(proof) == json.loads(json.dumps(document)), 'CRT random seal differs'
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
        names = selected[key]
        export = row['export']
        _, argc, convention, source = EXPORTS[export]
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == (convention, argc, RETURNS[export])
        assert any(ref['source'] == source and ref['export'] == export and ref['argc'] == argc
                   for ref in row['reference_sources'])
        artifacts = [record(path) for path in (proof_path(root), ROOT / source, REVIEW)]
        intentional = export not in MODEL
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(
            semantic_status='verified_intentional_change' if intentional else 'verified_model',
            submitted_route='verified', behavioral_evidence=[dict(
                id=f'frozen-crt-random-{row["architecture"]}-{export}-v1',
                architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                oracle='Pinned speakeasy msvcrt and ntdll hooks, installed x86 and x64 msvcrt and ntdll vectors, '
                       'and contained guest checks',
                baseline=record(ROOT / source),
                limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                            pointer_bytes=4 if row['architecture'] == 'x86' else 8),
                tests=names,
                negative_controls=[f'{name}: per-thread sequences, reseeding, upper register bits, INT_MIN and '
                                   'the preserved last error' for name in names],
                artifacts=artifacts,
            )])
        if intentional:
            claim['accepted_deviation'] = dict(
                decision='Use the installed Microsoft CRT generator and abs semantics', policy=record(REVIEW),
                change=CHANGES[export])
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
