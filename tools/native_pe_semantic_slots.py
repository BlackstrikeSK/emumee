"""Verify kernel32 TLS and FLS slots through submitted guests."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_slot_controls import EXPORTS, POINTER_RESULTS, SOURCE, WINDEFS, cases, frozen_controls, identity, run, \
    verify_case
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.slots.v1'
OUTPUT = 'semantic-slots'
REVIEW = ROOT / 'docs/native-pe/slot-contracts.md'
COUNT = 18
CONTROLS = 18
CHANGES = {
    'TlsAlloc': 'Take the lowest free index (Windows holds 0 and 16 first), clear only the caller\'s value there, '
                'leave the last error untouched and fail with ERROR_NOT_ENOUGH_MEMORY when all 1088 are used.',
    'TlsFree': 'Free only an allocated index, clearing its value in every thread with the last error untouched; '
               'anything else fails with ERROR_INVALID_PARAMETER.',
    'TlsGetValue': 'Return the calling thread\'s value for any index below 1088, allocated or not, with the last '
                   'error zero; larger indices fail with ERROR_INVALID_PARAMETER.',
    'TlsSetValue': 'Store the calling thread\'s value for any index below 1088, allocated or not, with the last '
                   'error untouched; larger indices fail with ERROR_INVALID_PARAMETER.',
    'FlsAlloc': 'Allocate by the installed chunked search from index 1, accept any callback pointer, keep stored '
                'values, leave the last error untouched and fail with ERROR_NOT_ENOUGH_MEMORY after 4079.',
    'FlsFree': 'Free only an allocated index, running its callback on the calling thread for every thread\'s '
               'non-null value, main thread first, with the last error untouched.',
    'FlsGetValue': 'Fail with ERROR_INVALID_PARAMETER until the thread\'s first successful FlsSetValue and for '
                   'indices outside 1 to 4079; otherwise return the value, allocated or not, with the error zero.',
    'FlsGetValue2': 'Return the value FlsGetValue would, or zero, and never touch the last error.',
    'FlsSetValue': 'Store the value for any index from 1 to 4079, allocated or not, giving the thread FLS storage, '
                   'with the last error untouched; other indices fail with ERROR_INVALID_PARAMETER.',
}


def proof_path(root):
    return root / f'qualified-semantic-slots-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    # The pinned speakeasy hooks keep a list per thread that grows from index 0, report success for every
    # free, set the last error on success and return 0x1000 from FlsGetValue2; every export and
    # architecture diverges.
    assert {(item['export'], item['architecture']) for item in frozen if item['diverges']} == {
        (export, architecture) for export in EXPORTS for architecture in ('x86', 'x64')}
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, ROOT / WINDEFS, Path(__file__).resolve(),
             *template_paths(root).values(), ROOT / 'tools/native_pe_slot_controls.py',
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
        assert load(proof) == json.loads(json.dumps(document)), 'slot seal differs'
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
    artifacts = [record(path) for path in (proof_path(root), ROOT / SOURCE, REVIEW)]
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in selected:
            continue
        names = selected[key]
        export = row['export']
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == (
            'stdcall', EXPORTS[export], 'pointer' if export in POINTER_RESULTS else 'u32'), dispatch
        assert {ref['source'] for ref in row['reference_sources']} == {SOURCE}
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-slots-{row["architecture"]}-{export}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned speakeasy kernel32 per-thread slot hooks, the installed x86 and x64 kernel32 running the '
                   'same two-thread scripts in a process without a C runtime, and contained guest checks',
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                        pointer_bytes=4 if row['architecture'] == 'x86' else 8),
            tests=names,
            negative_controls=[f'{name}: unallocated, reserved and out-of-range indices, values held by another '
                               'thread, FLS callbacks on free and thread exit, and the last error'
                               for name in names],
            artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(
            decision='Use the installed Windows TLS and FLS slot semantics', policy=record(REVIEW),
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
