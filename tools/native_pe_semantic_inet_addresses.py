"""Verify the Winsock text-address helpers through submitted x86 and x64 guests."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_inet_controls import EXPORTS, PINNED, SOURCE, cases, frozen_controls, identity, run, verify_case
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.inet-addresses.v1'
OUTPUT = 'semantic-inet-addresses'
REVIEW = ROOT / 'docs/native-pe/inet-address-contracts.md'
COUNT = 12


def proof_path(root):
    return root / f'qualified-semantic-inet-addresses-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    # Every pinned callback diverges: no WSAStartup-free errors, no IPv6 and no native last error.
    assert {(item['export'], item['architecture']) for item in frozen if item['diverges']} == {
        (export, architecture) for export in EXPORTS for architecture in ('x86', 'x64')}
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, *(ROOT / path for path in PINNED), Path(__file__).resolve(),
             *template_paths(root).values(), ROOT / 'tools/native_pe_inet_controls.py',
             ROOT / 'tools/native_pe_crt_string_reference.py'}
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    identities = {identity(case) for case in selected.values()}
    assert len(identities) == COUNT and len(controls) == len(selected) == COUNT
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'Text-address seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=COUNT, controls=len(controls), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    selected = {identity(case): (name, case) for name, case in cases()}
    artifacts = [record(path) for path in (proof_path(root), ROOT / SOURCE, REVIEW)]
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in selected:
            continue
        name, case = selected[key]
        ordinal, argc, pointer = EXPORTS[case['export']]
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc']) == ('stdcall', argc)
        assert dispatch['return_type'] == ('pointer' if pointer else 'u32')
        assert any(ref['source'] == SOURCE and ref['module'] == 'ws2_32' and ref['export'] == case['export']
                   and ref['argc'] == argc and (ordinal is None or ref['ordinal'] == ordinal)
                   and (ref['convention'] or 'stdcall') == 'stdcall'
                   for ref in row['reference_sources'])
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-inet-addresses-{name}-v1',
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned Winsock callbacks, installed x86 and x64 ws2_32 vectors and contained guest checks',
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US, pointer_bytes=case['width']),
            tests=[name],
            negative_controls=[f'{name}: malformed text, null pointers, short buffers, unsupported families '
                               'and the preserved or cleared last error'],
            artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(
            decision='Use the installed Windows text-address semantics', policy=record(REVIEW),
            change='Parse and format as the installed ws2_32 and ntdll do, without requiring WSAStartup.')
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
