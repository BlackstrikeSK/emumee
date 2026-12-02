"""Verify the kernel32 local atom table through submitted x86 and x64 guests."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_atom_controls import EXPORTS, PINNED, SOURCE, cases, frozen_controls, identity, run, verify_case
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.local-atoms.v1'
OUTPUT = 'semantic-local-atoms'
REVIEW = ROOT / 'docs/native-pe/local-atom-contracts.md'
COUNT = 14
CONTROLS = 18


def proof_path(root):
    return root / f'qualified-semantic-local-atoms-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    # Every pinned callback diverges: integer names, length limits, slot reuse, buffer sizing and
    # the kept last error all differ.
    assert {(item['export'], item['architecture']) for item in frozen if item['diverges']} == {
        (export, architecture) for export in EXPORTS for architecture in ('x86', 'x64')}
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, *(ROOT / path for path in PINNED), Path(__file__).resolve(),
             *template_paths(root).values(), ROOT / 'tools/native_pe_atom_controls.py',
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
        assert load(proof) == json.loads(json.dumps(document)), 'Local-atom seal differs'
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
        argc, callback, width = EXPORTS[row['export']]
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', argc, 'u32')
        # The A and W exports share one width-dispatching speakeasy callback.
        assert any(ref['source'] == SOURCE and ref['module'] == 'kernel32' and ref['export'] == callback
                   and ref['argc'] == argc and ref['convention'] == 'stdcall'
                   and ref['character_width_dispatch'] == (width is not None)
                   for ref in row['reference_sources'])
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-local-atoms-{row["architecture"]}-{row["export"]}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned kernel32 atom callbacks, installed x86 and x64 kernel32 scripts '
                   'and contained guest checks',
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                        pointer_bytes=4 if row['architecture'] == 'x86' else 8),
            tests=names,
            negative_controls=[f'{name}: integer and malformed names, length limits, reference counts, '
                               'slot reuse, buffer sizes, null buffers, ignored upper bits and the kept last error'
                               for name in names],
            artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(
            decision='Use the installed Windows local atom table semantics', policy=record(REVIEW),
            change='Keep a 0x4000-slot local atom table with the integer, naming and error rules of kernel32.')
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
