"""Qualify Windows console modes, code pages, screen data and output from submitted guests."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_console_output_controls import BINDINGS, FILL, SOURCE, cases, frozen_controls, run, verify_case
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.console-output.v1'
OUTPUT = 'semantic-console-output'
REVIEW = ROOT / 'docs/native-pe/console-output-contracts.md'


def key(case):
    return case['module'], case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-console-output-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    directory = root / OUTPUT
    bundle = root / 'bundle'
    selected = dict(cases())
    assert {path.name for path in directory.iterdir()} == selected.keys()
    headers = templates(root)
    receipt = load(bundle / 'rust-worker-build.json')
    controls = [verify_case(directory / name, case, headers[case['width']], receipt)
                for name, case in selected.items()]
    frozen = list(frozen_controls(root))
    assert {row['case'] for row in frozen} == selected.keys()
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, Path(__file__).resolve(), *template_paths(root).values(),
             ROOT / 'tools/native_pe_console_output_controls.py', ROOT / 'tools/native_pe_crt_string_reference.py'}
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    identities = {key(case) for case in selected.values()}
    assert len(identities) == len(controls) == 46
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'Console output seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=46, controls=46, fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    selected = {}
    for name, case in cases():
        selected.setdefault(key(case), []).append((name, case))
    artifacts = [record(path) for path in (proof_path(root), ROOT / SOURCE, REVIEW)]
    claims = []
    for row in ledger['entries']:
        identity = contract_key(row)
        if identity not in selected:
            continue
        probes = selected[identity]
        case = probes[0][1]
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        argc = BINDINGS[case['export']][1]
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', argc, 'u32')
        assert any(ref['source'] == SOURCE and ref['module'] == case['module']
                   and ref['export'] == case['export'] and ref['argc'] == argc for ref in row['reference_sources'])
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_model',
                     submitted_route='verified', behavioral_evidence=[dict(
            id=f"frozen-console-output-{case['architecture']}-{case['module']}-{case['export']}-v1",
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned console callbacks and contained screen, mode, encoding and output receipts',
            baseline=record(ROOT / SOURCE),
            limits=dict(buffer_bytes=len(FILL), max_instructions=BUDGET, timeout_us=TIMEOUT_US, pointer_bytes=case['width']),
            tests=[name for name, _ in probes],
            negative_controls=['Last-error sentinel and read or write bounds where the binding takes a buffer'],
            artifacts=artifacts,
        )])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == 46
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
