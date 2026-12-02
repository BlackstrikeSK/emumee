"""Qualify caller-width process affinity masks from submitted guests."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_affinity_query_controls import EXPORT, FILL, SOURCE, cases, frozen_controls, run, verify_case
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.affinity-query.v1'
OUTPUT = 'semantic-affinity-query'
REVIEW = ROOT / 'docs/native-pe/affinity-query-contracts.md'


def key(case):
    return 'kernel32', case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-affinity-query-{fingerprint(runtime_snapshot(ROOT))}.json'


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
             ROOT / 'tools/native_pe_affinity_query_controls.py', ROOT / 'tools/native_pe_crt_string_reference.py'}
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    identities = {key(case) for case in selected.values()}
    assert len(identities) == 2 and len(controls) == 6
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'Affinity query seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=2, controls=6, fingerprint=document['fingerprint'])))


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
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', 3, 'u32')
        assert any(ref['source'] == SOURCE and ref['module'] == 'kernel32' and ref['export'] == EXPORT and ref['argc'] == 3
                   for ref in row['reference_sources'])
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change',
                     submitted_route='verified', behavioral_evidence=[dict(
            id=f"frozen-affinity-query-{case['architecture']}-{case['export']}-v1",
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned affinity callback and contained CPU mask, handle rights and buffer checks',
            baseline=record(ROOT / SOURCE),
            limits=dict(buffer_bytes=len(FILL), max_instructions=BUDGET, timeout_us=TIMEOUT_US, pointer_bytes=case['width']),
            tests=[name for name, _ in probes],
            negative_controls=['Guarded buffers, rights-free and unknown handles, null output and last error'],
            artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(decision='Report configured affinity on query-authorized handles',
                                           policy=record(REVIEW),
                                           change='Derive both masks from the configured CPU and validate both outputs.')
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == 2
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
