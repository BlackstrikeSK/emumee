"""Qualify caller-width Kernel32 SYSTEM_INFO output from submitted guests."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_system_info_controls import SOURCE, cases, expected, frozen_controls, run, verify_case
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.system-info.v1'
OUTPUT = 'semantic-system-info'
REVIEW = ROOT / 'docs/native-pe/system-info-contracts.md'


def key(case):
    return 'kernel32', case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-system-info-{fingerprint(runtime_snapshot(ROOT))}.json'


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
    frozen = list(frozen_controls())
    assert {row['case'] for row in frozen} == selected.keys()
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, Path(__file__).resolve(), *template_paths(root).values(),
             ROOT / 'tools/native_pe_system_info_controls.py', ROOT / 'tools/native_pe_crt_string_reference.py'}
    for location in (bundle, directory):
        paths.update(path for path in location.rglob('*') if path.is_file())
    identities = {key(case) for case in selected.values()}
    assert len(identities) == 4 and len(controls) == 16
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'System information seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=4, controls=16, fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    selected = {}
    frozen = {row['case']: row['layout'] for row in frozen_controls()}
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
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', 1, 'void')
        assert any(ref['source'] == SOURCE and ref['module'] == 'kernel32' and ref['export'] == case['export']
                   for ref in row['reference_sources'])
        changed = any(expected(probe).hex() != frozen[name] for name, probe in probes)
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change' if changed else 'verified_model',
                     submitted_route='verified', behavioral_evidence=[dict(
            id=f"frozen-system-info-{case['architecture']}-{case['export']}-v1",
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned CPU override and contained caller-width structure and persona checks',
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US, pointer_bytes=case['width']),
            tests=[name for name, _ in probes],
            negative_controls=['Guard bytes after the structure, caller-width affinity limit and last-error sentinel'],
            artifacts=artifacts,
        )])
        if changed:
            claim['accepted_deviation'] = dict(decision='Report AMD64 processor type for AMD64 architecture',
                                               policy=record(REVIEW),
                                               change='Use processor type 8664 for AMD64 results.')
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == 4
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
