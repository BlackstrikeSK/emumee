"""Qualify the exact counted computer and user-name registrations."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_identity_name_controls import cases
from native_pe_identity_name_reference import SOURCE, observations
from native_pe_identity_name_submission import observe, run
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.identity-names.v1'
OUTPUT = 'semantic-identity-names'
REVIEW = ROOT / 'docs/native-pe/identity-name-contracts.md'


def key(case):
    return case['module'], case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-identity-names-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    directory = root / OUTPUT
    selected = dict(cases())
    assert {path.name for path in directory.iterdir()} == selected.keys()
    receipt = load(root / 'bundle/rust-worker-build.json')
    headers = templates(root)
    controls = [observe(directory / name, case, headers[case['width']], receipt)
                for name, case in selected.items()]
    frozen = {item['case']: item for item in observations(root)}
    assert frozen.keys() == selected.keys()
    for report in frozen.values():
        for observed, expected in zip(report['observed'], report['expected'], strict=True):
            assert observed == {field: expected[field] for field in ('result', 'last_error', 'memory')}
    tools = ('native_pe_identity_name_controls.py', 'native_pe_identity_name_reference.py',
             'native_pe_identity_name_submission.py')
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, *template_paths(root).values(),
             *(ROOT / 'tools' / name for name in tools)}
    for source in (root / 'bundle', directory):
        paths.update(path for path in source.rglob('*') if path.is_file())
    identities = {key(case) for case in selected.values()}
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'Identity name seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(controls), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    groups = {}
    for name, case in cases():
        groups.setdefault(key(case), {})[name] = case
    claims = []
    for row in ledger['entries']:
        identity = contract_key(row)
        if identity not in groups:
            continue
        group = groups[identity]
        case = next(iter(group.values()))
        dispatch = row['rust_dispatch']
        assert SOURCE in {item['source'] for item in row['reference_sources']}
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == (
            'stdcall', 3 if 'Ex' in case['export'] else 2, 'u32')
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_model', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-identity-names-{case["module"]}-{case["export"]}-{case["architecture"]}-v1',
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned identity hooks and contained guest-declared bytes, counts, and errors',
            baseline=record(ROOT / SOURCE), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=list(group), negative_controls=[name for name, item in group.items() if item['profile'] == 'counts'],
            artifacts=[record(path) for path in (proof_path(root), ROOT / SOURCE, REVIEW)],
        )])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(groups) == 20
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
