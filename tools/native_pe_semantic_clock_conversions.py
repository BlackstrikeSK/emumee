"""Qualify UTC calendar conversion, synthetic accounting and multimedia uptime."""

import argparse
import json
from pathlib import Path

from native_pe_clock_conversion_controls import cases
from native_pe_clock_conversion_reference import KERNEL32, WINMM, observations
from native_pe_clock_conversion_submission import observe, run
from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.clock-conversions.v1'
OUTPUT = 'semantic-clock-conversions'
REVIEW = ROOT / 'docs/native-pe/clock-conversion-contracts.md'
CHANGES = {
    'SystemTimeToFileTime': 'Convert the actual UTC fields and reject calendar and pointer errors before writing.',
    'GetSystemTimes': 'Validate every requested output before writing or advancing the frozen synthetic sequence.',
    'timeGetTime': 'Use the guest uptime and retain the documented DWORD wrap without reading host time.',
}


def key(case):
    return case['module'], case['export'], 'function', case['architecture']


def proof_path(root):
    return root / f'qualified-semantic-clock-conversions-{fingerprint(runtime_snapshot(ROOT))}.json'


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
        assert any(actual['failure'] or any(actual[field] != expected[field]
                   for field in ('result', 'last_error', 'memory'))
                   for actual, expected in zip(report['observed'], report['expected'], strict=True))
    tools = ('native_pe_clock_conversion_controls.py', 'native_pe_clock_conversion_reference.py',
             'native_pe_clock_conversion_submission.py')
    paths = {INVENTORY, REVIEW, DECISION, ROOT / KERNEL32, ROOT / WINMM, *template_paths(root).values(),
             *(ROOT / 'tools' / name for name in tools)}
    for path in (root / 'bundle', directory):
        paths.update(item for item in path.rglob('*') if item.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted({key(case) for case in selected.values()})],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == json.loads(json.dumps(document)), 'Clock conversion proof differs'
    else:
        assert not destination.exists(), 'Preserve sealed evidence'
        atomic_write(destination, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(selected), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    policy = load(DECISION)
    selected = {key(case): (name, case) for name, case in cases()}
    claims = []
    for row in ledger['entries']:
        identity = contract_key(row)
        if identity not in selected:
            continue
        name, case = selected[identity]
        export = case['export']
        source = WINMM if case['module'] == 'winmm' else KERNEL32
        assert source in {item['source'] for item in row['reference_sources']}
        dispatch = row['rust_dispatch']
        argc = {'SystemTimeToFileTime': 2, 'GetSystemTimes': 3, 'timeGetTime': 0}
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', argc[export], 'u32')
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified',
                     behavioral_evidence=[dict(
            id=f'frozen-clock-conversions-{name}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned baseline callbacks and checked contained output, error and time advancement',
            baseline=record(ROOT / source), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=[name], negative_controls=[name],
            artifacts=[record(path) for path in (proof_path(root), ROOT / source, REVIEW, DECISION)],
        )])
        claim['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
            policy=record(DECISION), change=CHANGES[export])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == 6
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
