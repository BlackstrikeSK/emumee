"""Qualify counted guest conversions and architecture-sized CRT outputs."""

import argparse
import json
from pathlib import Path
import subprocess

from native_pe_crt_conversion_controls import cases, program
from native_pe_crt_conversion_reference import CRT, INVENTORY, ROOT, observations
from native_pe_crt_string_reference import READER
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.crt-conversion.v1'
OUTPUT = 'semantic-crt-conversion'
REVIEW = ROOT / 'docs/native-pe/crt-scalar-string-contracts.md'
CHANGES = {
    'wcstombs': 'Count the query without an output buffer and write only the converted bytes and any terminator that fits.',
    'mbstowcs_s': 'Honor the count and architecture-sized truncate marker, and validate the full size output and UTF-16 destination before either is written.',
}


def identity(case):
    return 'msvcrt', case['export'], 'function', case['architecture']


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    image, expected = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], load(root / 'bundle/rust-worker-build.json'), None)
    denied = expected[-1]['result'] is None
    assert execution['completion_reason'] == ('error' if denied else 'entry_return')
    assert execution['guest_entry_return'] == (None if denied else 1) and not execution['artifacts']
    events = [event for event in execution['api_events'] if event['api'] == 'msvcrt.' + case['export']]
    for event, call in zip(events, expected, strict=True):
        assert event['arguments'] == call['arguments'] and event['result'] == call['result']
        assert event['last_error'] == POISON and not event['pending'] and event['error'] == execution['error']
    if denied:
        reason = {'non-ascii': 'outside invariant ASCII', 'overlap': 'count and destination overlap'}
        assert reason.get(case['profile'], 'permission') in execution['error']
    else:
        assert execution['error'] is None
    return dict(case=directory.name, identity=list(identity(case)), calls=[
        {key: event[key] for key in ('arguments', 'result', 'last_error', 'error')} for event in events
    ])


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in cases():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        image, expected = program(case, header)
        sample.write_bytes(image)
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        completed = subprocess.run([str(root / 'bundle/emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US),
        ], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == int(expected[-1]['result'] is None), (name, completed.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-crt-conversion-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    selected = dict(cases())
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == selected.keys()
    headers = templates(root)
    controls = [observe(root, output / name, case, headers[case['width']]) for name, case in selected.items()]
    frozen = list(observations(root))
    assert {report['case'] for report in frozen} == selected.keys()
    differences = {identity(selected[report['case']]) for report in frozen
                   if any(any(actual[key] != expected[key] for key in ('result', 'memory'))
                          for actual, expected in zip(report['observed'], report['expected'], strict=True))}
    identities = sorted(set(map(identity, selected.values())))
    assert differences == set(identities)
    paths = {ROOT / CRT, ROOT / READER, INVENTORY, REVIEW, DECISION, *template_paths(root).values(),
             ROOT / 'tools/native_pe_crt_conversion_controls.py', ROOT / 'tools/native_pe_crt_conversion_reference.py'}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(item) for item in identities], controls=controls, frozen=frozen,
                    artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == json.loads(json.dumps(document)), 'CRT conversion semantic proof differs'
    else:
        assert not destination.exists(), 'Preserve sealed evidence'
        atomic_write(destination, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(controls), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    policy = load(DECISION)
    groups = {}
    for name, case in cases():
        groups.setdefault(identity(case), {})[name] = case
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in groups:
            continue
        group = groups[key]
        case = next(iter(group.values()))
        export = case['export']
        assert CRT in {item['source'] for item in row['reference_sources']}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True and dispatch['convention'] == 'cdecl'
        assert (dispatch['argc'], dispatch['return_type']) == ((3, 'pointer') if export == 'wcstombs' else (5, 'u32'))
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-crt-conversion-{export}-{row["architecture"]}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned effective callbacks, guest return ABI and bounded converted bytes',
            baseline=record(ROOT / CRT), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=list(group), negative_controls=[name for name, item in group.items()
                                                  if item['profile'] not in ('capacities', 'query', 'truncate')],
            artifacts=[record(path) for path in (proof_path(root), ROOT / CRT, ROOT / READER, REVIEW, DECISION)],
        )])
        entry['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                           policy=record(DECISION), change=CHANGES[export])
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(groups) == 4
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
        run(root)
    else:
        seal(root, index, check=args.check)
