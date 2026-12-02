"""Qualify the frozen drive and volume exports on the contained route."""

import argparse
import json
from pathlib import Path
import subprocess

from native_pe_crt_string_reference import INVENTORY, READER, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_volume_controls import cases, program
from native_pe_volume_reference import DRIVES, KERNEL, VFS, observations, source
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.volume.v1'
OUTPUT = 'semantic-volume'
REVIEW = ROOT / 'docs/native-pe/vfs-path-contracts.md'
CHANGES = {
    'GetDiskFreeSpaceEx': 'Report persona capacity for a path on the modeled volume and check every output before publishing any byte counts.',
    'GetVolumeInformation': 'Report the persona identity and modeled capabilities, validating all requested outputs before writing.',
    'GetDriveType': 'Resolve a null root to the modeled current drive and stop on inaccessible input.',
    'GetVolumeNameForVolumeMountPoint': 'Validate the trailing backslash, required output and capacity and report the persona GUID.',
    'GetVolumePathNamesForVolumeName': 'Report the exact count for one mount path plus the list terminator and validate all outputs before publication.',
    'FindFirstVolume': 'Honor the length of the destination and issue a typed search only after writing the volume GUID.',
    'FindNextVolume': 'Distinguish an exhausted live volume search from an invalid or retired handle.',
    'FindVolumeClose': 'Retire only an owned live volume search and report the invalid handle error otherwise.',
    'QueryDosDevice': 'Return the fixed modeled device multistring and clear last error on successful publication.',
}


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    image, expected = program(case, header)
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], load(root / 'bundle/rust-worker-build.json'), None)
    refused = expected[-1]['result'] is None
    assert execution['completion_reason'] == ('error' if refused else 'entry_return')
    assert execution['guest_entry_return'] == (None if refused else 1) and not execution['artifacts']
    assert execution['file_storage']['open_handles'] == execution['file_enumeration']['lifetime_handles'] == 0
    api = case['module'] + '.' + case['export']
    events = [event for event in execution['api_events'] if event['api'] == api]
    for event, call in zip(events, expected, strict=True):
        assert all(event[key] == call[key] for key in ('arguments', 'result', 'last_error'))
        assert not event['pending']
        if call['result'] is None:
            assert 'permission' in event['error'] and event['error'] == execution['error']
        else:
            assert event['error'] is None
    if not refused:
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
    return root / f'qualified-semantic-volume-{fingerprint(runtime_snapshot(ROOT))}.json'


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
                   if any(any(actual[key] != expected[key] for key in ('result', 'last_error', 'memory'))
                          for actual, expected in zip(report['observed'], report['expected'], strict=True))}
    identities = sorted(set(map(identity, selected.values())))
    assert differences == {key for key in identities if key[1] != 'GetLogicalDrives'}
    sources = ('native_pe_volume_controls.py', 'native_pe_volume_reference.py', 'native_pe_vfs_path_reference.py')
    paths = {ROOT / KERNEL, ROOT / VFS, ROOT / DRIVES, ROOT / READER, INVENTORY, REVIEW, DECISION,
             *template_paths(root).values(), *(ROOT / 'tools' / name for name in sources)}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(item) for item in identities], controls=controls, frozen=frozen,
                    artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == json.loads(json.dumps(document)), 'Volume semantic proof differs'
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
        active_source = source(case)
        assert active_source in {item['source'] for item in row['reference_sources']}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == 'stdcall'
        argc = {'GetDriveType': 1, 'GetVolumeInformation': 8, 'GetDiskFreeSpaceEx': 4,
                'GetVolumeNameForVolumeMountPoint': 3, 'GetVolumePathNamesForVolumeName': 4,
                'FindFirstVolume': 2, 'FindNextVolume': 3, 'FindVolumeClose': 1,
                'GetLogicalDrives': 0, 'QueryDosDevice': 3}
        assert dispatch['argc'] == argc[case['group']]
        assert dispatch['return_type'] == ('pointer' if case['group'] == 'FindFirstVolume' else 'u32')
        matches = case['group'] == 'GetLogicalDrives'
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_model' if matches else 'verified_intentional_change',
                     submitted_route='verified', behavioral_evidence=[dict(
                         id=f'frozen-volume-{row["module"]}-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Pinned drive manager and volume callbacks, contained output bytes and handle lifetime',
                         baseline=record(ROOT / active_source), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
                         tests=list(group), negative_controls=[name for name, item in group.items() if item['profile'] == 'boundary'],
                         artifacts=[record(path) for path in (proof_path(root), ROOT / active_source, ROOT / DRIVES, REVIEW, DECISION)],
                     )])
        if not matches:
            entry['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                               policy=record(DECISION), change=CHANGES[case['group']])
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(groups) == 46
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
