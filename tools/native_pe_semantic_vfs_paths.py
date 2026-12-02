"""Qualify path and per-process directory state through contained fixtures."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from native_pe_child_directory_controls import CHILD, CHILD_PATH, PARENT, START, cases as child_cases, fixtures
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_staging_seal import binding
from native_pe_vfs_path_controls import cases, program
from native_pe_vfs_path_reference import EXTENSIONS, INVENTORY, KERNEL, ROOT, VFS, observations
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.vfs-paths.v1'
OUTPUT = 'semantic-vfs-paths'
REVIEW = ROOT / 'docs/native-pe/vfs-path-contracts.md'
SOURCES = ('native_pe_child_directory_controls.py', 'native_pe_vfs_path_controls.py', 'native_pe_vfs_path_reference.py')
CHANGES = {
    'GetCurrentDirectory': 'Report encoded units, preserve the input buffer on a capacity query, and refuse inaccessible or null writable outputs explicitly.',
    'SetCurrentDirectory': 'Resolve and validate existing guest directories, then update the process path, relative VFS lookups and process parameters together.',
    'GetFullPathName': 'Report precise byte or UTF-16 offsets and refuse an inaccessible input without writing either output.',
    'GetLongPathName': 'Report an inaccessible path buffer as a guest memory error before changing the output.',
    'GetShortPathName': 'Return the existing guest path in the volume profile with short-name generation disabled.',
}


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def path_control(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    image, expected = program(case, header)
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], load(root / 'bundle/rust-worker-build.json'), None)
    assert execution['error'] is None and execution['completion_reason'] == 'entry_return'
    assert execution['guest_entry_return'] == 1 and not execution['artifacts']
    api = case['module'] + '.' + case['export']
    events = [event for event in execution['api_events'] if event['api'] == api]
    for event, call in zip(events, expected, strict=True):
        assert all(event[field] == call[field] for field in ('arguments', 'result', 'last_error'))
        assert event['error'] is None and not event['pending']
    return dict(case=directory.name, identity=list(identity(case)), calls=[
        {field: event[field] for field in ('arguments', 'result', 'last_error')} for event in events
    ])


def child_control(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    parent, child = fixtures(case, header)
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == parent and (directory / 'child.bin').read_bytes() == child
    output = directory / 'run'
    manifest = binding(output, sample)
    receipt = load(root / 'bundle/rust-worker-build.json')
    assert manifest['bundle_receipt'] == receipt and manifest['source_tree_sha256'] == receipt['source_tree_sha256']
    request = manifest['result']['input_receipt']
    assert request['staged'] == [dict(guest_path=CHILD_PATH, kind='file', size=len(child),
                                      sha256=hashlib.sha256(child).hexdigest())]
    assert (output / 'inputs/0000.bin').read_bytes() == child and not request['arguments']
    assert request['max_instructions'] == BUDGET and request['timeout_us'] == TIMEOUT_US
    job = load(output / 'general-job-profile.json')
    assert job['profile'] == 'submitted_user_1024_v1' and job['cleanup'] == 'restored'
    assert job['active_process_limit'] == 1 and job['network_capabilities'] == 0
    assert 0 < job['peak_process_memory_bytes'] <= job['process_memory_bytes'] == 1024**3
    stop = load(output / 'worker-stop.json')
    assert stop['cleanup'] == 'restored' and stop['worker']['reason'] == 'exited' and stop['worker']['exit_code'] == 0
    execution = manifest['result']['execution']
    assert execution['architecture'] == ('x64' if case['width'] == 8 else 'x86')
    assert execution['api_events_omitted'] == 0 and 0 < execution['instruction_count'] <= BUDGET
    assert execution['configuration']['initialized'] and not execution['configuration']['generated_only']
    assert execution['error'] is None and execution['completion_reason'] == 'entry_return'
    assert execution['guest_entry_return'] == 1 and not execution['artifacts']
    profile, form = case['profile'], case['form']
    processes = execution['user_processes']
    if profile == 'missing':
        assert [item['id'] for item in processes] == [1024]
        directories = [(1024, PARENT)] * 2
    else:
        assert [item['id'] for item in processes] == [1024, 1025]
        child_process = processes[1]
        assert child_process['parent'] == 1024 and child_process['exit_code'] == 1
        assert child_process['backing_released'] and child_process['failure'] is None
        directories = [(1024, PARENT), (1025, PARENT if profile == 'inherit' else CHILD),
                       (1025, START), (1024, PARENT)]
    api_calls = {}
    for api, added in (('GetCurrentDirectory', 0), ('GetFullPathName', len(r'\marker.txt'))):
        found = [(event['process_id'], event['result']) for event in execution['api_events']
                 if event['api'] == 'kernel32.' + api + form]
        assert found == [(owner, len(path) + added) for owner, path in directories]
        api_calls[api] = found
    created = [(event['result'], event['last_error']) for event in execution['api_events']
               if event['api'] == 'kernel32.CreateProcess' + form]
    assert created == ([(0, 3)] if profile == 'missing' else [(1, 0)])
    return dict(case=directory.name, profile=profile, calls=api_calls, create=created)


def execute(root, directory, sample, inputs=None):
    command = [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
               '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)]
    if inputs is not None:
        command.extend(['--inputs', str(inputs)])
    completed = subprocess.run(command, capture_output=True, timeout=120)
    (directory / 'stdout').write_bytes(completed.stdout)
    (directory / 'stderr').write_bytes(completed.stderr)
    assert completed.returncode == 0, (directory.name, completed.stderr)


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for child, source in ((False, cases()), (True, child_cases())):
        for name, case in source:
            directory = output / ('child-' + name if child else name)
            directory.mkdir()
            sample = directory / 'sample.exe'
            header = headers[case['width']]
            atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
            if child:
                parent, child_data = fixtures(case, header)
                sample.write_bytes(parent)
                (directory / 'child.bin').write_bytes(child_data)
                inputs = directory / 'inputs.json'
                atomic_write(inputs, json.dumps(dict(schema=1,
                    files=[dict(guest_path=CHILD_PATH, kind='file', source='child.bin')],
                    invocation=dict(all_exports=False, environment=[], force_quotes=[]),
                )) + '\n')
                execute(root, directory, sample, inputs)
                child_control(root, directory, case, header)
            else:
                sample.write_bytes(program(case, header)[0])
                execute(root, directory, sample)
                path_control(root, directory, case, header)
            print(f'{directory.name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-vfs-paths-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    selected = dict(cases())
    children = dict(child_cases())
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(selected) | {'child-' + name for name in children}
    headers = templates(root)
    controls = [path_control(root, output / name, case, headers[case['width']]) for name, case in selected.items()]
    child_reports = [child_control(root, output / ('child-' + name), case, headers[case['width']])
                     for name, case in children.items()]
    frozen = list(observations(root))
    assert {report['case'] for report in frozen} == selected.keys()
    differences = set()
    for report in frozen:
        for actual, expected in zip(report['observations'], report['expected'], strict=True):
            if any(actual[field] != expected[field] for field in ('result', 'last_error', 'memory')):
                differences.add(identity(selected[report['case']]))
    identities = sorted(set(map(identity, selected.values())))
    assert differences == set(identities)
    files = {ROOT / KERNEL, ROOT / VFS, INVENTORY, REVIEW, DECISION, *template_paths(root).values(),
             *(ROOT / 'tools' / name for name in SOURCES)}
    for directory in (root / 'bundle', output):
        files.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(item) for item in identities], controls=controls, children=child_reports,
                    frozen=frozen, artifacts=[record(path) for path in sorted(files)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == json.loads(json.dumps(document)), 'VFS path proof differs'
    else:
        assert not destination.exists(), 'Preserve sealed evidence'
        atomic_write(destination, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(controls) + len(child_reports), fingerprint=document['fingerprint'])))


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
        name = case['export'][:-1]
        source = VFS if name in EXTENSIONS else KERNEL
        assert source in {ref['source'] for ref in row['reference_sources']}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        argc = {'GetCurrentDirectory': 2, 'SetCurrentDirectory': 1, 'GetFullPathName': 4}.get(name, 3)
        assert dispatch['argc'] == argc and dispatch['convention'] == 'stdcall' and dispatch['return_type'] == 'u32'
        tests = list(group)
        negative = [name for name, candidate in group.items() if candidate['profile'] == 'boundary']
        if case['module'] == 'kernel32' and name in ('GetCurrentDirectory', 'SetCurrentDirectory', 'GetFullPathName'):
            for child_name, child in child_cases():
                if child['width'] == case['width'] and child['form'] == case['export'][-1]:
                    tests.append('child-' + child_name)
                    if child['profile'] == 'missing':
                        negative.append('child-' + child_name)
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-vfs-path-{row["module"]}-{row["export"]}-{row["architecture"]}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned effective callbacks and contained path, pointer, last-error and child isolation checks',
            baseline=record(ROOT / source), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=tests, negative_controls=negative,
            artifacts=[record(path) for path in (proof_path(root), ROOT / source, REVIEW, DECISION)],
        )])
        entry['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                           policy=record(DECISION), change=CHANGES[name])
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(groups) == 24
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
