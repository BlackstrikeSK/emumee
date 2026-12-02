"""Qualify owned file size, seek, resize and flush behavior."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from native_pe_crt_string_reference import INVENTORY, READER, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_vfs_cursor_controls import PATH, cases, program
from native_pe_vfs_cursor_reference import KERNEL, VFS, observations
from native_pe_vfs_sharing_controls import cases as child_cases
from native_pe_vfs_sharing_submission import observe as observe_child, run as run_children
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.vfs-cursor.v1'
OUTPUT = 'semantic-vfs-cursor'
CHILD_OUTPUT = 'semantic-vfs-sharing'
REVIEW = ROOT / 'docs/native-pe/vfs-path-contracts.md'
CHANGES = {
    'GetFileSize': 'Validate the high-word destination before writing and preserve it on an invalid or retired handle.',
    'GetFileSizeEx': 'Require the full 64-bit result buffer and preserve last error on a successful size query.',
    'SetFilePointer': 'Check write access to the high-word output before moving the cursor and distinguish too-large offsets from negative offsets.',
    'SetFilePointerEx': 'Consume two 32-bit input slots on x86, preserve the cursor on denied output and report invalid offsets with distinct errors.',
    'SetEndOfFile': 'Require file write access, including FILE_WRITE_DATA, and retain the resulting bytes after truncation or zero extension.',
    'FlushFileBuffers': 'Validate the owned file handle before the modeled synchronous flush returns success.',
}


def identity(case):
    return 'kernel32', case['export'], 'function', case['architecture']


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    image, expected, contents = program(case, header)
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], load(root / 'bundle/rust-worker-build.json'), None)
    assert execution['error'] is None and execution['completion_reason'] == 'entry_return'
    assert execution['guest_entry_return'] == 1
    artifact, = [item for item in execution['artifacts'] if any(
        entry['kind'] == 'guest_file' and entry['guest_path'].casefold() == PATH.casefold()
        for entry in item['observations']
    )]
    assert artifact['size'] == len(contents) and artifact['sha256'] == hashlib.sha256(contents).hexdigest()
    payload, = (directory / 'run/worker').rglob(artifact['filename'])
    assert payload.read_bytes() == contents
    events = [event for event in execution['api_events'] if event['api'] == 'kernel32.' + case['export']]
    for event, call in zip(events, expected, strict=True):
        assert all(event[key] == call[key] for key in ('arguments', 'result', 'last_error'))
        assert not event['pending'] and event['error'] is None
    return dict(case=directory.name, identity=list(identity(case)), bytes=contents.hex(),
                calls=[{field: event[field] for field in ('arguments', 'result', 'last_error')} for event in events])


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in cases():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        completed = subprocess.run([str(root / 'bundle/emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US),
        ], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)
    run_children(root, root, root / CHILD_OUTPUT)


def proof_path(root):
    return root / f'qualified-semantic-vfs-cursor-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    output, child_output = root / OUTPUT, root / CHILD_OUTPUT
    selected, children = dict(cases()), dict(child_cases())
    assert {path.name for path in output.iterdir()} == selected.keys()
    assert {path.name for path in child_output.iterdir()} == children.keys()
    headers = templates(root)
    positive = [observe(root, output / name, case, headers[case['width']]) for name, case in selected.items()]
    shared = [observe_child(root, child_output / name, case, headers[case['width']]) for name, case in children.items()]
    frozen = list(observations(root))
    assert {report['case'] for report in frozen} == selected.keys()
    differences = {identity(selected[report['case']]) for report in frozen if
                   report['file_bytes'] != report['expected_file_bytes'] or
                   any(any(actual[key] != expected[key] for key in ('result', 'last_error', 'memory'))
                       for actual, expected in zip(report['observed'], report['expected'], strict=True))}
    identities = sorted(set(map(identity, selected.values())))
    assert differences == set(identities)
    source_tools = ('native_pe_vfs_cursor_controls.py', 'native_pe_vfs_cursor_reference.py',
                    'native_pe_vfs_sharing_controls.py', 'native_pe_vfs_sharing_submission.py')
    files = {ROOT / KERNEL, ROOT / VFS, ROOT / READER, INVENTORY, REVIEW, DECISION,
             *(ROOT / 'tools' / tool for tool in source_tools), *template_paths(root).values()}
    for directory in (root / 'bundle', output, child_output):
        files.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(item) for item in identities], controls=positive, shared=shared,
                    frozen=frozen, artifacts=[record(path) for path in sorted(files)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == json.loads(json.dumps(document)), 'VFS cursor semantic proof differs'
    else:
        assert not destination.exists(), 'Preserve sealed evidence'
        atomic_write(destination, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(positive) + len(shared), fingerprint=document['fingerprint'])))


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
        name = case['export']
        source = KERNEL if name == 'FlushFileBuffers' else VFS
        assert source in {item['source'] for item in row['reference_sources']}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == 'stdcall' and dispatch['return_type'] == 'u32'
        argc = {'GetFileSize': 2, 'GetFileSizeEx': 2, 'SetFilePointer': 4,
                'SetFilePointerEx': 5 if case['width'] == 4 else 4}.get(name, 1)
        assert dispatch['argc'] == argc
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-vfs-cursor-{name}-{row["architecture"]}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned file cursor callbacks, contained guest outputs and captured file-byte checks',
            baseline=record(ROOT / source), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=list(group), negative_controls=[label for label, item in group.items() if item['profile'] != 'ordinary'],
            artifacts=[record(path) for path in (proof_path(root), ROOT / source, REVIEW, DECISION)],
        )])
        entry['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                           policy=record(DECISION), change=CHANGES[name])
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(groups) == 12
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
