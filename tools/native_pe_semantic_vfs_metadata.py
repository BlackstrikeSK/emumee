"""Qualify directory lifecycle and file attributes through the contained route."""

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
from native_pe_vfs_metadata_controls import CLOCK, DATA, TICKS, cases, program
from native_pe_vfs_metadata_reference import VFS, observations
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.vfs-metadata.v1'
OUTPUT = 'semantic-vfs-metadata'
REVIEW = ROOT / 'docs/native-pe/vfs-path-contracts.md'
CHANGES = {
    'CreateDirectory': 'Validate guest paths and reject unsupported security attributes before publishing a directory.',
    'RemoveDirectory': 'Check the active guest working directory before removal and report inaccessible names explicitly.',
    'GetFileAttributes': 'Report invalid and inaccessible guest names distinctly and resolve ANSI names through CP1252.',
    'SetFileAttributes': 'Normalize the permitted attribute bits and stop explicitly on unsupported bits or inaccessible paths.',
    'GetFileAttributesEx': 'Validate the output range before writing the fixed metadata structure and report inaccessible input explicitly.',
}
SOURCE_FILES = ('native_pe_vfs_metadata_controls.py', 'native_pe_vfs_metadata_reference.py',
                'native_pe_vfs_path_reference.py', 'native_pe_child_directory_controls.py')


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    image, expected, file_path = program(case, header)
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == image
    assert load(directory / 'persona.json') == {'clock_utc': CLOCK}
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    run = directory / 'run'
    persona_input = (directory / 'persona.json').read_bytes()
    assert (run / 'persona.json').read_bytes() == persona_input
    assert execution['configuration']['input_json_sha256'] == hashlib.sha256(persona_input).hexdigest()
    assert execution['configuration']['clock_seed'] == dict(source='persona_literal',
        source_id='persona.clock_utc', utc_filetime=TICKS)
    denied = expected[-1]['result'] is None
    assert execution['completion_reason'] == ('error' if denied else 'entry_return')
    assert execution['guest_entry_return'] == (None if denied else 1)
    if file_path is None:
        assert not execution['artifacts']
    else:
        artifact, = execution['artifacts']
        assert artifact['size'] == len(DATA) and artifact['sha256'] == hashlib.sha256(DATA).hexdigest()
        assert any(item['kind'] == 'guest_file' and item['guest_path'].casefold() == file_path.casefold()
                   for item in artifact['observations'])
        payload, = (run / 'worker').rglob(artifact['filename'])
        assert payload.read_bytes() == DATA
    events = [event for event in execution['api_events'] if event['api'] == 'kernel32.' + case['export']]
    for event, call in zip(events, expected, strict=True):
        assert all(event[key] == call[key] for key in ('arguments', 'result', 'last_error'))
        assert not event['pending'] and event['error'] == execution['error']
    if denied:
        reason = ('Directory security attributes' if case['profile'] == 'security'
                  else 'file attributes outside modeled mutable profile')
        assert reason in execution['error']
    else:
        assert execution['error'] is None
    return dict(case=directory.name, identity=list(identity(case)), artifact=file_path,
                calls=[{key: event[key] for key in ('arguments', 'result', 'last_error', 'error')} for event in events])


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in cases():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        image, expected, _ = program(case, header)
        sample.write_bytes(image)
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        persona = directory / 'persona.json'
        atomic_write(persona, json.dumps({'clock_utc': CLOCK}) + '\n')
        completed = subprocess.run([str(root / 'bundle/emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--persona', str(persona),
            '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US),
        ], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == int(expected[-1]['result'] is None), (name, completed.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-vfs-metadata-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    selected = dict(cases())
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == selected.keys()
    headers = templates(root)
    controls = [observe(root, output / name, case, headers[case['width']]) for name, case in selected.items()]
    frozen = list(observations(root))
    assert {report['case'] for report in frozen} == selected.keys()
    differences = set()
    for report in frozen:
        for actual, expected in zip(report['observed'], report['expected'], strict=True):
            if any(actual[key] != expected[key] for key in ('result', 'last_error', 'memory')):
                differences.add(identity(selected[report['case']]))
    identities = sorted(set(map(identity, selected.values())))
    assert differences == set(identities)
    paths = {ROOT / VFS, ROOT / READER, INVENTORY, REVIEW, DECISION, *template_paths(root).values(),
             *(ROOT / 'tools' / file for file in SOURCE_FILES)}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(item) for item in identities], controls=controls, frozen=frozen,
                    artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == json.loads(json.dumps(document)), 'VFS metadata semantic proof differs'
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
        assert VFS in {item['source'] for item in row['reference_sources']}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['argc'] == case['argc'] and dispatch['convention'] == 'stdcall' and dispatch['return_type'] == 'u32'
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-vfs-metadata-{row["export"]}-{row["architecture"]}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned VFS callbacks and contained directory, attribute, timestamp and file-byte checks',
            baseline=record(ROOT / VFS), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=list(group), negative_controls=[name for name, item in group.items() if item['profile'] != 'ordinary'],
            artifacts=[record(path) for path in (proof_path(root), ROOT / VFS, REVIEW, DECISION)],
        )])
        entry['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                           policy=record(DECISION), change=CHANGES[case['export'][:-1]])
        validate_evidence(entry)
        claims.append(entry)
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
        run(root)
    else:
        seal(root, index, check=args.check)
