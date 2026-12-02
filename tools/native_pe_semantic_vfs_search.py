"""Qualify the guest directory search exports on the contained route."""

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
from native_pe_vfs_metadata_controls import CLOCK, TICKS
from native_pe_vfs_search_controls import DIRECTORY, FIRST, START, cases, program
from native_pe_vfs_search_reference import FILEMAN, KERNEL, STRUCTURES, VFS, observations
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.vfs-search.v1'
OUTPUT = 'semantic-vfs-search'
REVIEW = ROOT / 'docs/native-pe/vfs-path-contracts.md'
CHANGES = {
    'FindFirstFile': 'Snapshot matching guest entries in deterministic order, preserve display names and metadata, and issue a handle only after writing the first result.',
    'FindNextFile': 'Keep the current position when the output is inaccessible and distinguish exhausted, invalid and retired handles with ordinary Win32 errors.',
    'FindClose': 'Return the invalid-handle error for unknown and retired search handles and preserve last error on successful close.',
}


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    image, expected = program(case, header)
    assert sample.read_bytes() == image
    persona = directory / 'persona.json'
    assert load(persona) == {'clock_utc': CLOCK}
    assert (directory / 'run/persona.json').read_bytes() == persona.read_bytes()
    execution = check_submitted(directory, sample, case['architecture'], load(root / 'bundle/rust-worker-build.json'), None)
    assert execution['error'] is None and execution['completion_reason'] == 'entry_return'
    assert execution['guest_entry_return'] == 1 and not execution['artifacts']
    config = execution['configuration']
    assert config['input_json_sha256'] == hashlib.sha256(persona.read_bytes()).hexdigest()
    assert config['clock_seed']['utc_filetime'] == TICKS and config['clock_seed']['source'] == 'persona_literal'
    name = case['export']
    api = case['module'] + '.' + name
    events = [event for event in execution['api_events'] if event['api'] == api]
    for event, call in zip(events, expected, strict=True):
        assert all(event[key] == call[key] for key in ('arguments', 'result', 'last_error'))
        assert not event['pending'] and event['error'] is None
    searches = execution['file_enumeration']
    boundary = case['profile'] == 'boundary'
    assert searches['lifetime_handles'] == int(not (boundary and name.startswith('FindFirst')))
    if name.startswith('FindNext') and not boundary:
        assert searches['active'] == [dict(handle=FIRST, owner=1024, consumed=2,
            query=START + '\\' + DIRECTORY + '\\*.dat', snapshot_entries=2)]
        assert searches['snapshot_bytes'] > 0
    else:
        assert not searches['active'] and searches['snapshot_bytes'] == 0
    return dict(case=directory.name, identity=list(identity(case)), searches=searches,
                calls=[{key: event[key] for key in ('arguments', 'result', 'last_error')} for event in events])


def run(root):
    selected = dict(cases())
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in selected.items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        persona = directory / 'persona.json'
        atomic_write(persona, json.dumps({'clock_utc': CLOCK}) + '\n')
        completed = subprocess.run([str(root / 'bundle/emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--persona', str(persona),
            '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US),
        ], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-vfs-search-{fingerprint(runtime_snapshot(ROOT))}.json'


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
                   if any(any(actual[key] != expected[key] for key in ('result', 'last_error', 'image'))
                          for actual, expected in zip(report['observed'], report['expected'], strict=True))}
    identities = sorted(set(map(identity, selected.values())))
    assert differences == set(identities)
    sources = ('native_pe_vfs_search_controls.py', 'native_pe_vfs_search_reference.py',
               'native_pe_child_directory_controls.py', 'native_pe_vfs_path_reference.py',
               'native_pe_vfs_metadata_controls.py')
    files = {ROOT / KERNEL, ROOT / VFS, ROOT / FILEMAN, ROOT / STRUCTURES, ROOT / READER, INVENTORY,
             REVIEW, DECISION, *template_paths(root).values(), *(ROOT / 'tools' / name for name in sources)}
    for directory in (root / 'bundle', output):
        files.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(item) for item in identities], controls=controls, frozen=frozen,
                    artifacts=[record(path) for path in sorted(files)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == document, 'VFS directory search proof differs'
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
        name = case['export']
        base = name if name == 'FindClose' else name[:-1]
        assert VFS in {item['source'] for item in row['reference_sources']}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['argc'] == (1 if name == 'FindClose' else 2) and dispatch['convention'] == 'stdcall'
        assert dispatch['return_type'] == ('pointer' if name.startswith('FindFirst') else 'u32')
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-vfs-search-{row["module"]}-{name}-{row["architecture"]}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned search and directory matching callbacks and contained full structures and handle state',
            baseline=record(ROOT / VFS), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=list(group), negative_controls=[name for name, item in group.items() if item['profile'] == 'boundary'],
            artifacts=[record(path) for path in (proof_path(root), ROOT / VFS, ROOT / FILEMAN, REVIEW, DECISION)],
        )])
        entry['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                           policy=record(DECISION), change=CHANGES[base])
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
