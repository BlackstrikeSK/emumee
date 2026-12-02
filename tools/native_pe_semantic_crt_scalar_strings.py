"""Qualify bounded secure strings, case operations and scalar CRT conversions."""

import argparse
import json
from pathlib import Path
import subprocess

import native_pe_crt_secure_string_controls as secure
import native_pe_crt_secure_string_reference as secure_reference
import native_pe_crt_value_controls as scalar
import native_pe_crt_value_reference as scalar_reference
from native_pe_crt_string_reference import CRT, EXTENSION, INVENTORY, READER, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.crt-scalar-strings.v1'
OUTPUT = 'semantic-crt-scalar-strings'
REVIEW = ROOT / 'docs/native-pe/crt-scalar-string-contracts.md'
VERIFIED = {'strncpy_s', 'isdigit', 'towupper'}
CHANGES = {
    'strncat_s': 'Respect destination capacity and the architecture-sized truncate marker. Publish a terminated suffix only after validating the necessary guest bytes.',
    '_strlwr': 'Lowercase single-byte CP1252 units in place with fixed output width, preserving undefined units.',
    '_strupr': 'Preserve fixed-width CP1252 uppercasing and stop on inaccessible guest input without reporting success.',
    '_wcsupr': 'Preserve UTF-16 code-unit uppercasing and stop on inaccessible guest input without reporting success.',
    'tolower': 'Lowercase ASCII letters and preserve the full integer for other values, including EOF.',
    'toupper': 'Uppercase ASCII letters and preserve the full integer for other values, including EOF.',
    'atoi': 'Parse the signed decimal prefix with CRT whitespace and a bounded 32-bit result.',
    '_ultow': 'Return zero for an invalid radix, with no additional unsupported-string diagnostic.',
    'compare': 'Return signed differences between case-folded code units and respect the counted prefix.',
    'radix': 'Format a 32-bit value in the selected radix with a terminator and return the guest destination.',
}
REFERENCE_FILES = (
    'native_pe_crt_string_controls.py', 'native_pe_crt_string_reference.py',
    'native_pe_crt_secure_string_controls.py', 'native_pe_crt_secure_string_reference.py',
    'native_pe_crt_value_controls.py', 'native_pe_crt_value_reference.py',
)


def cases():
    return dict(secure.controls()) | dict(scalar.controls())


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def recipe(case, header):
    if 'group' in case:
        return scalar.program(case, header)
    return secure.program(case, header)


def diagnostics(case):
    profile = case['profile']
    prefix = f'{case["export"]}: '
    if profile == 'inaccessible':
        return [prefix + 'invalid guest string arguments', prefix + 'inaccessible guest string']
    if profile == 'bounded_read':
        return [prefix + 'inaccessible guest string']
    if profile == 'capacity' and case['export'] == 'strncat_s':
        return [prefix + 'invalid guest string arguments']
    return []


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    image, expected = recipe(case, header)
    assert sample.read_bytes() == image
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    error = expected[-1]['result'] is None
    assert execution['completion_reason'] == ('error' if error else 'entry_return'), execution['error']
    assert execution['guest_entry_return'] == (None if error else 1)
    assert not execution['artifacts']
    assert execution.get('string_api_unsupported', []) == diagnostics(case)
    events = [event for event in execution['api_events'] if event['api'] == 'msvcrt.' + case['export']]
    for event, call in zip(events, expected, strict=True):
        assert event['arguments'] == call['arguments'] and event['result'] == call['result'], (event, call)
        assert event['last_error'] == POISON and not event['pending']
        assert event['error'] is None if call['result'] is not None else 'permission' in event['error']
    if error:
        assert execution['error'] == events[-1]['error']
    else:
        assert execution['error'] is None
    return dict(case=directory.name, identity=list(identity(case)), calls=[
        {key: event[key] for key in ('arguments', 'result', 'last_error', 'error')} for event in events
    ])


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in cases().items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        image, expected = recipe(case, header)
        sample.write_bytes(image)
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        completed = subprocess.run(
            [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
             '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120,
        )
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == int(expected[-1]['result'] is None), (name, completed.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-crt-scalar-strings-{fingerprint(runtime_snapshot(ROOT))}.json'


def frozen_control_changes(root, candidates):
    reports = [*secure_reference.observations(root), *scalar_reference.observations(root)]
    assert {report['case'] for report in reports} == candidates.keys()
    differences = set()
    for report in reports:
        key = identity(candidates[report['case']])
        oracle_diagnostics = []
        for actual, expected in zip(report['results'], report['expected'], strict=True):
            if (actual['result'], actual['memory']) != (expected['result'], expected['memory']):
                differences.add(key)
            for message in actual['diagnostics']:
                detail = message.removeprefix('msvcrt.')
                if detail not in oracle_diagnostics:
                    oracle_diagnostics.append(detail)
        if oracle_diagnostics != diagnostics(candidates[report['case']]):
            differences.add(key)
    assert differences == {identity(case) for case in candidates.values() if case['export'] not in VERIFIED}
    return reports


def seal(root, index, *, check=False):
    build_gate(root, index)
    candidates = cases()
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == candidates.keys()
    headers = templates(root)
    controls = [observe(root, output / name, case, headers[case['width']]) for name, case in candidates.items()]
    frozen = frozen_control_changes(root, candidates)
    files = {ROOT / CRT, ROOT / EXTENSION, ROOT / READER, INVENTORY, REVIEW, DECISION,
             *(ROOT / 'tools' / name for name in REFERENCE_FILES), *template_paths(root).values()}
    for directory in (root / 'bundle', output):
        files.update(path for path in directory.rglob('*') if path.is_file())
    identities = sorted(set(map(identity, candidates.values())))
    receipt = load(root / 'bundle/rust-worker-build.json')
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'], controls=controls, frozen=frozen,
                    contract_identities=[list(item) for item in identities],
                    artifacts=[record(path) for path in sorted(files)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert document == load(destination), 'CRT scalar string semantic proof differs'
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
    for name, case in cases().items():
        groups.setdefault(identity(case), {})[name] = case
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in groups:
            continue
        probes = groups[key]
        case = next(iter(probes.values()))
        export = case['export']
        group = case.get('group', 'secure')
        extension = export == 'strncpy_s' or export in scalar_reference.EXTENSIONS
        source = EXTENSION if extension else CRT
        assert source in {item['source'] for item in row['reference_sources']}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['argc'] == case.get('argc', 4) and dispatch['convention'] == 'cdecl'
        assert dispatch['return_type'] == ('pointer' if group in ('radix', 'in_place') else 'u32')
        matches = export in VERIFIED
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_model' if matches else 'verified_intentional_change',
                     submitted_route='verified', behavioral_evidence=[dict(
                         id=f'frozen-crt-scalar-string-{export}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Pinned effective callbacks and contained cdecl integer, pointer and byte checks',
                         baseline=record(ROOT / source),
                         limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
                         tests=list(probes), negative_controls=[name for name, item in probes.items()
                                                              if item['profile'] != 'ordinary'],
                         artifacts=[record(path) for path in (proof_path(root), ROOT / CRT, ROOT / EXTENSION,
                                                              ROOT / READER, REVIEW, DECISION)],
                     )])
        if not matches:
            entry['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                               policy=record(DECISION), change=CHANGES.get(export) or CHANGES[group])
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(groups) == 38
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
