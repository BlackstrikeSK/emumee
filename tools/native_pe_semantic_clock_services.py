"""Qualify guest calendar and CRT services against pinned legacy callbacks."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

import native_pe_clock_controls as clock
import native_pe_clock_reference as old_clock
import native_pe_crt_service_controls as crt
import native_pe_crt_service_reference as old_crt
from native_pe_crt_string_reference import CRT, EXTENSION, INVENTORY, READER, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.clock-services.v1'
OUTPUT = 'semantic-clock-services'
REVIEW = ROOT / 'docs/native-pe/clock-service-contracts.md'
SUITES = {'clock': (clock, old_clock), 'crt': (crt, old_crt)}
CHANGES = {
    'CompareFileTime': 'Snapshot both unsigned FILETIME values before comparison so one read cannot replace the other.',
    'FileTimeToSystemTime': 'Preserve milliseconds, encode the Sunday-zero weekday and reject invalid outputs.',
    'QueryPerformanceCounter': 'Return FALSE and ERROR_NOACCESS for an inaccessible result pointer.',
    'QueryPerformanceFrequency': 'Return FALSE and ERROR_NOACCESS for an inaccessible result pointer.',
    '_strdate': 'Derive the local date from the configured guest clock, including UTC offset and calendar rollover.',
    '_strtime': 'Derive the local time from the configured guest clock and UTC offset.',
    'setlocale': 'Stop explicitly on unsupported locale selectors and use the modeled guest OEM page.',
    '_wsetlocale': 'Stop explicitly on unsupported locale selectors and use the modeled guest OEM page.',
}
BASELINES = {
    'CompareFileTime': old_clock.KERNEL32, 'FileTimeToSystemTime': old_clock.KERNEL32,
    '_memicmp': old_crt.VM, '_o__memicmp': old_crt.VM, '_strdate': CRT, '_strtime': CRT,
}
VOID = {'GetSystemTime', 'GetLocalTime', 'GetSystemTimeAsFileTime', 'GetSystemTimePreciseAsFileTime'}


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def collect_cases():
    return {f'{suite}-{name}': (suite, case)
            for suite, (controls, _) in SUITES.items() for name, case in controls.cases()}


def observe(root, directory, suite, case, header):
    controls, _ = SUITES[suite]
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    image, expected = controls.program(case, header)
    assert sample.read_bytes() == image
    persona = (directory / 'persona.json').read_bytes()
    assert json.loads(persona) == controls.CLOCK
    assert (directory / 'run/persona.json').read_bytes() == persona
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    configuration = execution['configuration']
    assert configuration['input_json_sha256'] == hashlib.sha256(persona).hexdigest()
    assert configuration['clock_seed'] == dict(source='persona_literal',
        source_id='persona.clock_utc', utc_filetime=clock.TICKS)
    denied = suite == 'crt' and case['profile'] == 'unsupported'
    assert execution['completion_reason'] == ('error' if denied else 'entry_return')
    assert execution['guest_entry_return'] == (None if denied else 1) and not execution['artifacts']
    if denied:
        assert 'CRT locale .932 is not modeled' in execution['error']
    else:
        assert execution['error'] is None
    api_name = case['module'] + '.' + case['export']
    events = [event for event in execution['api_events'] if event['api'] == api_name]
    locale_addresses = []
    for event, call in zip(events, expected, strict=True):
        assert event['arguments'] == call['arguments']
        assert event['last_error'] == call.get('last_error', POISON)
        assert event['error'] == execution['error'] and not event['pending']
        if call.get('locale') is not None:
            assert event['result'] > 0
            locale_addresses.append(event['result'])
        else:
            assert event['result'] == call['result']
    assert len(set(locale_addresses)) <= 1, 'CRT locale storage moved during repeated queries'
    diagnostics = {
        ('wcstok', 'denied'): ['wcstok: invalid tokenizer state or delimiter',
                              'wcstok: inaccessible or unterminated guest string'],
        ('mbtowc', 'denied'): ['mbtowc: non-ASCII CRT locale conversion',
                              'mbtowc: inaccessible guest buffer'],
    }
    reasons = execution.get('string_api_unsupported', [])
    assert reasons == diagnostics.get((case['export'], case['profile']), [])
    return dict(case=directory.name, identity=list(identity(case)), diagnostics=reasons, calls=[
        {key: event[key] for key in ('arguments', 'result', 'last_error', 'error')} for event in events])


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, (suite, case) in collect_cases().items():
        controls, _ = SUITES[suite]
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(controls.program(case, header)[0])
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        persona = directory / 'persona.json'
        atomic_write(persona, json.dumps(controls.CLOCK, indent=2) + '\n')
        completed = subprocess.run([str(root / 'bundle/emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--persona', str(persona),
            '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == int(suite == 'crt' and case['profile'] == 'unsupported'), (name, completed.stderr)
        observe(root, directory, suite, case, header)
        print(f'{name} verified', flush=True)


def differs(case, call, observed):
    if call.get('locale') is not None:
        return observed['locale'] != call['locale'] or not observed['result']
    actual = None if case['export'] in VOID else observed['result']
    interval = call.get('range64')
    return (actual != call['result'] or observed['memory'] != call['memory']
            or observed.get('last_error', POISON) != call.get('last_error', POISON)
            or (interval is not None and not interval[1] <= observed['range64'] <= interval[2]))


def proof_path(root):
    return root / f'qualified-semantic-clock-services-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    selected = collect_cases()
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == selected.keys()
    headers = templates(root)
    controlled = [observe(root, output / name, suite, case, headers[case['width']])
                  for name, (suite, case) in selected.items()]
    frozen = {f'{suite}-{report["case"]}': report for suite, (_, reference) in SUITES.items()
              for report in reference.observations(root)}
    assert set(frozen) == selected.keys()
    differences = {identity(selected[name][1]) for name, report in frozen.items()
                   if any(differs(selected[name][1], call, actual)
                          for call, actual in zip(report['expected'], report['observed'], strict=True))}
    keys = set(identity(case) for _, case in selected.values())
    assert differences == {key for key in keys if key[1] in CHANGES}
    sources = (CRT, EXTENSION, READER, old_clock.CLOCK_SOURCE, old_clock.KERNEL32,
               *old_clock.CAST_SOURCES, old_crt.VM, old_crt.ARTIFACTS)
    tools = ('native_pe_clock_controls.py', 'native_pe_clock_reference.py',
             'native_pe_crt_service_controls.py', 'native_pe_crt_service_reference.py')
    paths = {INVENTORY, REVIEW, DECISION, *template_paths(root).values(),
             *(ROOT / path for path in sources), *(ROOT / 'tools' / name for name in tools)}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in sorted(keys)], controls=controlled, frozen=frozen,
                    artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == json.loads(json.dumps(document)), 'Clock service proof differs'
    else:
        assert not destination.exists(), 'Preserve sealed evidence'
        atomic_write(destination, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(keys), controls=len(controlled), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    policy = load(DECISION)
    groups = {}
    for name, (suite, case) in collect_cases().items():
        groups.setdefault(identity(case), []).append((name, suite, case))
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in groups:
            continue
        group = groups[key]
        _, suite, case = group[0]
        export = case['export']
        baseline = BASELINES.get(export, EXTENSION if suite == 'crt' else old_clock.CLOCK_SOURCE)
        assert baseline in {item['source'] for item in row['reference_sources']}, key
        dispatch = row['rust_dispatch']
        expected_argc = {'_memicmp': 3, '_o__memicmp': 3, 'mbtowc': 3, 'wcstok': 2,
                         'setlocale': 2, '_wsetlocale': 2, 'CompareFileTime': 2, 'FileTimeToSystemTime': 2,
                         'GetTickCount': 0, 'GetTickCount64': 0}
        expected_return = ('void' if export in VOID else
                           'u64' if export == 'GetTickCount64' else
                           'pointer' if export in ('_strdate', '_strtime', 'wcstok', 'setlocale', '_wsetlocale')
                           else 'u32')
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == ('cdecl' if suite == 'crt' else 'stdcall')
        assert (dispatch['argc'], dispatch['return_type']) == (expected_argc.get(export, 1), expected_return)
        test_names = [name for name, _, _ in group]
        evidence = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        evidence.update(semantic_status='verified_model' if export not in CHANGES else 'verified_intentional_change',
                        submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-clock-services-{case["module"]}-{export}-{case["architecture"]}-v1',
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned legacy callbacks and contained ABI, output layout and guest clock checks',
            baseline=record(ROOT / baseline), limits=dict(max_instructions=BUDGET, pointer_bytes=case['width']),
            tests=test_names, negative_controls=[name for name, _, item in group if item['profile'] == 'denied'] or test_names,
            artifacts=[record(path) for path in (proof_path(root), ROOT / baseline, REVIEW, DECISION)],
        )])
        if export in CHANGES:
            evidence['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                policy=record(DECISION), change=CHANGES[export])
        validate_evidence(evidence)
        claims.append(evidence)
    assert len(claims) == len(groups) == 44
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
