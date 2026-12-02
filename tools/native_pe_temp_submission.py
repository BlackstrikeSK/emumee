"""Run temporary path controls against a known contained package."""

import argparse
import json
from pathlib import Path
import subprocess

from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_temp_controls import cases, invocation, program


def observe(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, expected = program(case, header)
    assert sample.read_bytes() == image
    assert load(directory / 'inputs.json') == invocation(case)
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    request = load(directory / 'run/request.json')
    assert request['invocation']['environment'] == invocation(case)['invocation']['environment']
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None
    export = 'kernel32.' + case['export']
    events = [event for event in execution['api_events'] if event['api'] == export]
    for event, vector in zip(events, expected, strict=True):
        assert all(event[key] == vector[key] for key in ('arguments', 'result', 'last_error'))
        assert not event['pending'] and event['error'] is None
    assert all(artifact['size'] == 0 for artifact in execution['artifacts'])
    return dict(case=directory.name, events=events, artifacts=execution['artifacts'])


def run(root, fixture_root, bundle, *, skip_relative=False):
    headers = templates(fixture_root)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        if skip_relative and case['profile'] == 'relative':
            continue
        directory = root / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        specification = directory / 'inputs.json'
        specification.write_text(json.dumps(invocation(case)) + '\n', encoding='utf-8')
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample), '--output',
            str(directory / 'run'), '--inputs', str(specification), '--max-instructions', str(BUDGET),
            '--timeout-us', str(TIMEOUT_US)], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.stderr)
        observe(directory, case, header, receipt)
        print(f'{name} verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for token in ('output', 'fixtures', 'bundle'):
        parser.add_argument(token, type=Path)
    parser.add_argument('--skip-relative', action='store_true')
    args = parser.parse_args()
    run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), skip_relative=args.skip_relative)
