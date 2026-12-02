"""Verify bounded identity query outputs through the contained package."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from native_pe_identity_name_controls import cases, persona, program
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates


def observe(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, expected = program(case, header)
    assert sample.read_bytes() == image
    configuration = directory / 'persona.json'
    assert load(configuration) == persona(case)
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return'
    assert execution['guest_entry_return'] == 1 and execution['error'] is None
    assert not execution['artifacts'] and execution['network']['calls'] == 0
    assert (directory / 'run/persona.json').read_bytes() == configuration.read_bytes()
    assert execution['configuration']['input_json_sha256'] == hashlib.sha256(configuration.read_bytes()).hexdigest()
    export = case['module'] + '.' + case['export']
    events = [event for event in execution['api_events'] if event['api'] == export]
    for event, vector in zip(events, expected, strict=True):
        assert all(event[key] == vector[key] for key in ('arguments', 'result', 'last_error')), (directory.name, event)
        assert not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events)


def run(root, fixture_root, bundle):
    headers = templates(fixture_root)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        directory = root / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        configuration = directory / 'persona.json'
        configuration.write_text(json.dumps(persona(case)) + '\n', encoding='utf-8')
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample), '--output',
            str(directory / 'run'), '--persona', str(configuration), '--max-instructions', str(BUDGET),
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
    args = parser.parse_args()
    run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve())
