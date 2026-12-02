"""Run the clock conversion cases against the packaged contained route."""

import json
from pathlib import Path
import subprocess
import sys

from native_pe_clock_conversion_controls import PERSONA, cases, program
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates


def observe(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, vectors = program(case, header)
    assert sample.read_bytes() == image
    persona = directory / 'persona.json'
    assert load(persona) == PERSONA
    assert (directory / 'run/persona.json').read_bytes() == persona.read_bytes()
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['error'] is None
    assert execution['guest_entry_return'] == 1 and not execution['artifacts']
    api = case['module'] + '.' + case['export']
    events = [event for event in execution['api_events'] if event['api'] == api]
    for event, vector in zip(events, vectors, strict=True):
        assert all(event[field] == vector[field] for field in ('arguments', 'result', 'last_error'))
        assert not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events, clock_seed=execution['configuration']['clock_seed'])


def run(root, fixture_root, bundle):
    headers = templates(fixture_root)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        directory = root / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        persona = directory / 'persona.json'
        persona.write_text(json.dumps(PERSONA) + '\n', encoding='utf-8')
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample), '--output',
            str(directory / 'run'), '--persona', str(persona), '--max-instructions', str(BUDGET),
            '--timeout-us', str(TIMEOUT_US)], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.stderr)
        observe(directory, case, header, receipt)
        print(f'{name} verified', flush=True)


if __name__ == '__main__':
    run(*(Path(argument).resolve() for argument in sys.argv[1:]))
