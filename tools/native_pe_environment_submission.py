"""Exercise the packaged guest environment with explicit synthetic overrides."""

import json
from pathlib import Path
import subprocess
import sys

from native_pe_environment_controls import ENVIRONMENT, SPECIFICATION, ZERO, cases, program
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates


def observe(directory, case, header, receipt):
    name, export = directory.name, case['export']
    sample = directory / 'sample.exe'
    image, expected = program(case, header)
    assert sample.read_bytes() == image and load(directory / 'inputs.json') == SPECIFICATION
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    request = load(directory / 'run/request.json')
    assert request['invocation']['environment'] == ENVIRONMENT
    assert execution['completion_reason'] == 'entry_return' and execution['error'] is None
    assert execution['guest_entry_return'] == 1 and not execution['artifacts']
    api = 'kernel32.' + export
    events = [event for event in execution['api_events'] if event['api'] == api]
    for event, vector in zip(events, expected, strict=True):
        assert event['last_error'] == vector['last_error'] and not event['pending']
        for index, pair in enumerate(zip(event['arguments'], vector['arguments'], strict=True)):
            actual, wanted = pair
            if index not in vector['indirect']:
                assert actual == wanted, (name, event)
            else:
                assert actual > 0
        if vector['result'] == ZERO:
            assert event['result'] > 0, (name, event)
        else:
            assert event['result'] == vector['result'], (name, event)
    snapshots = execution['environment_blocks']
    if export.startswith('GetEnvironmentStrings'):
        assert not snapshots['live'] and snapshots['mapped_bytes'] == 0
        assert snapshots['lifetime_allocations'] == 1
        allocated, freed = snapshots['events']
        assert (allocated['operation'], freed['operation']) == ('allocated', 'freed')
        assert allocated['address'] == freed['address'] == events[0]['result']
    elif export.startswith('FreeEnvironmentStrings'):
        assert snapshots['lifetime_allocations'] == 2
        assert len(snapshots['live']) == 1 and len(snapshots['events']) == 3
        wrong, right, freed = snapshots['events']
        assert wrong['address'] == snapshots['live'][0]['address'] == events[0]['arguments'][0]
        assert right['address'] == freed['address'] == events[1]['arguments'][0] == events[2]['arguments'][0]
        assert right['encoding'] == freed['encoding'] != wrong['encoding']
    return dict(case=name, events=events, snapshots=snapshots)


def run(root, fixture_root, bundle, *, prior_only=False):
    headers = templates(fixture_root)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        export = case['export']
        if prior_only and (export.startswith('SetEnvironmentVariable') or export == 'FreeEnvironmentStrings'):
            continue
        directory = root / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        image, _ = program(case, header)
        sample.write_bytes(image)
        specification = directory / 'inputs.json'
        specification.write_text(json.dumps(SPECIFICATION) + '\n', encoding='utf-8')
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample), '--output',
            str(directory / 'run'), '--inputs', str(specification), '--max-instructions', str(BUDGET),
            '--timeout-us', str(TIMEOUT_US)], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.stderr)
        observe(directory, case, header, receipt)
        print(f'{name} verified', flush=True)


if __name__ == '__main__':
    paths = [Path(argument).resolve() for argument in sys.argv[1:4]]
    run(*paths, prior_only=len(sys.argv) > 4 and sys.argv[4] == '--prior')
