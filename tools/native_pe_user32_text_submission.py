"""Verify the packaged User32 text controls and their diagnostics."""

from pathlib import Path
import subprocess
import sys

from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_user32_text_controls import cases, program


def observe(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, vectors = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['error'] is None
    assert execution['guest_entry_return'] == 1 and not execution['artifacts']
    export = case['export']
    events = [event for event in execution['api_events'] if event['api'] == 'user32.' + export]
    for event, vector in zip(events, vectors, strict=True):
        assert event['arguments'] == vector['arguments'] and event['result'] == vector['result']
        assert event['last_error'] == POISON and not event['pending'] and event['error'] is None
    expected = []
    if case['profile'] == 'boundary':
        if export.startswith('CharNext'):
            expected.append('CharNext: inaccessible source')
        elif export == 'OemToCharA':
            expected.extend(('OemToCharA: inaccessible source', 'OemToCharA: inaccessible destination'))
        elif 'Buff' in export:
            expected.extend(('User32 case mapping count exceeds bound', 'User32 case mapping source inaccessible'))
    assert execution.get('string_api_unsupported', []) == expected
    return dict(case=directory.name, events=events, diagnostics=expected)


def run(root, fixture_root, bundle):
    headers = templates(fixture_root)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        directory = root / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample), '--output',
            str(directory / 'run'), '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.stderr)
        observe(directory, case, header, receipt)
        print(f'{name} verified', flush=True)


if __name__ == '__main__':
    run(*(Path(argument).resolve() for argument in sys.argv[1:]))
