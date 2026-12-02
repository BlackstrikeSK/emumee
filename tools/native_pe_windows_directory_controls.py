"""Exercise Windows-directory lengths, encodings and transactional guest writes."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, Guest, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
EXPORTS = ('GetSystemDirectoryA', 'GetSystemDirectoryW',
           'GetWindowsDirectory', 'GetWindowsDirectoryA', 'GetWindowsDirectoryW')
FILL = b'\xa5' * 64
DIRECTORIES = {'windows_directory': r'C:\Windows', 'system_directory': r'C:\Windows\System32'}


def cases():
    for width, architecture in ((4, 'x86'), (8, 'x64')):
        for export in EXPORTS:
            yield f'{architecture}-{export}', dict(module='kernel32', export=export,
                                                       architecture=architecture, width=width)


def program(case, header):
    export = case['export']
    key = 'system_directory' if export.startswith('GetSystem') else 'windows_directory'
    wide = export.endswith('W')
    path = (DIRECTORIES[key] + '\0').encode('utf-16le' if wide else 'cp1252')
    count = len(path) // (2 if wide else 1)
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    controls = []
    for mode, capacity, result, error in (
        ('null', 0, count, POISON),
        ('small', 0, count, POISON),
        ('small', count - 1, count, POISON),
        ('fit', count, count - 1, POISON),
        ('fit', count + 1, count - 1, POISON),
        ('null', count, 0, 87),
        ('unmapped', count, 0, 998),
    ):
        storage = probe.blob(FILL)
        output = 0 if mode == 'null' else 1 if mode == 'unmapped' else storage
        expected = (path + FILL)[:len(FILL)] if mode == 'fit' else FILL
        probe.call(0, [POISON])
        probe.call(2, [output, capacity])
        probe.expect(result)
        probe.call(1, [])
        probe.expect(error)
        for offset in range(0, len(expected), 4):
            read_dword(probe, storage + offset, int.from_bytes(expected[offset:offset+4], 'little'))
        controls.append(dict(arguments=[output, capacity], result=result, last_error=error,
                             storage=storage, bytes=expected.hex()))
    return probe.finish(), controls


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, expected = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return'
    assert execution['guest_entry_return'] == 1 and execution['error'] is None
    assert not execution['artifacts'] and execution['network']['calls'] == 0
    name = f"kernel32.{case['export']}"
    events = [event for event in execution['api_events'] if event['api'] == name]
    for event, vector in zip(events, expected, strict=True):
        assert all(event[key] == vector[key] for key in ('arguments', 'result', 'last_error'))
        assert not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events, expected=expected)


def frozen_controls(fixtures):
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == load(INVENTORY)['sources'][SOURCE]
    callbacks = functions(SOURCE, raw, {'GetSystemDirectory', 'GetWindowsDirectory'}, {
        'windefs': SimpleNamespace(ERROR_INSUFFICIENT_BUFFER=122, ERROR_SUCCESS=0),
    })
    headers = templates(fixtures)
    for name, case in cases():
        sample, controls = program(case, headers[case['width']])
        export = case['export']
        base = export[:-1] if export.endswith(('A', 'W')) else export
        guest = Guest(case, sample)
        guest.GetSystemDirectory = callbacks['GetSystemDirectory'].__get__(guest)
        guest.get_char_width = lambda _: 2 if export.endswith('W') else 1
        guest.set_last_error = lambda error: setattr(guest, 'last_error', error)
        observations = []
        for control in controls:
            guest.last_error = POISON
            arguments = control['arguments'].copy()
            try:
                result = callbacks[base](guest, guest, arguments, {'func_name': f'kernel32.{export}'})
            except MemoryError:
                result = None
            memory = guest.mem_read(control['storage'], len(FILL)).hex()
            observations.append(dict(result=result, last_error=guest.last_error, bytes=memory))
        yield dict(case=name, observations=observations)


def run(output, fixtures, bundle):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        directory = output / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        command = [str(bundle / 'emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
                   '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)]
        completed = subprocess.run(command, capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.stderr)
        verify_case(directory, case, header, receipt)
        print(f'{name} verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(list(frozen_controls(args.fixtures)), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve())
