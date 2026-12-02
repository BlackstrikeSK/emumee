"""Verify the frozen unsuffixed SHLWAPI PathCanonicalize spelling."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_shlwapi_path_void_controls import PathGuest, SOURCE
from native_pe_winstrings_guest import Probe


EXPORT = 'PathCanonicalize'
SIZE = 96
PROFILES = (
    ('wide-copy', 'C:\\café\\readme.txt', False, True),
    ('navigation-unchanged', 'C:\\docs\\.\\draft\\..\\notes', False, True),
    ('overlap', 'C:\\café\\..\\docs', True, False),
    ('empty', '', False, True),
)


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for label, text, in_place, negative in PROFILES:
            yield f'{architecture}-{label}', dict(
                module='shlwapi', architecture=architecture, width=pointer_width, wide=True,
                export=EXPORT, text=text, in_place=in_place, negative=negative)


def program(case, header):
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    text = (case['text'] + '\0').encode('utf-16le')
    expected = text.ljust(SIZE, b'\xa5')
    source = probe.blob(expected)
    target = source if case['in_place'] else probe.blob(b'\xa5' * SIZE)
    probe.call(0, [POISON])
    probe.call(2, [target, source])
    probe.expect(1)
    probe.call(1, [])
    probe.expect(POISON)
    for address in dict.fromkeys((target, source)):
        for offset in range(0, SIZE, 4):
            read_dword(probe, address + offset, int.from_bytes(expected[offset:offset + 4], 'little'))
    return probe.finish(), [target, source], expected


def frozen_controls(fixtures):
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(INVENTORY.read_bytes())['sources'][SOURCE]
    callback = functions(SOURCE, raw, {EXPORT})[EXPORT]
    headers = templates(fixtures)
    for name, case in cases():
        image, arguments, expected = program(case, headers[case['width']])
        guest = PathGuest(case, image)
        assert callback(guest, guest, list(arguments), {'func_name': 'shlwapi.' + EXPORT}) == 1
        assert all(guest.mem_read(address, SIZE) == expected for address in arguments)
        yield dict(case=name, destination=expected.hex())


def verify_case(directory, case, header, receipt, *, negative=False):
    image, arguments, expected = program(case, header)
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    event, = [event for event in execution['api_events'] if event['api'] == f'shlwapi.{EXPORT}']
    assert event['arguments'] == arguments and not event['pending'] and event['error'] is None
    assert event['result'] == 1 and event['last_error'] == POISON
    if negative:
        assert execution['guest_entry_return'] != 1
    else:
        assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
        assert execution['error'] is None and not execution['artifacts']
    return dict(case=directory.name, event=event, destination=expected.hex())


def run(output, fixtures, bundle, *, negative=False):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        if negative and not case['negative']:
            continue
        directory = output / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--max-instructions', str(BUDGET),
            '--timeout-us', str(TIMEOUT_US)], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        if not negative:
            assert completed.returncode == 0, (name, completed.stderr)
        verify_case(directory, case, header, receipt, negative=negative)
        print(f'{name} ' + ('caught the old behavior' if negative else 'verified'), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--negative', action='store_true')
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(list(frozen_controls(args.fixtures.resolve())), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), negative=args.negative)
