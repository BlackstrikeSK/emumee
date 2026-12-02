"""Verify the frozen Windows path join in the submitted SHLWAPI PathAppend calls."""

import argparse
import hashlib
import json
import ntpath
from pathlib import Path
import subprocess
from types import MethodType, SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_shlwapi_path_void_controls import PathGuest, SOURCE
from native_pe_winstrings_guest import Probe


PROFILES = (
    ('relative', 'C:\\work', 'notes.txt', 'C:\\work\\notes.txt', False),
    ('rooted-child', 'C:\\work', '\\notes.txt', 'C:\\notes.txt', True),
    ('alternate-drive', 'C:\\work', 'D:notes.txt', 'D:notes.txt', True),
    ('same-drive', 'C:work', 'c:notes.txt', 'c:work\\notes.txt', True),
    ('unc', '\\\\server\\share', 'notes.txt', '\\\\server\\share\\notes.txt', False),
    ('unc-rooted', '\\\\server\\share\\work', '\\notes.txt', '\\\\server\\share\\notes.txt', True),
    ('forward-slashes', 'C:/work/drafts', 'folder/notes.txt', 'C:\\work\\drafts\\folder\\notes.txt', True),
    ('navigation', '..\\drafts', 'notes.txt', '..\\drafts\\notes.txt', False),
    ('empty-child', 'C:\\work', '', 'C:\\work\\', True),
    ('null-child', 'C:\\work', None, 'C:\\work', True),
)


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for suffix in ('A', 'W'):
            export = 'PathAppend' + suffix
            for label, base, child, result, negative in PROFILES:
                yield f'{architecture}-{export}-{label}', dict(
                    module='shlwapi', architecture=architecture, width=pointer_width, export=export,
                    wide=suffix == 'W', base=base, child=child, result=result, negative=negative)


def program(case, header):
    encoding = 'utf-16le' if case['wide'] else 'ascii'
    base = (case['base'] + '\0').encode(encoding).ljust(128, b'\xa5')
    prefix = (case['result'] + '\0').encode(encoding)
    expected = prefix + base[len(prefix):]
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    dest = probe.blob(base)
    child = 0 if case['child'] is None else probe.blob((case['child'] + '\0').encode(encoding))
    args = [dest, child]
    probe.call(0, [POISON])
    probe.call(2, args)
    probe.expect(int(child != 0))
    probe.call(1, [])
    probe.expect(POISON)
    for offset in range(0, len(expected), 4):
        read_dword(probe, dest + offset, int.from_bytes(expected[offset:offset+4], 'little'))
    return probe.finish(), args, expected


def frozen_controls(fixtures):
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(INVENTORY.read_bytes())['sources'][SOURCE]
    callbacks = functions(SOURCE, raw, {'PathAppend', 'join_windows_path'}, {'os': SimpleNamespace(path=ntpath)})
    headers = templates(fixtures)
    for name, case in cases():
        image, args, expected = program(case, headers[case['width']])
        guest = PathGuest(case, image)
        guest.join_windows_path = MethodType(callbacks['join_windows_path'], guest)
        try:
            result = callbacks['PathAppend'](guest, guest, list(args), {'func_name': 'shlwapi.' + case['export']})
        except MemoryError:
            assert args[1] == 0
            result = 'inaccessible_child'
        else:
            assert args[1] != 0 and result == 1
        assert guest.mem_read(args[0], len(expected)) == expected
        yield dict(case=name, result=result, output=expected.hex())


def verify_case(directory, case, header, receipt, *, negative=False):
    sample = directory / 'sample.exe'
    image, args, expected = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    event, = [event for event in execution['api_events'] if event['api'] == f"shlwapi.{case['export']}"]
    assert event['arguments'] == args and not event['pending'] and event['error'] is None
    assert event['last_error'] == POISON
    if negative:
        assert execution['guest_entry_return'] != 1
    else:
        assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
        assert execution['error'] is None and not execution['artifacts'] and event['result'] == int(args[1] != 0)
    return dict(case=directory.name, event=event, output=expected.hex())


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
