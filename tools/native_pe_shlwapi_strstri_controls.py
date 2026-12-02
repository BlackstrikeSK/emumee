"""Verify bounded case-insensitive SHLWAPI substring lookup."""

import argparse
import ctypes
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


PROFILES = (
    ('ascii-first', 'xAB-ab', 'ab', 1, False),
    ('accent-first', 'vCAFÉ-café', 'café', 1, True),
    ('accent-distinct', 'é', 'e', None, False),
    ('miss', 'prefix', 'other', None, False),
    ('empty-needle', 'prefix', '', None, True),
    ('both-empty', '', '', None, True),
)
WIDE_ONLY = ('supplementary-prefix', '😃Élan', 'él', 2, True)


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for suffix in ('A', 'W'):
            export = 'StrStrI' + suffix
            for label, haystack, needle, units, negative in (
                (*PROFILES, WIDE_ONLY) if suffix == 'W' else PROFILES
            ):
                yield f'{architecture}-{export}-{label}', dict(
                    module='shlwapi', architecture=architecture, width=pointer_width, export=export,
                    wide=suffix == 'W', haystack=haystack, needle=needle, offset=units, negative=negative)


def encode(text, case):
    return (text + '\0').encode('utf-16le' if case['wide'] else 'cp1252')


def program(case, header):
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    data = [encode(case[field], case).ljust(32, b'\xa5') for field in ('haystack', 'needle')]
    args = [probe.blob(raw) for raw in data]
    units = case['offset']
    result = 0 if units is None else args[0] + units * (2 if case['wide'] else 1)
    probe.call(0, [POISON])
    probe.call(2, args)
    probe.expect(result, pointer=True)
    probe.call(1, [])
    probe.expect(POISON)
    for address, raw in zip(args, data, strict=True):
        for offset in range(0, len(raw), 4):
            read_dword(probe, address + offset, int.from_bytes(raw[offset:offset+4], 'little'))
    return probe.finish(), args, result


class StringGuest(PathGuest):
    @staticmethod
    def get_encoding(width):
        return 'utf-16le' if width == 2 else 'cp1252'


def frozen_controls(fixtures):
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(INVENTORY.read_bytes())['sources'][SOURCE]
    callback = functions(SOURCE, raw, {'StrStrI'})['StrStrI']
    headers = templates(fixtures)
    for name, case in cases():
        image, args, expected = program(case, headers[case['width']])
        guest = StringGuest(case, image)
        observed = callback(guest, guest, list(args), {'func_name': 'shlwapi.' + case['export']})
        yield dict(case=name, observed=observed, expected=expected, differs=observed != expected)


def native_observations():
    dll = ctypes.WinDLL('shlwapi')
    for name, case in cases():
        if case['architecture'] != 'x64':
            continue
        char_type = ctypes.c_wchar if case['wide'] else ctypes.c_char
        size = ctypes.sizeof(char_type)
        function = getattr(dll, case['export'])
        function.argtypes = [ctypes.POINTER(char_type)] * 2
        function.restype = ctypes.c_void_p
        arguments = []
        for field in ('haystack', 'needle'):
            data = encode(case[field], case)
            arguments.append((char_type * (len(data) // size)).from_buffer_copy(data))
        address = function(*arguments)
        offset = None if address is None else (address - ctypes.addressof(arguments[0])) // size
        assert offset == case['offset'], (name, offset)
        yield dict(case=name, offset=offset)


def verify_case(directory, case, header, receipt, *, negative=False):
    sample = directory / 'sample.exe'
    image, args, result = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    event, = [event for event in execution['api_events'] if event['api'] == f"shlwapi.{case['export']}"]
    assert event['arguments'] == args and not event['pending'] and event['error'] is None
    assert event['last_error'] == POISON
    if negative:
        assert execution['guest_entry_return'] != 1 and event['result'] != result
    else:
        assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
        assert execution['error'] is None and not execution['artifacts'] and event['result'] == result
    return dict(case=directory.name, event=event)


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
    parser.add_argument('--native', action='store_true')
    args = parser.parse_args()
    if args.native:
        print(json.dumps(list(native_observations()), indent=2))
    elif args.output is None:
        print(json.dumps(list(frozen_controls(args.fixtures.resolve())), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), negative=args.negative)
