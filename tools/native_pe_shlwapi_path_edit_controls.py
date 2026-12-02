"""Verify bounded SHLWAPI path edits against a native Windows oracle and the guest."""

import argparse
import ctypes
import json
from pathlib import Path
import subprocess

from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


LONG = 'a' * 258
BUFFER_BYTES = 544
BUFFER_RVA = 0x3900

# Profiles give the input, optional second argument, return (or pointer offset),
# output, and whether the pre-fix model is expected to disagree.
PROFILES = {
    'PathAddBackslash': (
        ('append', ('relative',), 9, 'relative\\', False),
        ('already', ('dir\\',), 4, 'dir\\', False),
        ('empty', ('',), 0, '', True),
        ('fits', (LONG,), 259, LONG + '\\', False),
        ('too-long', (LONG + 'a',), None, LONG + 'a', True),
        ('already-at-limit', (LONG + '\\',), 259, LONG + '\\', False),
    ),
    'PathRemoveFileSpec': (
        ('file', ('C:\\folder\\file',), 1, 'C:\\folder', False),
        ('drive-root', ('C:\\',), 0, 'C:\\', False),
        ('drive-relative', ('C:file',), 1, 'C:', True),
        ('leading-backslash', ('\\file',), 1, '\\', True),
        ('unc-share', ('\\\\server\\share',), 1, '\\\\server', False),
        ('forward-slash', ('folder/file',), 1, '', True),
        ('filename', ('file.txt',), 1, '', False),
        ('empty', ('',), 0, '', False),
    ),
    'PathRenameExtension': (
        ('replace', ('file.old', '.new'), 1, 'file.new', False),
        ('remove', ('file.old', ''), 1, 'file', False),
        ('no-leading-dot', ('file.old', 'new'), 1, 'filenew', False),
        ('directory-dot', ('dir.old\\file', '.new'), 1, 'dir.old\\file.new', False),
        ('space', ('file.old name', '.new'), 1, 'file.old name.new', True),
        ('fits', (LONG, '.'), 1, LONG + '.', False),
        ('too-long', (LONG, '.x'), 0, LONG, True),
    ),
}


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for operation, profiles in PROFILES.items():
            for suffix in ('A', 'W'):
                export = operation + suffix
                for label, inputs, result, after, negative in profiles:
                    yield f'{architecture}-{export}-{label}', dict(
                        module='shlwapi', architecture=architecture, width=pointer_width, export=export,
                        operation=operation, inputs=inputs, result=result, after=after, negative=negative,
                        unit_bytes=2 if suffix == 'W' else 1, pointer=operation == 'PathAddBackslash')


def encode(text, case):
    return (text + '\0').encode('utf-16le' if case['unit_bytes'] == 2 else 'ascii')


def buffer_pair(case):
    before = encode(case['inputs'][0], case).ljust(BUFFER_BYTES, b'\xa5')
    prefix = encode(case['after'], case)
    assert len(before) == BUFFER_BYTES and len(prefix) <= BUFFER_BYTES
    expected = prefix + before[len(prefix):]
    return before, expected


def program(case, header):
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    before, expected = buffer_pair(case)
    probe.write(BUFFER_RVA, before)
    address = probe.base + BUFFER_RVA
    arguments = [address, *(probe.blob(encode(value, case)) for value in case['inputs'][1:])]
    result = case['result']
    if case['pointer']:
        result = 0 if result is None else address + result * case['unit_bytes']
    probe.call(0, [POISON])
    probe.call(2, arguments)
    probe.expect(result, pointer=case['pointer'])
    probe.call(1, [])
    probe.expect(POISON)
    for offset in range(0, len(expected), 4):
        read_dword(probe, address + offset, int.from_bytes(expected[offset:offset + 4], 'little'))
    return probe.finish(), arguments, result


def native_observations():
    # Native calls receive storage larger than MAX_PATH on every vector.
    dll = ctypes.WinDLL('shlwapi', use_last_error=True)
    for name, case in cases():
        if case['architecture'] != 'x64':
            continue
        char_type = ctypes.c_wchar if case['unit_bytes'] == 2 else ctypes.c_char
        assert ctypes.sizeof(char_type) == case['unit_bytes']
        function = getattr(dll, case['export'])
        function.argtypes = [ctypes.POINTER(char_type)] * len(case['inputs'])
        function.restype = ctypes.c_void_p if case['pointer'] else ctypes.c_int
        before, expected = buffer_pair(case)
        input_buffer = (char_type * (BUFFER_BYTES // case['unit_bytes'])).from_buffer_copy(before)
        remaining = []
        for value in case['inputs'][1:]:
            raw = encode(value, case)
            remaining.append((char_type * (len(raw) // case['unit_bytes'])).from_buffer_copy(raw))
        ctypes.set_last_error(POISON)
        result = function(input_buffer, *remaining)
        if case['pointer'] and result is not None:
            result = (result - ctypes.addressof(input_buffer)) // case['unit_bytes']
        last_error = ctypes.get_last_error()
        observed = ctypes.string_at(ctypes.addressof(input_buffer), BUFFER_BYTES)
        assert (result, last_error, observed) == (case['result'], POISON, expected), (name, result, last_error)
        yield dict(case=name, result=result, last_error=last_error, memory=observed.hex())


def verify_case(directory, case, header, receipt, *, negative=False):
    image, arguments, result = program(case, header)
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    event, = [event for event in execution['api_events'] if event['api'] == f"shlwapi.{case['export']}"]
    assert event['arguments'] == arguments and not event['pending'] and event['error'] is None
    assert event['last_error'] == POISON
    if negative:
        assert execution['guest_entry_return'] != 1
    else:
        assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
        assert execution['error'] is None and not execution['artifacts'] and event['result'] == result
    return dict(case=directory.name, event=event, entry_return=execution['guest_entry_return'])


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
    parser.add_argument('--fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--negative', action='store_true')
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(list(native_observations()), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), negative=args.negative)
