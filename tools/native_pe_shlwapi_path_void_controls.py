"""Check SHLWAPI path mutations and the caller accumulator on both guest widths."""

import argparse
from functools import cache
import hashlib
import json
import ntpath
from pathlib import Path
import subprocess

from native_pe_crt_string_reference import Guest, INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_user_memory_voids import void_call
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/shlwapi.py'
OPERATIONS = ('PathRemoveExtension', 'PathStripPath')


def cases():
    for architecture, pointer_bytes in (('x86', 4), ('x64', 8)):
        for operation in OPERATIONS:
            for suffix in ('A', 'W'):
                export = operation + suffix
                yield f'{architecture}-{export}', dict(module='shlwapi', export=export, operation=operation,
                                                      width=pointer_bytes, architecture=architecture, wide=suffix == 'W')


def program(case, header):
    encoding = 'utf-16le' if case['wide'] else 'ascii'
    name = 'café' if case['wide'] else 'readme'
    path = 'C:\\build.v2\\' + name
    if case['operation'] == 'PathRemoveExtension':
        vectors = ((path + '.out.txt', path + '.out'), (path, path), ('', ''))
    else:
        vectors = ((path + '.txt', name + '.txt'), (name, name), ('C:\\build.v2\\', ''))
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    observations = []
    for before, after in vectors:
        data = (before + '\0').encode(encoding).ljust(64, b'\xa5')
        changed = (after + '\0').encode(encoding)
        expected = changed + data[len(changed):]
        address = probe.blob(data)
        probe.call(0, [POISON])
        void_call(probe, 2, [address])
        probe.call(1, [])
        probe.expect(POISON)
        for offset in range(0, len(expected), 4):
            read_dword(probe, address + offset, int.from_bytes(expected[offset:offset + 4], 'little'))
        observations.append((address, expected))
    return probe.finish(), observations


@cache
def baselines():
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    return functions(SOURCE, raw, set(OPERATIONS), {'ntpath': ntpath})


class PathGuest(Guest):
    def __init__(self, case, image):
        super().__init__(case, image)
        self.char_bytes = 2 if case['wide'] else 1

    def get_char_width(self, _):
        return self.char_bytes

    @staticmethod
    def get_encoding(width):
        return 'utf-16le' if width == 2 else 'ascii'


def observe_frozen(root):
    headers = templates(root)
    for name, case in cases():
        image, vectors = program(case, headers[case['width']])
        guest = PathGuest(case, image)
        callback = baselines()[case['operation']]
        replay = []
        for address, expected in vectors:
            returned = callback(guest, guest, [address], {'func_name': 'shlwapi.' + case['export']})
            observed = guest.mem_read(address, len(expected))
            assert observed == expected, (name, observed, expected)
            assert returned == (address if case['operation'] == 'PathRemoveExtension' else None)
            replay.append(dict(address=address, memory=observed.hex(), frozen_result=returned))
        yield dict(case=name, vectors=replay)


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, vectors = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    events = [event for event in execution['api_events'] if event['api'] == f"shlwapi.{case['export']}"]
    for event, (address, _) in zip(events, vectors, strict=True):
        assert event['arguments'] == [address] and event['result'] is None
        assert event['last_error'] == POISON and not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events)


def run(output, fixtures, bundle, *, negative=False):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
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
        if negative:
            execution = check_submitted(directory, sample, case['architecture'], receipt, None)
            events = [event for event in execution['api_events'] if event['api'] == f"shlwapi.{case['export']}"]
            assert len(events) == 1 and events[0]['result'] == 0 and execution['guest_entry_return'] != 1
            print(f'{name} caught the old ABI', flush=True)
        else:
            assert completed.returncode == 0, (name, completed.stderr)
            verify_case(directory, case, header, receipt)
            print(f'{name} verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--negative', action='store_true')
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(list(observe_frozen(args.fixtures.resolve())), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), negative=args.negative)
