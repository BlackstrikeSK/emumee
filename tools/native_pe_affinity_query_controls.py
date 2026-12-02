"""Check caller-width process and system affinity buffers in contained guests."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from native_pe_crt_string_reference import INVENTORY, ROOT, Guest, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
EXPORT = 'GetProcessAffinityMask'
HELPERS = ('SetLastError', 'GetLastError', 'GetCurrentProcess', 'GetCurrentProcessId', 'OpenProcess', 'CloseHandle')
FILL = b'\xa5' * 16


def cases():
    for width, architecture in ((4, 'x86'), (8, 'x64')):
        for cores in (1, 17, 32):
            yield f'{architecture}-affinity-{cores * 2}', dict(
                module='kernel32', export=EXPORT, width=width, architecture=architecture, cores=cores)


def persona(case):
    return {'cpu': {'cores': case['cores'], 'threads_per_core': 2}}


def program(case, header):
    width = case['width']
    mask = ((1 << min(case['cores'] * 2, width * 8)) - 1).to_bytes(width, 'little')
    probe = Probe(case, header, helpers=HELPERS)
    saved_pid = probe.blob(b'\0' * width)
    saved_handle = probe.blob(b'\0' * width)
    probe.call(3, [])
    probe.save(saved_pid)
    vectors = []
    for mode, access, result, error in (
        ('pseudo', None, 1, POISON), ('open', 0x400, 1, POISON), ('open', 0x1000, 1, POISON),
        ('open', 0, 0, 6), ('unknown', None, 0, 6), ('null-output', None, 0, 87),
    ):
        process = probe.blob(FILL)
        system = probe.blob(FILL)
        if mode in ('pseudo', 'null-output'):
            probe.call(2, [])
            probe.save(saved_handle)
        elif mode == 'open':
            probe.call(4, [access, 0, (saved_pid,)])
            probe.save(saved_handle)
        handle = 0 if mode == 'unknown' else (saved_handle,)
        args = [handle, process, 0 if mode == 'null-output' else system]
        probe.call(0, [POISON])
        probe.call(len(HELPERS), args)
        probe.expect(result)
        probe.call(1, [])
        probe.expect(error)
        expected = (mask + FILL)[:len(FILL)] if result else FILL
        for address in (process, system):
            for offset in range(0, len(expected), 4):
                read_dword(probe, address + offset, int.from_bytes(expected[offset:offset+4], 'little'))
        if mode == 'open':
            probe.call(5, [(saved_handle,)])
            probe.expect(1)
        vectors.append(dict(mode=mode, access=access, output=args[1:], result=result, last_error=error,
                            buffers=[process, system], bytes=expected.hex()))
    return probe.finish(), vectors


def frozen_controls(fixtures):
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == load(INVENTORY)['sources'][SOURCE]
    callback = functions(SOURCE, raw, {EXPORT})[EXPORT]
    headers = templates(fixtures)
    for name, case in cases():
        sample, vectors = program(case, headers[case['width']])
        guest = Guest(case, sample)
        guest.get_ptr_size = lambda: case['width']
        observed = []
        for vector in vectors:
            args = [0, *vector['output']]
            result = callback(guest, guest, args)
            assert result == 1
            buffers = [guest.mem_read(address, len(FILL)) for address in vector['buffers']]
            for address, actual in zip(args[1:], buffers, strict=True):
                expected = (b'\1' + b'\0' * (case['width'] - 1) + FILL)[:len(FILL)] if address else FILL
                assert actual == expected
            observed.append(dict(result=result, buffers=[value.hex() for value in buffers]))
        yield dict(case=name, observations=observed)


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, vectors = program(case, header)
    assert sample.read_bytes() == image
    configuration = directory / 'persona.json'
    assert load(configuration) == persona(case)
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    prepared = directory / 'run/persona.json'
    assert prepared.read_bytes() == configuration.read_bytes()
    assert execution['configuration']['input_json_sha256'] == hashlib.sha256(prepared.read_bytes()).hexdigest()
    assert execution['completion_reason'] == 'entry_return'
    assert execution['guest_entry_return'] == 1 and execution['error'] is None
    assert not execution['artifacts'] and execution['network']['calls'] == 0
    events = [event for event in execution['api_events'] if event['api'] == f'kernel32.{EXPORT}']
    opened_events = iter(event for event in execution['api_events'] if event['api'] == 'kernel32.OpenProcess')
    for event, vector in zip(events, vectors, strict=True):
        if vector['mode'] == 'open':
            opened = next(opened_events)
            assert opened['arguments'][0] == vector['access'] and opened['result'] != 0
            handle = opened['result']
        elif vector['mode'] == 'unknown':
            handle = 0
        else:
            handle = (1 << (case['width'] * 8)) - 1
        assert event['arguments'] == [handle, *vector['output']]
        assert all(event[key] == vector[key] for key in ('result', 'last_error'))
        assert not event['pending'] and event['error'] is None
    assert next(opened_events, None) is None
    return dict(case=directory.name, events=events, expected=vectors)


def run(output, fixtures, bundle):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        directory = output / name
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
