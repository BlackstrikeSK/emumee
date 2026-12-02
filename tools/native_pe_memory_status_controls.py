"""Check the guest memory-status layouts, bounds and configured values."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, Guest, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_user_memory_voids import void_call
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


CPU_SOURCE = 'src/emumee/cpu.py'
KERNEL32_SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
INSTALLED = 'GetPhysicallyInstalledSystemMemory'
EXPORTS = ('GlobalMemoryStatus', 'GlobalMemoryStatusEx', INSTALLED)
PROFILES = (('tie-even', 200, 187), ('tie-odd', 200, 185), ('large', 8192, 2056))
MIB = 1024 * 1024
GUARD = b'\xa5' * 8


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for export in EXPORTS:
            for label, total, available in PROFILES:
                yield f'{architecture}-{export}-{label}', dict(
                    module='kernel32', export=export, architecture=architecture, width=pointer_width,
                    total=total, available=available)


def persona(case):
    return dict(physical_memory_mb=case['total'], available_memory_mb=case['available'])


def expected(case):
    export = case['export']
    if export == INSTALLED:
        return struct.pack('<Q', case['total'] * 1024)
    width = case['width']
    total = case['total'] * MIB
    available = case['available'] * MIB
    load = round((total - available) * 100 / total)
    extent = (0x7ffffffeffff if width == 8 else 0x7ffeffff) - 0x10000
    free = extent - (1024 if width == 8 else 256) * MIB
    values = (total, available, total + 8192 * MIB, available + 4096 * MIB, extent, free)
    if export == 'GlobalMemoryStatusEx':
        return struct.pack('<II7Q', 64, load, *values, 0)
    if width == 8:
        return struct.pack('<II6Q', 56, load, *values)
    return struct.pack('<8I', 32, load, *(min(value, 0xffffffff) for value in values))


def program(case, header):
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    export = case['export']
    extended = export == 'GlobalMemoryStatusEx'
    void = export == 'GlobalMemoryStatus'
    output = expected(case)
    storage = b'\xa5' * (len(output) + len(GUARD))
    vectors = []
    if extended:
        vectors.append(('buffer', struct.pack('<I', 64) + storage[4:], output + GUARD, 1, POISON))
        for length in (0, 63, 65):
            bad = struct.pack('<I', length) + storage[4:]
            vectors.append(('buffer', bad, bad, 0, 87))
        vectors.extend([('null', storage, storage, 0, 87), ('unmapped', storage, storage, 0, 998)])
    else:
        vectors.append(('buffer', storage, output + GUARD, None if void else 1, POISON))
        vectors.append(('null', storage, storage, None if void else 0, POISON if void else 87))
    controls = []
    for mode, initial, after, result, error in vectors:
        destination = probe.blob(initial)
        pointer = 0 if mode == 'null' else 1 if mode == 'unmapped' else destination
        probe.call(0, [POISON])
        if void:
            void_call(probe, 2, [pointer])
        else:
            probe.call(2, [pointer])
            probe.expect(result)
        probe.call(1, [])
        probe.expect(error)
        for offset in range(0, len(after), 4):
            read_dword(probe, destination + offset, int.from_bytes(after[offset:offset+4], 'little'))
        controls.append(dict(arguments=[pointer], result=result, last_error=error,
                             destination=destination, bytes=after.hex()))
    return probe.finish(), controls


def frozen_controls(fixtures):
    def pinned(source):
        raw = (ROOT / source).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == load(INVENTORY)['sources'][source]
        return raw

    names = {'_global_memory_status', '_global_memory_status_ex', '_memory_values'}
    hooks = functions(CPU_SOURCE, pinned(CPU_SOURCE), names, {'struct': struct})
    installed = functions(KERNEL32_SOURCE, pinned(KERNEL32_SOURCE), {INSTALLED})[INSTALLED]
    headers = templates(fixtures)
    for name, case in cases():
        sample, vectors = program(case, headers[case['width']])
        export = case['export']
        guest = Guest(case, sample)
        guest.get_ptr_size = lambda: case['width']
        guest.set_last_error = lambda error: setattr(guest, 'last_error', error)
        model = SimpleNamespace(persona=persona(case))
        model._memory_values = hooks['_memory_values'].__get__(model)
        observations = []
        for vector in vectors:
            args = vector['arguments']
            guest.last_error = POISON
            if export == INSTALLED:
                result = installed(guest, guest, args) if args[0] else None
            else:
                hook = hooks['_global_memory_status' + ('_ex' if export.endswith('Ex') else '')]
                result = hook(model, guest, f'kernel32.{export}', None, args)
            after = guest.mem_read(vector['destination'], len(vector['bytes']) // 2).hex()
            observations.append(dict(result=result, last_error=guest.last_error, bytes=after))
        if export == INSTALLED:
            assert observations[0]['bytes'] == (struct.pack('<Q', 0x200000) + GUARD).hex()
        else:
            for expected_vector, observation in zip(vectors, observations, strict=True):
                assert observation['bytes'] == expected_vector['bytes']
                assert observation['last_error'] == expected_vector['last_error']
                assert observation['result'] == (0 if expected_vector['result'] is None else expected_vector['result'])
        yield dict(case=name, observations=observations)


def verify_case(directory, case, header, receipt, *, negative=False):
    sample = directory / 'sample.exe'
    image, vectors = program(case, header)
    assert sample.read_bytes() == image
    configuration = directory / 'persona.json'
    assert load(configuration) == persona(case)
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    prepared = directory / 'run/persona.json'
    assert prepared.read_bytes() == configuration.read_bytes()
    assert execution['configuration']['input_json_sha256'] == hashlib.sha256(prepared.read_bytes()).hexdigest()
    assert execution['configuration']['physical_memory_mb'] == case['total']
    assert execution['configuration']['available_memory_mb'] == case['available']
    export = f"kernel32.{case['export']}"
    events = [event for event in execution['api_events'] if event['api'] == export]
    if negative:
        assert len(events) == 1 and events[0]['result'] == vectors[0]['result']
        assert events[0]['last_error'] == POISON and events[0]['error'] is None
        assert execution['guest_entry_return'] != 1
    else:
        assert execution['completion_reason'] == 'entry_return'
        assert execution['guest_entry_return'] == 1 and execution['error'] is None
        assert not execution['artifacts'] and execution['network']['calls'] == 0
        for event, vector in zip(events, vectors, strict=True):
            assert all(event[key] == vector[key] for key in ('arguments', 'result', 'last_error'))
            assert not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events, expected=vectors)


def run(output, fixtures, bundle, *, negative=False):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        if negative and case['export'] == INSTALLED:
            continue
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
        if not negative:
            assert completed.returncode == 0, (name, completed.stderr)
        verify_case(directory, case, header, receipt, negative=negative)
        print(f'{name} ' + ('caught the prior layout' if negative else 'verified'), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--negative', action='store_true')
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(list(frozen_controls(args.fixtures)), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), negative=args.negative)
