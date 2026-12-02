"""Verify caller-width SYSTEM_INFO layouts and processor group counts."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_user_memory_voids import void_call
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


SOURCE = 'src/emumee/cpu.py'
EXPORTS = ('GetSystemInfo', 'GetNativeSystemInfo')
TOPOLOGIES = (('typical', 6, 2), ('x86-limit', 16, 2), ('above-x86-limit', 17, 2), ('x64-limit', 32, 2))
GUARD = b'\xa5' * 8
SIGNATURE = 0x000906E9


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for export in EXPORTS:
            for label, cores, threads in TOPOLOGIES:
                yield f'{architecture}-{export}-{label}', dict(
                    module='kernel32', export=export, architecture=architecture, width=pointer_width,
                    cores=cores, threads=threads, negative=pointer_width == 4 and cores * threads > 32)


def persona(case):
    return dict(cpu=dict(cores=case['cores'], threads_per_core=case['threads'], signature=SIGNATURE))


def expected(case, *, frozen=False):
    width = case['width']
    native_architecture = width == 8 or case['export'] == 'GetNativeSystemInfo'
    visible = min(case['cores'] * case['threads'], width * 8)
    bits = 'Q' if width == 8 else 'I'
    return struct.pack(
        '<HHI3' + bits + '3IHH',
        9 if native_architecture else 0, 0, 4096,
        0x10000, 0x7ffffffeffff if width == 8 else 0x7ffeffff, (1 << visible) - 1,
        visible, 586 if frozen or not native_architecture else 8664, 65536, 6, 0x9E09,
    )


def program(case, header):
    p = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    data = expected(case)
    output = p.blob(b'\xa5' * len(data) + GUARD)
    p.call(0, [POISON])
    void_call(p, 2, [output])
    p.call(1, [])
    p.expect(POISON)
    for offset in range(0, len(data + GUARD), 4):
        read_dword(p, output + offset, int.from_bytes((data+GUARD)[offset:offset+4], 'little'))
    return p.finish(), [output]


def frozen_controls():
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(INVENTORY.read_bytes())['sources'][SOURCE]
    callback = functions(SOURCE, raw, {'_get_system_info'}, {'struct': struct})['_get_system_info']
    for name, case in cases():
        writes = []
        model = SimpleNamespace(logical=case['cores'] * case['threads'], profile=persona(case)['cpu'])
        guest = SimpleNamespace(get_ptr_size=lambda: case['width'],
                                mem_write=lambda address, data: writes.append((address, data)))
        status = callback(model, guest, f"kernel32.{case['export']}", None, [0x100])
        assert status == 0 and writes == [(0x100, expected(case, frozen=True))]
        yield dict(case=name, layout=writes[0][1].hex(), frozen_return=status)


def verify_case(directory, case, header, receipt, *, negative=False):
    sample = directory / 'sample.exe'
    image, args = program(case, header)
    assert sample.read_bytes() == image
    requested = directory / 'persona.json'
    assert load(requested) == persona(case)
    prepared = directory / 'run/persona.json'
    request = load(directory / 'run/request.json')
    assert prepared.read_bytes() == requested.read_bytes()
    assert request['persona_sha256'] == hashlib.sha256(prepared.read_bytes()).hexdigest()
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    event, = [event for event in execution['api_events'] if event['api'] == f"kernel32.{case['export']}"]
    assert event['arguments'] == args and event['result'] is None
    assert event['last_error'] == POISON and not event['pending'] and event['error'] is None
    if negative:
        assert execution['guest_entry_return'] != 1
    else:
        assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
        assert execution['error'] is None and not execution['artifacts']
    return dict(case=directory.name, event=event, layout=expected(case).hex())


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
        requested = directory / 'persona.json'
        requested.write_text(json.dumps(persona(case), indent=2) + '\n', encoding='utf-8')
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--persona', str(requested),
            '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        if not negative:
            assert completed.returncode == 0, (name, completed.stderr)
        verify_case(directory, case, header, receipt, negative=negative)
        print(f'{name} ' + ('caught the old group count' if negative else 'verified'), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--negative', action='store_true')
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(list(frozen_controls()), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), negative=args.negative)
