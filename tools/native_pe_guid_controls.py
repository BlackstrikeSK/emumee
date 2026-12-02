"""Verify exact COM/RPC GUID generation and formatting in the submitted guest."""

import argparse
from functools import cache
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
from types import SimpleNamespace
import uuid

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe, packed


EXPORTS = {
    'CoCreateGuid': 'ole32', 'StringFromCLSID': 'ole32',
    'UuidCreate': 'rpcrt4', 'UuidToStringA': 'rpcrt4',
}
ABI = {'CoCreateGuid': 1, 'StringFromCLSID': 2, 'UuidCreate': 1, 'UuidToStringA': 2}
INPUT = uuid.UUID('00112233-4455-6677-8899-aabbccddeeff')
E_POINTER, E_INVALIDARG = 0x80004003, 0x80070057
GUID_TAIL = bytes.fromhex('111122428333000000000000')
COM_HELPER = '.venv/Lib/site-packages/speakeasy/winenv/defs/windows/com.py'
GUID_LAYOUT = '.venv/Lib/site-packages/speakeasy/winenv/defs/windows/windows.py'
DEPENDENCIES = {
    COM_HELPER: '736419b495b78127a42bfa423d77e74e79f2fbacab33432234acd92dfcb902d3',
    GUID_LAYOUT: '16d7c463b868188f6dfee76293c6561555cbffeb60bb2570a500a902cd964131',
}


def source(module):
    return f'.venv/Lib/site-packages/speakeasy/winenv/api/usermode/{module}.py'


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for export, module in EXPORTS.items():
            yield f'{architecture}-{export}', dict(module=module, export=export, architecture=architecture,
                                                   width=pointer_width)


def expected_string(export):
    if export == 'StringFromCLSID':
        return ('{' + str(INPUT).upper() + '}\0').encode('utf-16le')
    return str(INPUT).encode('ascii') + b'\0'


def program(case, header):
    export = case['export']
    p = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    calls = []

    def target(args, result):
        p.call(0, [POISON])
        p.call(2, args)
        p.expect(result)
        p.call(1, [])
        p.expect(POISON)
        calls.append(dict(arguments=args, result=result))

    def static_bytes(address, raw):
        assert len(raw) % 4 == 0
        for offset in range(0, len(raw), 4):
            read_dword(p, address+offset, int.from_bytes(raw[offset:offset+4], 'little'))

    def allocated_bytes(slot, raw):
        load_pointer = (bytes.fromhex('48a1') if p.wide else b'\xa1') + packed(slot, p.width)
        widths = {1: bytes.fromhex('0fb640'), 2: bytes.fromhex('0fb740'), 4: bytes.fromhex('8b40')}
        for offset in range(0, len(raw), 4):
            part = raw[offset:offset+4]
            p.code += load_pointer + widths[len(part)] + bytes([offset])
            p.expect(int.from_bytes(part, 'little'))

    if ABI[export] == 1:
        target([0], E_POINTER)
        for number in (1, 2):
            dst = p.blob(b'\xa5' * 24)
            target([dst], 0)
            static_bytes(dst, number.to_bytes(4, 'little') + GUID_TAIL + b'\xa5' * 8)
    else:
        guid = p.blob(INPUT.bytes_le + b'\xa5' * 8)
        slot = p.blob(b'\xa5' * (p.width + 8))
        target([guid, 0], E_INVALIDARG)
        target([0, slot], E_INVALIDARG)
        static_bytes(slot, b'\xa5' * (p.width + 8))
        target([guid, slot], 0)
        allocated_bytes(slot, expected_string(export))
        static_bytes(slot + p.width, b'\xa5' * 8)
        static_bytes(guid, INPUT.bytes_le + b'\xa5' * 8)
    return p.finish(), calls


class FrozenGuid:
    def sizeof(self):
        return 16

    def get_bytes(self):
        return struct.pack('<IHH8s', self.Data1, self.Data2, self.Data3, self.Data4)


class FrozenGuest:
    def __init__(self, pointer_bytes):
        self.width = pointer_bytes
        self.memory = bytearray(b'\xa5' * 512)
        self.emu = self
        self.allocation = 0

    def mem_read(self, address, size):
        assert 0 < address <= address + size <= len(self.memory)
        return bytes(self.memory[address:address+size])

    def mem_write(self, address, data):
        assert 0 < address <= address + len(data) <= len(self.memory)
        self.memory[address:address+len(data)] = data

    def get_ptr_size(self):
        return self.width

    def sizeof(self, value):
        return value.sizeof()

    def mem_alloc(self, count, *, tag):
        assert tag == 'api.StringFromCLSID' and 0 < count <= 112
        self.allocation = 384
        self.mem_write(self.allocation, bytes(count))
        return self.allocation


@cache
def com_helper():
    for path, digest in DEPENDENCIES.items():
        assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest
    raw = (ROOT / COM_HELPER).read_bytes()
    return SimpleNamespace(**functions(COM_HELPER, raw, {'convert_guid_bytes_to_str'}, {'uuid': uuid}))


def frozen_controls():
    inventory = json.loads(INVENTORY.read_bytes())['sources']
    for name, case in cases():
        export = case['export']
        path = source(case['module'])
        raw = (ROOT / path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == inventory[path]
        extra = dict(windefs=SimpleNamespace(GUID=FrozenGuid, S_OK=0), random=random.Random(916),
                     uuid=uuid, com=com_helper())
        callback = functions(path, raw, {export}, extra)[export]
        guest = FrozenGuest(case['width'])
        if ABI[export] == 1:
            missing = callback(guest, guest, [0], {})
            assert missing == (0 if export == 'CoCreateGuid' else 1)
            assert callback(guest, guest, [64], {}) == 0
            assert callback(guest, guest, [96], {}) == 0
            first, second = guest.mem_read(64, 16), guest.mem_read(96, 16)
            assert first != (1).to_bytes(4, 'little') + GUID_TAIL
            assert (first == second) == (export == 'CoCreateGuid')
            yield dict(case=name, null=missing, first=first.hex(), second=second.hex())
        else:
            guest.mem_write(64, INPUT.bytes_le)
            assert callback(guest, guest, [64, 96], {}) == 0
            if export == 'StringFromCLSID':
                pointer = int.from_bytes(guest.mem_read(96, case['width']), 'little')
                assert pointer == guest.allocation != 0
                stored = guest.mem_read(pointer, len(expected_string(export)))
                assert stored == bytes(len(stored))
            else:
                # The reference arena has space for the legacy inline string.
                stored = guest.mem_read(96, 37)
                assert stored == str(uuid.UUID(bytes=INPUT.bytes_le)).encode('ascii') + b'\xa5'
            yield dict(case=name, stored=stored.hex())


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, vectors = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    events = [event for event in execution['api_events'] if event['api'] == f"{case['module']}.{case['export']}"]
    for event, vector in zip(events, vectors, strict=True):
        assert all(event[field] == vector[field] for field in ('arguments', 'result'))
        assert event['last_error'] == POISON and not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events)


def run(output, fixtures, bundle):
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
        print(json.dumps(list(frozen_controls()), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve())
