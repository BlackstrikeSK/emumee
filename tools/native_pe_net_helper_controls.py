"""Verify RtlComputeCrc32, RtlIpv4AddressToStringExW and ConvertLengthToIpv4Mask in submitted guests."""

import argparse
import binascii
import ctypes
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
from types import MethodType, SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe, packed


BASELINE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/ntdll.py'
EXTENSION = 'src/emumee/network_adapter.py'
COMMON = '.venv/Lib/site-packages/speakeasy/common.py'
# Export -> (module, argc, frozen source, frozen callback)
EXPORTS = {
    'RtlComputeCrc32': ('ntdll', 3, BASELINE, 'RtlComputeCrc32'),
    'RtlIpv4AddressToStringExW': ('ntdll', 4, EXTENSION, '_rtl_ipv4_address_to_string_ex_w'),
    'ConvertLengthToIpv4Mask': ('iphlpapi', 2, EXTENSION, '_convert_length_to_ipv4_mask'),
}
HELPERS = ('SetLastError', 'GetLastError')
# Bits above the typed ULONG arguments, and above the USHORT port; Windows ignores them on x64.
UPPER = 0x517293B400000000
PORT_UPPER = 0x517293B4ABCD0000
CC = 0xCC
ACCESS_VIOLATION = 0xC0000005
INVALID = 0xC000000D
CHECK = b'123456789'

# Measured on the installed x86 and x64 libraries (identical); see native-x86.json and native-x64.json.
# RtlComputeCrc32: (partial, null buffer, length, result)
CRC = [
    (0, False, 9, 3421780262), (0, False, 0, 0), (5, False, 0, 5), (0xFFFFFFFF, False, 9, 3523400311),
    (0xDEADBEEF, False, 3, 4174883058), (0xCBF53A1C, False, 4, 3450693122),
    (5, True, 0, 0), (5, True, 4, 0), (0, True, 1, 0),
]
# RtlIpv4AddressToStringExW: (address, port, capacity, null address, null text, null length,
#                             length afterwards, text written or None, result)
TEXT = [
    ('01020304', 0, 16, 0, 0, 0, 8, '1.2.3.4', 0),
    ('01020304', 0, 8, 0, 0, 0, 8, '1.2.3.4', 0),
    ('01020304', 0, 7, 0, 0, 0, 8, None, INVALID),
    ('01020304', 0, 0, 0, 0, 0, 8, None, INVALID),
    ('01020304', 0x5000, 11, 0, 0, 0, 11, '1.2.3.4:80', 0),
    ('01020304', 0x5000, 10, 0, 0, 0, 11, None, INVALID),
    ('ffffffff', 0xFFFF, 64, 0, 0, 0, 22, '255.255.255.255:65535', 0),
    ('00000000', 0x0100, 64, 0, 0, 0, 10, '0.0.0.0:1', 0),
    ('01020304', 0, 16, 1, 0, 0, 16, None, INVALID),
    ('01020304', 0, 16, 0, 1, 0, 16, None, INVALID),
    ('01020304', 0, 16, 0, 0, 1, 16, None, INVALID),
    ('01020304', 0, 0, 0, 1, 0, 8, None, INVALID),
]
# ConvertLengthToIpv4Mask: (length, mask, result); a null mask faults for every length.
MASK = [(0, 0, 0), (1, 128, 0), (8, 255, 0), (24, 16777215, 0), (31, 4278190079, 0), (32, 4294967295, 0),
        (33, 4294967295, 87), (255, 4294967295, 87), (0xFFFFFFFF, 4294967295, 87)]
FAULTS = (8, 33)
SUITES = {'RtlComputeCrc32': ('crc',), 'RtlIpv4AddressToStringExW': ('text',),
          'ConvertLengthToIpv4Mask': ('mask', *(f'null-mask-{length}' for length in FAULTS))}


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for export, (module, _, _, _) in EXPORTS.items():
            for suite in SUITES[export]:
                yield f'{architecture}-{export}-{suite}', dict(
                    module=module, export=export, suite=suite, architecture=architecture, width=width)


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


class Builder:
    def __init__(self, case, header):
        self.case = case
        self.p = Probe(case, header, helpers=HELPERS)
        self.width = case['width']
        self.mask = (1 << (8 * self.width)) - 1
        self.calls = []
        self.cursor = self.room = 0

    def place(self, raw):
        """Pack small guest data into 0xCC-filled blobs, dword aligned."""
        size = (len(raw) + 3) & ~3
        assert size <= 128
        if self.room < size:
            self.cursor, self.room = self.p.blob(bytes([CC]) * 128), 128
        address = self.cursor
        self.p.write(address - self.p.base, raw)
        self.cursor += size
        self.room -= size
        return address

    def typed(self, value, upper=UPPER):
        return value | upper if self.width == 8 else value

    def dword_check(self, address, raw):
        for offset in range(0, len(raw), 4):
            self.p.code += b'\xa1' + packed(address + offset, self.width)
            self.p.expect(int.from_bytes(raw[offset:offset + 4], 'little'))

    def target(self, arguments, result, *, memory=()):
        self.p.call(0, [POISON])
        self.p.call(len(HELPERS), arguments)
        self.p.expect(result)
        self.p.call(1, [])
        # None of the three helpers touches the last error.
        self.p.expect(POISON)
        for address, raw in memory:
            self.dword_check(address, raw)
        self.calls.append(dict(arguments=[value & self.mask for value in arguments], result=result,
                               last_error=POISON, memory=[[address, raw.hex()] for address, raw in memory]))


def build_crc(b):
    data = b.place(CHECK)
    for partial, null, length, result in CRC:
        b.target([b.typed(partial), 0 if null else data, b.typed(length)], result)


def text_image(text):
    """The text and its terminator, then one untouched 0xCC dword."""
    raw = (text + '\0').encode('utf-16le')
    raw += bytes([CC]) * (-len(raw) % 4)
    return raw + bytes([CC]) * 4


def build_text(b):
    for address, port, capacity, null_address, null_text, null_length, after, text, result in TEXT:
        source = b.place(bytes.fromhex(address))
        output = b.place(bytes([CC]) * 48)
        length = b.place(capacity.to_bytes(4, 'little'))
        memory = [(length, after.to_bytes(4, 'little'))]
        memory.append((output, bytes([CC]) * 8 if text is None else text_image(text)))
        b.target([0 if null_address else source, b.typed(port, PORT_UPPER), 0 if null_text else output,
                  0 if null_length else length], result, memory=memory)


def build_mask(b):
    for length, mask, result in MASK:
        slot = b.place(bytes([CC]) * 4)
        b.target([b.typed(length), slot], result, memory=[(slot, mask.to_bytes(4, 'little'))])


def build_fault(b):
    length = int(b.case['suite'].rsplit('-', 1)[1])
    arguments = [b.typed(length), 0]
    b.p.call(0, [POISON])
    b.p.call(len(HELPERS), arguments)
    b.calls.append(dict(arguments=[value & b.mask for value in arguments], fault=True, memory=[]))


BUILDERS = {'crc': build_crc, 'text': build_text, 'mask': build_mask}


def program(case, header):
    b = Builder(case, header)
    BUILDERS.get(case['suite'], build_fault)(b)
    return b.p.finish(), b.calls


# Frozen reference ---------------------------------------------------------------------------------

class FrozenGuest:
    """Bounded memory for the pinned callbacks: the sample image only."""

    def __init__(self, case, image):
        self.width = case['width']
        self.base = 0x140000000 if self.width == 8 else 0x400000
        self.memory = bytearray(image)
        self.last_error = POISON
        self.read_guard = self.write_guard = None

    def _locate(self, address, size):
        rva = address - self.base
        if 0x2000 <= rva and rva + size <= 0x7000:
            return self.memory, rva - 0xe00
        raise MemoryError(f'unmapped frozen access at {address:#x}')

    def mem_read(self, address, size):
        block, offset = self._locate(address, size)
        return bytes(block[offset:offset + size])

    def mem_write(self, address, data):
        block, offset = self._locate(address, len(data))
        block[offset:offset + len(data)] = data

    def get_address_map(self, address):
        if 0x2000 <= address - self.base < 0x7000:
            return SimpleNamespace(base=self.base + 0x2000, size=0x5000, prot=6, free=False)
        return None

    def set_last_error(self, error):
        self.last_error = error


def frozen_callbacks():
    inventory = json.loads(INVENTORY.read_bytes())
    sources = {}
    for path in (BASELINE, EXTENSION):
        raw = (ROOT / path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == inventory['sources'][path]
        sources[path] = raw
    common = (ROOT / COMMON).read_text(encoding='utf-8')
    assert 'PERM_MEM_READ = 0x02' in common and 'PERM_MEM_WRITE = 0x04' in common
    text = sources[EXTENSION].decode('utf-8')
    assert 'ERROR_INVALID_PARAMETER = 87\n' in text and 'STATUS_INVALID_PARAMETER = 0xC000000D\n' in text
    constants = dict(common=SimpleNamespace(PERM_MEM_READ=2, PERM_MEM_WRITE=4), struct=struct,
                     ipaddress=ipaddress, ERROR_INVALID_PARAMETER=87, STATUS_INVALID_PARAMETER=INVALID)
    baseline = functions(BASELINE, sources[BASELINE], {'RtlComputeCrc32'}, dict(binascii=binascii))
    extension = functions(EXTENSION, sources[EXTENSION],
                          {'_access', '_rtl_ipv4_address_to_string_ex_w', '_convert_length_to_ipv4_mask'}, constants)
    lines = text.splitlines()
    for row in inventory['entries']:
        if row['export'] not in EXPORTS or row['module'] != EXPORTS[row['export']][0]:
            continue
        module, argc, path, callback = EXPORTS[row['export']]
        assert row['source'] == path and row['argc'] == argc, row
        if path == EXTENSION:
            # The registration line names the hook, its module and its export.
            registration = lines[row['line'] - 1] + lines[row['line']]
            assert f'self.{callback},' in registration and f'"{module}"' in registration, registration
            assert f'"{row["export"]}", argc={argc}' in registration, registration
    return baseline, extension


def frozen_controls(fixtures):
    baseline, extension = frozen_callbacks()
    headers = templates(fixtures)
    results = []
    for name, case in cases():
        image, calls = program(case, headers[case['width']])
        guest = FrozenGuest(case, image)
        guest._access = MethodType(extension['_access'], guest)
        _, _, path, callback = EXPORTS[case['export']]
        observed = []
        for call in calls:
            guest.last_error = POISON
            arguments = list(call['arguments'])
            try:
                if path == BASELINE:
                    value = baseline[callback](guest, guest, arguments)
                else:
                    value = extension[callback](guest, guest, case['export'], None, arguments)
                error = None
            except MemoryError as exc:
                value, error = None, str(exc)
            memory = [guest.mem_read(address, len(bytes.fromhex(raw))).hex() for address, raw in call['memory']]
            result = None if value is None else int(value) & 0xFFFFFFFF
            if call.get('fault'):
                # Windows faults; the pinned callback must fault too.
                matches = error is not None
            else:
                matches = (error is None and result == call['result'] and guest.last_error == call['last_error']
                           and memory == [raw for _, raw in call['memory']])
            observed.append(dict(result=result, last_error=guest.last_error, error=error, memory=memory,
                                 matches=matches))
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in observed)))
    return results


# Native reference ---------------------------------------------------------------------------------

def expected_records():
    """The fixed suite native_net_probe.c prints, restated from the control tables."""
    for partial, null, length, result in CRC:
        yield dict(api='RtlComputeCrc32', partial=partial, null=null, length=length, result=result,
                   last_error=POISON)
    for address, port, capacity, null_address, null_text, null_length, after, text, result in TEXT:
        raw = b'' if text is None else (text + '\0').encode('utf-16le')
        yield dict(api='RtlIpv4AddressToStringExW', address=address, port=port, capacity=capacity,
                   null_address=null_address, null_text=null_text, null_length=null_length, length_after=after,
                   output=(raw + bytes([CC]) * (48 - len(raw))).hex(), result=result, last_error=POISON)
    for length, mask, result in MASK:
        yield dict(api='ConvertLengthToIpv4Mask', length=length, mask=mask, result=result, last_error=POISON)
    for length in FAULTS:
        yield dict(api='ConvertLengthToIpv4Mask', length=length, null_mask=True, fault=ACCESS_VIOLATION,
                   last_error=POISON)


def native_controls(probes):
    """Run the fixed suite on the installed x86 and x64 libraries, plus x64 typed-width checks."""
    results = {}
    expected = list(expected_records())
    for architecture, executable in (('x86', 'probe-x86.exe'), ('x64', 'probe-amd64.exe')):
        completed = subprocess.run([str(probes / executable)], capture_output=True, text=True, check=True,
                                   timeout=60)
        answers = json.loads(completed.stdout)
        assert answers == expected, architecture
        results[architecture] = answers
    ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
    iphlpapi = ctypes.WinDLL('iphlpapi', use_last_error=True)
    crc = ntdll.RtlComputeCrc32
    crc.argtypes, crc.restype = [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_uint64], ctypes.c_uint32
    text = ntdll.RtlIpv4AddressToStringExW
    text.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
    text.restype = ctypes.c_uint32
    mask = iphlpapi.ConvertLengthToIpv4Mask
    mask.argtypes, mask.restype = [ctypes.c_uint64, ctypes.c_void_p], ctypes.c_uint32
    typed = []
    for partial, null, length, result in CRC:
        if null:
            continue
        ctypes.set_last_error(POISON)
        observed = crc(partial | UPPER, CHECK, length | UPPER)
        assert (observed, ctypes.get_last_error()) == (result, POISON), (partial, length)
        typed.append(dict(api='RtlComputeCrc32', partial=partial | UPPER, length=length | UPPER, result=observed))
    for address, port, capacity, null_address, null_text, null_length, after, rendered, result in TEXT:
        if null_address or null_text or null_length:
            continue
        buffer = ctypes.create_string_buffer(bytes([CC]) * 48, 48)
        size = ctypes.c_uint32(capacity)
        ctypes.set_last_error(POISON)
        observed = text(bytes.fromhex(address), port | PORT_UPPER, buffer, ctypes.byref(size))
        assert (observed, size.value, ctypes.get_last_error()) == (result, after, POISON), (address, port)
        if rendered is not None:
            assert buffer.raw.startswith((rendered + '\0').encode('utf-16le'))
        typed.append(dict(api='RtlIpv4AddressToStringExW', port=port | PORT_UPPER, result=observed))
    for length, value, result in MASK:
        slot = ctypes.c_uint32(0xCCCCCCCC)
        ctypes.set_last_error(POISON)
        observed = mask(length | UPPER, ctypes.byref(slot))
        assert (observed, slot.value, ctypes.get_last_error()) == (result, value, POISON), length
        typed.append(dict(api='ConvertLengthToIpv4Mask', length=length | UPPER, result=observed))
    results['x64_typed_width'] = typed
    return results


# Guest verification -------------------------------------------------------------------------------

def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, calls = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    helpers = {f'kernel32.{name}' for name in HELPERS}
    events = [event for event in execution['api_events'] if event['api'] not in helpers]
    assert all(event['api'] == f'{case["module"]}.{case["export"]}' for event in events), events
    if calls[0].get('fault'):
        event, = events
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        assert event['arguments'] == calls[0]['arguments'] and event['result'] is None
        assert event['error'] is not None and event['error'] == execution['error'], (event, execution['error'])
        # The mask store faults on the null page, as it does natively.
        assert event['error'].startswith('API guest range0x0+0x4 lacks permission'), event['error']
        return dict(case=directory.name, error=event['error'])
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    for event, call in zip(events, calls, strict=True):
        assert event['arguments'] == call['arguments'], (event, call)
        assert event['result'] == call['result'] and event['last_error'] == call['last_error'], (event, call)
        assert not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events)


def run(output, fixtures, bundle, *, record_only=False):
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
        # A fault control ends the run with an error, so only the others must exit cleanly.
        clean = completed.returncode == 0 or case['suite'].startswith('null-')
        if record_only:
            # The prior model is expected to fail; record each outcome instead of stopping.
            try:
                assert clean, completed.stderr
                verify_case(directory, case, header, receipt)
                print(f'{name} passes', flush=True)
            except Exception as exc:
                print(f'{name} fails: {type(exc).__name__}: {str(exc)[:300]}', flush=True)
            continue
        assert clean, (name, completed.returncode, completed.stderr)
        verify_case(directory, case, header, receipt)
        print(f'{name} verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--native', type=Path, help='Directory holding probe-x86.exe and probe-amd64.exe')
    parser.add_argument('--record-only', action='store_true')
    args = parser.parse_args()
    if args.native:
        print(json.dumps(native_controls(args.native.resolve()), indent=1))
    elif args.output is None:
        print(json.dumps(dict(frozen=frozen_controls(args.fixtures.resolve())), indent=1))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), record_only=args.record_only)
