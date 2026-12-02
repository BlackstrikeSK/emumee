"""Verify the ADVAPI32 SID helpers in submitted x86 and x64 guests."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from types import MethodType, SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe, packed


BASELINE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/advapi32.py'
EXTENSION = 'src/emumee/tokens.py'
COMMON = '.venv/Lib/site-packages/speakeasy/common.py'
# Export -> (argc, pointer result, frozen source, frozen callback)
EXPORTS = {
    'AllocateAndInitializeSid': (11, False, BASELINE, 'AllocateAndInitializeSid'),
    'InitializeSid': (3, False, EXTENSION, '_initialize_sid'),
    'FreeSid': (1, True, BASELINE, 'FreeSid'),
    'GetLengthSid': (1, False, EXTENSION, '_length_sid'),
    'CopySid': (3, False, EXTENSION, '_copy_sid'),
    'EqualSid': (2, False, BASELINE, 'EqualSid'),
    'IsValidSid': (1, False, EXTENSION, '_valid_sid'),
    'GetSidIdentifierAuthority': (1, True, BASELINE, 'GetSidIdentifierAuthority'),
    'GetSidSubAuthority': (2, True, BASELINE, 'GetSidSubAuthority'),
    'GetSidSubAuthorityCount': (1, True, BASELINE, 'GetSidSubAuthorityCount'),
}
HELPERS = ('SetLastError', 'GetLastError', 'GetProcessHeap', 'HeapAlloc')
NT = bytes((0, 0, 0, 0, 0, 5))
ERROR_INVALID_PARAMETER, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_SID = 87, 122, 1337
# Bits above the typed BYTE and DWORD parameters; Windows ignores them.
DIRTY = {4: 0xA5A5A500, 8: 0x517293B4A5A5A500}
FAULTS = {
    'AllocateAndInitializeSid': ('null-authority', 'null-output'),
    'InitializeSid': ('null-sid', 'null-authority'),
    'GetLengthSid': ('null',),
    'CopySid': ('null-source', 'null-destination'),
    'EqualSid': ('null',),
}

# (start, size) of the inaccessible range each fault control reaches; None is the pointer width.
FAULT_RANGES = {
    ('AllocateAndInitializeSid', 'null-authority'): (0, 6),
    ('AllocateAndInitializeSid', 'null-output'): (0, None),
    ('InitializeSid', 'null-sid'): (0, 8),
    ('InitializeSid', 'null-authority'): (0, 6),
    ('GetLengthSid', 'null'): (1, 1),
    ('CopySid', 'null-source'): (1, 1),
    ('CopySid', 'null-destination'): (0, 16),
    ('EqualSid', 'null'): (0, 2),
}

def sid(revision, count, *, authority=NT, subs=None, stored=None):
    subs = list(range(0x20, 0x20 + count)) if subs is None else subs
    if stored is not None:
        subs = subs[:stored]
    return bytes((revision, count)) + authority + b''.join(value.to_bytes(4, 'little') for value in subs)


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for export in EXPORTS:
            yield f'{architecture}-{export}', dict(module='advapi32', export=export, architecture=architecture,
                                                   width=width, fault=None)
            for label in FAULTS.get(export, ()):
                yield f'{architecture}-{export}-fault-{label}', dict(
                    module='advapi32', export=export, architecture=architecture, width=width, fault=label)


def identity(case):
    return 'advapi32', case['export'], 'function', case['architecture']


class Builder:
    def __init__(self, case, header):
        self.case = case
        self.p = Probe(case, header, helpers=HELPERS)
        self.calls = []
        self.mask = (1 << (8 * self.p.width)) - 1

    def blob(self, data, size=None):
        size = len(data) if size is None else size
        return self.p.blob(data.ljust(size, b'\xcc'))

    def dword_check(self, address, raw):
        for offset in range(0, len(raw), 4):
            self.p.code += b'\xa1' + packed(address + offset, self.p.width)
            self.p.expect(int.from_bytes(raw[offset:offset + 4].ljust(4, b'\0'), 'little'))

    def target(self, arguments, result, error, *, memory=(), dynamic=False):
        pointer = EXPORTS[self.case['export']][1]
        self.p.call(0, [POISON])
        self.p.call(len(HELPERS), arguments)
        self.p.expect(result & self.mask, pointer=pointer)
        self.p.call(1, [])
        self.p.expect(error)
        for address, raw in memory:
            self.dword_check(address, raw)
        self.calls.append(dict(arguments=None if dynamic else [value & self.mask for value in arguments],
                               result=result & self.mask, last_error=error,
                               memory=[[address, raw.hex()] for address, raw in memory]))

    def dirty(self, value):
        return value | DIRTY[self.p.width]


def build_allocate(b):
    authority = b.blob(NT, 8)
    slot = b.blob(b'\xa5' * (b.p.width + 8))
    subs = [0xA5A5A510 + index for index in range(8)]
    if b.p.width == 8:
        subs = [value | 0x517293B400000000 for value in subs]
    untouched = b'\xa5' * (b.p.width + 8)
    for count in (9, 255):
        b.target([authority, b.dirty(count), *subs, slot], 0, ERROR_INVALID_SID, memory=[(slot, untouched)])
    for count in (0, 1, 2, 8):
        b.target([authority, b.dirty(count), *subs, slot], 1, POISON, memory=[(slot + b.p.width, b'\xa5' * 8)])
        expected = sid(1, count, subs=[value & 0xFFFFFFFF for value in subs[:count]])
        load = (bytes.fromhex('48a1') if b.p.wide else b'\xa1') + packed(slot, b.p.width)
        for offset in range(0, len(expected), 4):
            b.p.code += load + bytes.fromhex('8b40') + bytes([offset])
            b.p.expect(int.from_bytes(expected[offset:offset + 4], 'little'))
        b.calls[-1]['allocated'] = expected.hex()


def build_initialize(b):
    authority = b.blob(NT, 8)
    target = b.blob(b'\xcc' * 72)
    for count in (16, 255):
        b.target([target, authority, b.dirty(count)], 0, ERROR_INVALID_PARAMETER,
                 memory=[(target, b'\xcc' * 12)])
    for count in (0, 2, 15):
        b.target([target, authority, b.dirty(count)], 1, POISON,
                 memory=[(target, bytes((1, count)) + NT + b'\xcc' * 4), (target + 64, b'\xcc' * 8)])


def build_free(b):
    heap, block = b.blob(bytes(8)), b.blob(bytes(8))
    b.target([0], 0, POISON)
    b.p.call(2, [])
    b.p.save(heap)
    b.p.call(3, [(heap,), 0, 16])
    b.p.save(block)
    b.target([(block,)], 0, POISON, dynamic=True)


def samples(b):
    return {
        'valid-2': (b.blob(sid(1, 2)), 16, True), 'valid-0': (b.blob(sid(1, 0)), 8, True),
        'valid-15': (b.blob(sid(1, 15)), 68, True), 'revision-2': (b.blob(sid(2, 2)), 16, False),
        'count-16': (b.blob(sid(1, 16, stored=0)), 72, False), 'count-255': (b.blob(sid(1, 255, stored=0)), 1028, False),
    }


def build_length(b):
    for address, length, _ in samples(b).values():
        b.target([address], length, 0)


def build_valid(b):
    for address, _, valid in samples(b).values():
        b.target([address], int(valid), POISON if valid else ERROR_INVALID_SID)
    b.target([0], 0, ERROR_INVALID_SID)


def build_copy(b):
    source = sid(1, 2)
    first = b.blob(source)
    destination = b.blob(b'\xee' * 40)
    b.target([15 if b.p.width == 4 else 0x517293B40000000F, destination, first],
             0, ERROR_INSUFFICIENT_BUFFER, memory=[(destination, b'\xee' * 16)])
    b.target([0, 0, first], 0, ERROR_INSUFFICIENT_BUFFER)
    length = 16 if b.p.width == 4 else 0x517293B400000010
    b.target([length, destination, first], 1, POISON, memory=[(destination, source + b'\xee' * 4)])
    revision = sid(2, 2)
    second, other = b.blob(revision), b.blob(b'\xee' * 24)
    b.target([24, other, second], 1, POISON, memory=[(other, revision + b'\xee' * 8)])
    large = sid(1, 16)
    third, wide = b.blob(large), b.blob(b'\xee' * 80)
    b.target([80, wide, third], 1, POISON, memory=[(wide, large[:8]), (wide + 64, large[64:72] + b'\xee' * 8)])


def build_equal(b):
    base = b.blob(sid(1, 2))
    pairs = (
        (base, b.blob(sid(1, 2)), 1), (base, b.blob(sid(1, 2, subs=[0x20, 0x22])), 0),
        (base, b.blob(sid(1, 1)), 0), (base, b.blob(sid(1, 2, authority=bytes(6))), 0),
        (b.blob(sid(2, 2)), b.blob(sid(2, 2)), 1), (base, b.blob(sid(2, 2)), 0),
        (b.blob(sid(1, 16)), b.blob(sid(1, 16)), 1), (base, base, 1),
    )
    for left, right, equal in pairs:
        b.target([left, right], equal, 0)


def build_pointer(b, offset):
    for data in (sid(1, 2), sid(2, 2)):
        address = b.blob(data)
        b.target([address], address + offset, 0)
    b.target([0], offset, 0)


def build_sub(b):
    address = b.blob(sid(1, 2))
    dirty = 0x517293B400000000 if b.p.width == 8 else 0
    for index in (1, 40, 0xFFFFFFFF):
        b.target([address, index | dirty], address + 8 + 4 * index, 0)
    b.target([0, 1 | dirty], 12, 0)


def build_fault(b):
    export, label = b.case['export'], b.case['fault']
    valid = b.blob(sid(1, 2))
    space = b.blob(b'\xee' * 64)
    authority = b.blob(NT, 8)
    slot = b.blob(bytes(16))
    arguments = {
        ('AllocateAndInitializeSid', 'null-authority'): [0, 1, *range(8), slot],
        ('AllocateAndInitializeSid', 'null-output'): [authority, 1, *range(8), 0],
        ('InitializeSid', 'null-sid'): [0, authority, 1],
        ('InitializeSid', 'null-authority'): [space, 0, 1],
        ('GetLengthSid', 'null'): [0],
        ('CopySid', 'null-source'): [64, space, 0],
        ('CopySid', 'null-destination'): [64, 0, valid],
        ('EqualSid', 'null'): [0, valid],
    }[export, label]
    b.p.call(0, [POISON])
    b.p.call(len(HELPERS), arguments)
    b.calls.append(dict(arguments=arguments, result=None, last_error=None, memory=[]))


BUILDERS = {
    'AllocateAndInitializeSid': build_allocate, 'InitializeSid': build_initialize, 'FreeSid': build_free,
    'GetLengthSid': build_length, 'CopySid': build_copy, 'EqualSid': build_equal, 'IsValidSid': build_valid,
    'GetSidIdentifierAuthority': lambda b: build_pointer(b, 2),
    'GetSidSubAuthorityCount': lambda b: build_pointer(b, 1), 'GetSidSubAuthority': build_sub,
}


def program(case, header):
    b = Builder(case, header)
    (build_fault if case['fault'] else BUILDERS[case['export']])(b)
    return b.p.finish(), b.calls


class FrozenGuest:
    """Bounded memory for the pinned callbacks: the sample image and a heap."""

    HEAP = 0x30000000

    def __init__(self, case, image):
        self.width = case['width']
        self.base = 0x140000000 if self.width == 8 else 0x400000
        self.memory = bytearray(image)
        self.heap = {}
        self.next = self.HEAP
        self.last_error = POISON
        self.read_guard = self.write_guard = None

    def _locate(self, address, size):
        for start, block in self.heap.items():
            if start <= address and address + size <= start + len(block):
                return block, address - start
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

    def mem_alloc(self, size, tag=None):
        address, self.next = self.next, self.next + ((size + 0xfff) & ~0xfff)
        self.heap[address] = bytearray(size)
        return address

    def mem_free(self, address):
        self.heap.pop(address, None)

    def get_ptr_size(self):
        return self.width

    def get_address_map(self, address):
        for start, block in self.heap.items():
            if start <= address < start + len(block):
                return SimpleNamespace(base=start, size=len(block), prot=6, free=False)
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
    constants = dict(common=SimpleNamespace(PERM_MEM_READ=2, PERM_MEM_WRITE=4),
                     ERROR_INVALID_PARAMETER=ERROR_INVALID_PARAMETER,
                     ERROR_INSUFFICIENT_BUFFER=ERROR_INSUFFICIENT_BUFFER)
    baseline = functions(BASELINE, sources[BASELINE],
                         {name for name, (_, _, path, name) in EXPORTS.items() if path == BASELINE})
    extension = functions(EXTENSION, sources[EXTENSION],
                          {callback for _, _, path, callback in EXPORTS.values() if path == EXTENSION}
                          | {'_access', '_sid_size'}, constants)
    rows = {row['export']: row for row in inventory['entries']
            if row['module'] == 'advapi32' and row['export'] in EXPORTS}
    for export, (argc, _, path, _) in EXPORTS.items():
        assert rows[export]['source'] == path and rows[export]['argc'] == argc, export
    return baseline, extension


def frozen_controls(fixtures):
    baseline, extension = frozen_callbacks()
    headers = templates(fixtures)
    results = []
    for name, case in cases():
        if case['fault']:
            continue
        image, calls = program(case, headers[case['width']])
        guest = FrozenGuest(case, image)
        for helper in ('_access', '_sid_size'):
            setattr(guest, helper, MethodType(extension[helper], guest))
        _, _, path, callback = EXPORTS[case['export']]
        mask = (1 << (8 * case['width'])) - 1
        observed = []
        for call in calls:
            arguments = call['arguments']
            if arguments is None:
                # The dynamic FreeSid argument is a live heap block.
                arguments = [guest.mem_alloc(16)]
            guest.last_error = POISON
            try:
                if path == BASELINE:
                    value = baseline[callback](guest, guest, list(arguments))
                else:
                    value = extension[callback](guest, guest, 'advapi32.' + case['export'], None, list(arguments))
                error = None
            except MemoryError as exc:
                value, error = None, str(exc)
            memory = []
            for address, raw in call['memory']:
                try:
                    memory.append(guest.mem_read(address, len(bytes.fromhex(raw))).hex())
                except MemoryError:
                    memory.append(None)
            result = None if value is None else int(value) & mask
            matches = (error is None and result == call['result'] and guest.last_error == call['last_error']
                       and memory == [raw for _, raw in call['memory']])
            allocated = None
            if 'allocated' in call:
                slot = call['arguments'][-1]
                pointer = int.from_bytes(guest.mem_read(slot, case['width']), 'little')
                allocated = guest.mem_read(pointer, len(call['allocated']) // 2).hex()
                matches = matches and allocated == call['allocated']
            observed.append(dict(result=result, last_error=guest.last_error, error=error, memory=memory,
                                 allocated=allocated, matches=matches))
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in observed)))
    return results


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, calls = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    helpers = {f'kernel32.{name}' for name in HELPERS}
    events = [event for event in execution['api_events'] if event['api'] not in helpers]
    assert all(event['api'] == f'advapi32.{case["export"]}' for event in events), events
    if case['fault']:
        event, = events
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        assert event['arguments'] == calls[0]['arguments'] and event['result'] is None
        assert event['error'] is not None and event['error'] == execution['error'], (event, execution['error'])
        # The faulting call touches exactly the null-based range Windows dereferences.
        start, size = FAULT_RANGES[case['export'], case['fault']]
        size = case['width'] if size is None else size
        assert event['error'].startswith(f'API guest range{start:#x}+{size:#x} lacks permission'), event['error']
        return dict(case=directory.name, error=event['error'])
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    for event, call in zip(events, calls, strict=True):
        if call['arguments'] is not None:
            assert event['arguments'] == call['arguments'], (event, call)
        assert event['result'] == call['result'] and event['last_error'] == call['last_error'], (event, call)
        assert not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events)


def run(output, fixtures, bundle, *, record_only=False):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    failed = []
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
        if not record_only:
            verify_case(directory, case, header, receipt)
            print(f'{name} verified', flush=True)
            continue
        # Prior-model evidence: keep going and record each mismatch.
        try:
            verify_case(directory, case, header, receipt)
        except AssertionError as exc:
            failed.append(name)
            print(f'{name} failed: {str(exc)[:300]}', flush=True)
        else:
            print(f'{name} verified', flush=True)
    if record_only:
        print(f'{len(failed)} prior-model failures', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--record-only', action='store_true')
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(frozen_controls(args.fixtures.resolve()), indent=1))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), record_only=args.record_only)
