"""Verify the Winsock text-address helpers through named and numbered guest imports."""

import argparse
import ast
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe, packed


SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/ws2_32.py'
# The frozen callbacks reach these helpers; none is in the legacy inventory, so pin them here.
PINNED = {
    '.venv/Lib/site-packages/speakeasy/winenv/defs/winsock/winsock.py':
        'febf9517d0e4fbf33b43c5264d573f0ddd1eb83374ec0a48e20010bab40b9644',
    '.venv/Lib/site-packages/speakeasy/winenv/api/api.py':
        '20e27073f1601f44421c57fcfa56c8858716c440dc802359c2a65ea4e67076df',
    '.venv/Lib/site-packages/speakeasy/binemu.py':
        '82839652a20f204a7c5a602f17374748e10136ab2c6cc1fe84bc2288565fbb89',
}
WINSOCK, API, BINEMU = PINNED
# Export -> (ordinal or None, argc, pointer result)
EXPORTS = {'inet_addr': (11, 1, False), 'inet_ntoa': (12, 1, True),
           'inet_pton': (None, 3, False), 'inet_ntop': (None, 4, True)}
HELPERS = ('SetLastError', 'GetLastError')
UPPER = 0x517293B400000000
CC = 0xCC

# Measured on the installed x86 and x64 ws2_32 (identical on both); see make_vectors.py.
# inet_addr: (text or None, result, last error)
ADDR = [
    (b'1.2.3.4', 67305985, POISON), (b'1.2.3', 50332161, POISON), (b'0x7f.1', 16777343, POISON),
    (b'010.0.0.1', 16777224, POISON), (b'08.0.0.1', 0xFFFFFFFF, POISON), (b'1.2.3.4 junk', 67305985, POISON),
    (b' 1.2.3.4', 0xFFFFFFFF, POISON), (b' ', 0, POISON), (b'', 0xFFFFFFFF, POISON),
    (b'256.1.1.1', 0xFFFFFFFF, POISON), (b'1.2.65535', 4294902273, POISON), (b'1.16777216', 0xFFFFFFFF, POISON),
    (b'5026790689', 566074923, POISON), (b'4294967296', 0xFFFFFFFF, POISON), (b'1.2.3.4.5', 0xFFFFFFFF, POISON),
    (None, 0xFFFFFFFF, 10014),
]
# inet_ntoa: (packed address, text, last error)
NTOA = [(0x04030201, '1.2.3.4', 0), (0, '0.0.0.0', 0), (0xFFFFFFFF, '255.255.255.255', 0),
        (0x0A00A8C0, '192.168.0.10', 0), (0x01000000, '0.0.0.1', 0)]
# inet_pton: (family, text or None, null destination, result, last error, 20 output bytes after a 0xCC fill)
PTON = [
    (2, b'1.2.3.4', 0, 1, POISON, '01020304' + 'cc' * 16),
    (2, b'1.2.3.4 ', 0, 0, POISON, '01020304' + 'cc' * 16),
    (2, b'01.2.3.4', 0, 0, POISON, 'cc' * 20),
    (2, b'1.2.3', 0, 0, POISON, 'cc' * 20),
    (23, b'::1', 0, 1, POISON, '00000000000000000000000000000001' + 'cc' * 4),
    (23, b'::ffff:1.2.3.4', 0, 1, POISON, '00000000000000000000ffff01020304' + 'cc' * 4),
    (23, b'1:2:3:4:5:6:7:8', 0, 1, POISON, '00010002000300040005000600070008' + 'cc' * 4),
    (23, b'1::2::3', 0, 0, POISON, '00010000000000000000000000000002' + 'cc' * 4),
    (23, b'::1:2:', 0, 0, POISON, '000000010002' + 'cc' * 14),
    (23, b'1.2.3.4', 0, 0, POISON, '010203' + 'cc' * 17),
    (23, b'fe80::1%1', 0, 0, POISON, 'fe800000000000000000000000000001' + 'cc' * 4),
    (23, b'1:2:3:4:5:6:7:0x12345', 0, 0, POISON, '00010002000300040005000600072345' + 'cc' * 4),
    (0, b'1.2.3.4', 0, -1, 10047, 'cc' * 20),
    (2, None, 0, -1, 10014, 'cc' * 20),
    (23, b'::1', 1, -1, 10014, 'cc' * 20),
    (17, None, 0, -1, 10014, 'cc' * 20),
]
# inet_ntop: (family, 16 source bytes or None, size, null destination, returned, last error, text)
V4 = '01020304' + '00' * 12
NTOP = [
    (2, V4, 8, 0, 'output', POISON, '1.2.3.4'), (2, V4, 7, 0, 'null', 10022, None),
    (2, 'ffffffff' + '00' * 12, 16, 0, 'output', POISON, '255.255.255.255'),
    (23, '00' * 15 + '01', 4, 0, 'output', POISON, '::1'), (23, '00' * 15 + '01', 3, 0, 'null', 10022, None),
    (23, '00010002000300040005000600070008', 64, 0, 'output', POISON, '1:2:3:4:5:6:7:8'),
    (23, '20010db8000000000001000000000001', 64, 0, 'output', POISON, '2001:db8::1:0:0:1'),
    (23, '00000000000000000000ffff01020304', 64, 0, 'output', POISON, '::ffff:1.2.3.4'),
    (23, '0000000000000000ffff000001020304', 64, 0, 'output', POISON, '::ffff:0:1.2.3.4'),
    (23, '00000000000000000000ffff00000000', 64, 0, 'output', POISON, '::ffff:0:0'),
    (23, '00010000000000020000000000000003', 64, 0, 'output', POISON, '1:0:0:2::3'),
    (23, 'fe8000000000000000005efe01020304', 64, 0, 'output', POISON, 'fe80::5efe:1.2.3.4'),
    (0, V4, 64, 0, 'null', 10047, None), (2, None, 64, 0, 'null', 10022, None),
    (2, V4, 64, 1, 'null', 10022, None),
]


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for export, (ordinal, _, _) in EXPORTS.items():
            for route in ('name', 'ordinal') if ordinal else ('name',):
                yield f'{architecture}-{export}-{route}', dict(
                    module='ws2_32', export=export, ordinal=ordinal, route=route,
                    architecture=architecture, width=width)


def identity(case):
    export = case['export'] if case['route'] == 'name' else f'#{case["ordinal"]}'
    return 'ws2_32', export, 'function', case['architecture']


class Builder:
    def __init__(self, case, header):
        self.case = case
        self.p = Probe(case, header, helpers=HELPERS)
        self.width = case['width']
        self.mask = (1 << (8 * self.width)) - 1
        self.calls = []
        self.cursor = self.room = 0
        if case['route'] == 'ordinal':
            slot = self.p.slots[len(HELPERS)]
            thunk = packed((1 << (self.width * 8 - 1)) | case['ordinal'], self.width)
            for table in (0x2080, 0x2180):
                self.p.write(table + slot * self.width, thunk)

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

    def typed(self, value):
        # Bits above a typed INT, DWORD or 32-bit size are ignored on x64.
        return value | UPPER if self.width == 8 else value

    def dword_check(self, address, raw):
        for offset in range(0, len(raw), 4):
            self.p.code += b'\xa1' + packed(address + offset, self.width)
            self.p.expect(int.from_bytes(raw[offset:offset + 4], 'little'))

    def target(self, arguments, result, error, *, memory=(), pointer=False):
        self.p.call(0, [POISON])
        self.p.call(len(HELPERS), arguments)
        self.p.expect(result & self.mask if pointer else result & 0xFFFFFFFF, pointer=pointer)
        self.p.call(1, [])
        self.p.expect(error)
        for address, raw in memory:
            self.dword_check(address, raw)
        self.calls.append(dict(arguments=[value & self.mask for value in arguments],
                               result=(result & self.mask) if pointer else result & 0xFFFFFFFF,
                               last_error=error, memory=[[address, raw.hex()] for address, raw in memory]))


def build_addr(b):
    for text, result, error in ADDR:
        address = 0 if text is None else b.place(text + b'\0')
        b.target([address], result, error)


def build_ntoa(b):
    slot = b.place(bytes(8))
    wide = b.width == 8
    load = (b'\x48\xa1' if wide else b'\xa1') + packed(slot, b.width)
    for index, (value, text, error) in enumerate(NTOA):
        b.p.call(0, [POISON])
        b.p.call(len(HELPERS), [b.typed(value)])
        b.p.code += bytes.fromhex('4885c07501cc' if wide else '85c07501cc')
        if index == 0:
            b.p.save(slot)
        else:
            # Every call answers the same static buffer.
            b.p.code += bytes.fromhex('4889c2' if wide else '89c2') + load
            b.p.code += bytes.fromhex('4839d07401cc' if wide else '39d07401cc')
        raw = text.encode() + b'\0'
        for offset in range(0, len(raw), 4):
            chunk = raw[offset:offset + 4]
            b.p.code += load + b'\x8b\x40' + bytes([offset])
            if len(chunk) < 4:
                b.p.code += b'\x25' + packed((1 << (8 * len(chunk))) - 1, 4)
            b.p.expect(int.from_bytes(chunk, 'little'))
        b.p.call(1, [])
        b.p.expect(error)
        b.calls.append(dict(arguments=[b.typed(value) & b.mask], result=None, last_error=error,
                            text=text, memory=[]))


def build_pton(b):
    for family, text, null, result, error, output in PTON:
        source = 0 if text is None else b.place(text + b'\0')
        destination = 0 if null else b.place(bytes([CC]) * 20)
        memory = [] if null else [(destination, bytes.fromhex(output))]
        b.target([b.typed(family), source, destination], result, error, memory=memory)


def build_ntop(b):
    for family, source, size, null, returned, error, text in NTOP:
        address = 0 if source is None else b.place(bytes.fromhex(source))
        destination = 0 if null else b.place(bytes([CC]) * 48)
        if text is None:
            expected = bytes([CC]) * 8
        else:
            expected = text.encode() + b'\0'
            expected += bytes([CC]) * (-len(expected) % 4)
        memory = [] if null else [(destination, expected)]
        b.target([b.typed(family), address, destination, b.typed(size)],
                 destination if returned == 'output' else 0, error, memory=memory, pointer=True)


BUILDERS = {'inet_addr': build_addr, 'inet_ntoa': build_ntoa, 'inet_pton': build_pton, 'inet_ntop': build_ntop}


def program(case, header):
    b = Builder(case, header)
    BUILDERS[case['export']](b)
    return b.p.finish(), b.calls


# Frozen reference ---------------------------------------------------------------------------------

def pinned_sources():
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    sources = {SOURCE: raw}
    for path in PINNED:
        sources[path] = (ROOT / path).read_bytes()
    return sources


def _methods(path, raw, names):
    nodes = [node for node in ast.walk(ast.parse(raw)) if isinstance(node, ast.FunctionDef) and node.name in names]
    assert sorted(node.name for node in nodes) == sorted(names), (path, [node.name for node in nodes])
    for node in nodes:
        node.decorator_list.clear()
        for argument in node.args.args + node.args.kwonlyargs:
            argument.annotation = None
        node.returns = None
    return nodes


def frozen_callbacks():
    sources = pinned_sources()
    assert {path: hashlib.sha256(sources[path]).hexdigest() for path in PINNED} == PINNED
    tree = ast.parse(sources[SOURCE])
    imports = [node for node in tree.body if isinstance(node, ast.ImportFrom) and node.module == 'socket']
    assert len(imports) == 1
    constant, = [node for node in tree.body if isinstance(node, ast.Assign)
                 and getattr(node.targets[0], 'id', None) == 'INADDR_NONE']
    inventory = json.loads(INVENTORY.read_bytes())
    declared = {row['export']: row for row in inventory['entries']
                if row['module'] == 'ws2_32' and row['export'] in EXPORTS and row['source'] == SOURCE}
    nodes = _methods(SOURCE, sources[SOURCE], set(EXPORTS))
    for node in nodes:
        row = declared[node.name]
        ordinal, argc, _ = EXPORTS[node.name]
        assert node.lineno == row['line'] and row['argc'] == argc, node.name
    winsock = {}
    exec(compile(sources[WINSOCK], WINSOCK, 'exec'), winsock)
    # The frozen methods share names with the socket helpers they call, so the
    # helpers live in the module globals and the methods in their own namespace.
    module = dict(winsock=SimpleNamespace(**winsock), api=SimpleNamespace(ApiContext=None))
    exec(compile(ast.Module(body=[*imports, constant], type_ignores=[]), SOURCE, 'exec'), module)
    methods = {}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), SOURCE, 'exec'), module, methods)
    api = {}
    exec(compile(ast.Module(body=_methods(API, sources[API], {'read_mem_string', 'read_string', 'write_string',
                                                               'write_mem_string'}), type_ignores=[]), API, 'exec'),
         {}, api)
    emu = {}
    exec(compile(ast.Module(body=_methods(BINEMU, sources[BINEMU], {'read_mem_string', 'write_mem_string'}),
                            type_ignores=[]), BINEMU, 'exec'), {}, emu)
    return methods, api, emu


class FrozenMemory:
    """The sample image and a heap, as seen by the pinned callbacks."""

    HEAP = 0x30000000

    def __init__(self, case, image):
        self.base = 0x140000000 if case['width'] == 8 else 0x400000
        self.memory = bytearray(image)
        self.heap = {}
        self.next = self.HEAP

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
        # Like the frozen emulator, hand out whole zero-filled pages.
        pages = max((size + 0xfff) & ~0xfff, 0x1000)
        address, self.next = self.next, self.next + pages
        self.heap[address] = bytearray(pages)
        return address


def frozen_guest(case, image, api, emu):
    memory = FrozenMemory(case, image)
    machine = SimpleNamespace(mem_read=memory.mem_read, mem_write=memory.mem_write)
    for name, function in emu.items():
        setattr(machine, name, function.__get__(machine))
    handler = SimpleNamespace(emu=machine, addr_bufs={}, mem_read=memory.mem_read, mem_write=memory.mem_write,
                              mem_alloc=memory.mem_alloc)
    for name, function in api.items():
        setattr(handler, name, function.__get__(handler))
    return handler, memory


def frozen_controls(fixtures):
    methods, api, emu = frozen_callbacks()
    headers = templates(fixtures)
    results = []
    for name, case in cases():
        if case['route'] != 'name':
            continue
        image, calls = program(case, headers[case['width']])
        handler, memory = frozen_guest(case, image, api, emu)
        mask = (1 << (8 * case['width'])) - 1
        observed = []
        for call in calls:
            try:
                value, error = methods[case['export']](handler, None, list(call['arguments'])), None
            except Exception as exc:  # The pinned callbacks raise on several inputs.
                value, error = None, f'{type(exc).__name__}: {exc}'
            result = None if value is None else int(value) & mask
            if 'text' in call:
                try:
                    text = memory.mem_read(result, len(call['text']) + 1) if result else None
                except MemoryError:
                    text = None
                matches = error is None and text == call['text'].encode() + b'\0'
            else:
                matches = error is None and result == call['result']
            contents = []
            for address, raw in call['memory']:
                contents.append(memory.mem_read(address, len(bytes.fromhex(raw))).hex())
            # The pinned callbacks never touch the last error.
            matches = matches and contents == [raw for _, raw in call['memory']] and call['last_error'] == POISON
            observed.append(dict(result=result, error=error, memory=contents, matches=matches))
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in observed)))
    return results


# Native reference ---------------------------------------------------------------------------------

def vector_lines():
    for text, _, _ in ADDR:
        yield f'addr {"-" if text is None else text.hex()}'
    for value, _, _ in NTOA:
        yield f'ntoa {value}'
    for family, text, null, *_ in PTON:
        yield f'pton {family} {"-" if text is None else text.hex()} {null}'
    for family, source, size, null, *_ in NTOP:
        yield f'ntop {family} {source or "-"} {size} {null}'


def expected_answers():
    for _, result, error in ADDR:
        yield dict(api='addr', result=result, last_error=error)
    for _, text, error in NTOA:
        yield dict(api='ntoa', text=text, null=False, last_error=error)
    for *_, result, error, output in PTON:
        yield dict(api='pton', result=result, output=output, last_error=error)
    for *_, returned, error, text in NTOP:
        output = b'' if text is None else text.encode() + b'\0'
        yield dict(api='ntop', returned=returned, output=(output + bytes([CC]) * (48 - len(output))).hex(),
                   last_error=error)


def native_controls(probes):
    """Run every control vector on the installed x86 and x64 ws2_32, plus x64 typed-width checks."""
    results = {}
    for architecture, executable in (('x86', 'probe-x86.exe'), ('x64', 'probe-amd64.exe')):
        completed = subprocess.run([str(probes / executable), 'vectors'], input='\n'.join(vector_lines()) + '\n',
                                   capture_output=True, text=True, check=True, timeout=60)
        answers = [json.loads(line) for line in completed.stdout.splitlines()]
        assert answers == list(expected_answers()), architecture
        results[architecture] = answers
    library = ctypes.WinDLL('ws2_32', use_last_error=True)
    library.inet_ntoa.argtypes = [ctypes.c_uint64]
    library.inet_ntoa.restype = ctypes.c_char_p
    library.inet_pton.argtypes = [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_void_p]
    library.inet_pton.restype = ctypes.c_int32
    library.inet_ntop.argtypes = [ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64]
    library.inet_ntop.restype = ctypes.c_void_p
    typed = []
    for value, text, _ in NTOA:
        observed = library.inet_ntoa(value | UPPER).decode()
        assert observed == text
        typed.append(dict(api='inet_ntoa', argument=value | UPPER, text=observed))
    for family, text, null, result, error, output in PTON:
        if text is None or null:
            continue
        buffer = ctypes.create_string_buffer(bytes([CC]) * 20, 20)
        ctypes.set_last_error(POISON)
        observed = library.inet_pton(family | UPPER, text, buffer)
        assert (observed, ctypes.get_last_error(), buffer.raw.hex()) == (result, error, output), (family, text)
        typed.append(dict(api='inet_pton', family=family | UPPER, text=text.decode(), result=observed))
    for family, source, size, null, returned, error, text in NTOP:
        if source is None or null:
            continue
        raw = ctypes.create_string_buffer(bytes.fromhex(source), 16)
        buffer = ctypes.create_string_buffer(bytes([CC]) * 48, 48)
        ctypes.set_last_error(POISON)
        observed = library.inet_ntop(family | UPPER, raw, buffer, size | UPPER)
        assert (observed is not None) == (returned == 'output') and ctypes.get_last_error() == error
        if text is not None:
            assert buffer.raw[:len(text) + 1] == text.encode() + b'\0'
        typed.append(dict(api='inet_ntop', family=family | UPPER, size=size | UPPER, returned=returned))
    results['x64_typed_width'] = typed
    return results


# Guest verification -------------------------------------------------------------------------------

def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, calls = program(case, header)
    assert sample.read_bytes() == image
    probe = Probe(case, header, helpers=HELPERS)
    slot = probe.slots[len(HELPERS)]
    width = case['width']
    for table in (0x2080, 0x2180):
        raw = table - 0xe00 + slot * width
        thunk = int.from_bytes(image[raw:raw + width], 'little')
        flag = 1 << (8 * width - 1)
        assert (thunk == flag | (case['ordinal'] or 0)) == (case['route'] == 'ordinal'), (case, hex(thunk))
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    helpers = {f'kernel32.{name}' for name in HELPERS}
    events = [event for event in execution['api_events'] if event['api'] not in helpers]
    buffers = set()
    for event, call in zip(events, calls, strict=True):
        # The runtime reports a numbered import under its canonical name.
        assert event['api'] == f'ws2_32.{case["export"]}', event
        assert event['arguments'] == call['arguments'], (event, call)
        if call['result'] is None:
            assert event['result'], event
            buffers.add(event['result'])
        else:
            assert event['result'] == call['result'], (event, call)
        assert event['last_error'] == call['last_error'] and not event['pending'] and event['error'] is None
    assert len(buffers) <= 1, 'inet_ntoa answers one static buffer'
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
        if record_only:
            # The prior model is expected to fail; record each outcome instead of stopping.
            try:
                assert completed.returncode == 0, completed.stderr
                verify_case(directory, case, header, receipt)
                print(f'{name} passes', flush=True)
            except Exception as exc:
                print(f'{name} fails: {type(exc).__name__}: {str(exc)[:300]}', flush=True)
            continue
        assert completed.returncode == 0, (name, completed.stderr)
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
