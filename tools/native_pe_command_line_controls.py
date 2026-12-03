"""Verify shell32 CommandLineToArgvW and its ANSI analogue through submitted x86 and x64 guests."""

import argparse
import ast
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe, packed


SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/shell32.py'
# The frozen callback reaches these helpers; pin them as the text-address controls do.
PINNED = {
    '.venv/Lib/site-packages/speakeasy/winenv/api/api.py':
        '20e27073f1601f44421c57fcfa56c8858716c440dc802359c2a65ea4e67076df',
    '.venv/Lib/site-packages/speakeasy/binemu.py':
        '82839652a20f204a7c5a602f17374748e10136ab2c6cc1fe84bc2288565fbb89',
}
API, BINEMU = PINNED
EXPORTS = ('CommandLineToArgvW', 'CommandLineToArgvA')
CALLBACK = 'CommandLineToArgv'
ARGC = 2
CC = 0xCC
HIGH = 0x3400
ACCESS_VIOLATION = 0xC0000005
ERROR_INVALID_PARAMETER = 87
B = chr(92)

# Measured on the installed x86 and x64 shell32 (identical); see native.json. Every success
# answers a LocalAlloc block of argc + 1 pointers (the last NULL) and then the NUL-terminated
# arguments in order, stores argc and sets the last error to 0.
WIDE = [
    ('a b', ['a', 'b']),
    ('  a b', ['', 'a', 'b']),
    ('"a b"c d', ['a b', 'c', 'd']),
    ('a"b c"d e', ['a"b', 'cd e']),
    (f'x a{B}"b', ['x', 'a"b']),
    (f'x a{B}{B}"b c"', ['x', f'a{B}b c']),
    ('x "a""b"', ['x', 'a"b']),
    ('x "a"""b"', ['x', 'a"b']),
    ('x a\tb\nc\x0bd　e\xa0f', ['x', 'a', 'b\nc\x0bd　e\xa0f']),
    ('\t x', ['', 'x']),
    ('x ""', ['x', '']),
    ('x "', ['x', '']),
    (f'x a{B}{B}{B}"b', ['x', f'a{B}"b']),
    (f'"a{B}"b c', [f'a{B}', 'b', 'c']),
    ('x  ', ['x']),
    ('a\nb c', ['a', 'b', 'c']),
    ('"a', ['a']),
    (' ', ['']),
    ('\x01Z', ['', 'Z']),
    ('\x1f\t\n　a\r', ['', '\n　a\r']),
    ('\x0b\x0b\x1f', ['', '\x0b\x1f']),
    (f'x \U0001f600"q r"{B}{B}', ['x', f'\U0001f600q r{B}{B}']),
    ('x """"""', ['x', '""']),
    (f'"C:{B}Program Files{B}a.exe" -f "two words" c:{B}dir{B}',
     [f'C:{B}Program Files{B}a.exe', '-f', 'two words', f'c:{B}dir{B}']),
    (f'x {B}{B}{B}{B}"" "{B}"" z', ['x', f'{B}{B}', '"', 'z']),
    ('x """ y', ['x', '"', 'y']),
]
# shell32 exports no CommandLineToArgvA. The model applies the measured rules to ANSI bytes;
# these lines are byte strings (each character is one byte).
ANSI = [
    ('a b', ['a', 'b']),
    ('  a b', ['', 'a', 'b']),
    ('"a b"c d', ['a b', 'c', 'd']),
    ('a"b c"d e', ['a"b', 'cd e']),
    (f'x a{B}"b', ['x', 'a"b']),
    (f'x a{B}{B}"b c"', ['x', f'a{B}b c']),
    ('x "a""b"', ['x', 'a"b']),
    ('x "a"""b"', ['x', 'a"b']),
    ('x a\tb\nc\x0bd\xa0e\xe9f\x81', ['x', 'a', 'b\nc\x0bd\xa0e\xe9f\x81']),
    ('\t x', ['', 'x']),
    ('x ""', ['x', '']),
    ('x "', ['x', '']),
    (f'x a{B}{B}{B}"b', ['x', f'a{B}"b']),
    (f'"a{B}"b c', [f'a{B}', 'b', 'c']),
    ('x  ', ['x']),
    ('a\nb c', ['a', 'b', 'c']),
    ('"a', ['a']),
    (' ', ['']),
    ('\x01Z', ['', 'Z']),
    ('\x1f\t\n\xffa\r', ['', '\n\xffa\r']),
    ('\x0b\x0b\x1f', ['', '\x0b\x1f']),
    ('x """"""', ['x', '""']),
    (f'"C:{B}Program Files{B}a.exe" -f "two words" c:{B}dir{B}',
     [f'C:{B}Program Files{B}a.exe', '-f', 'two words', f'c:{B}dir{B}']),
    (f'x {B}{B}{B}{B}"" "{B}"" z', ['x', f'{B}{B}', '"', 'z']),
    ('x """ y', ['x', '"', 'y']),
]
# Lines per split program, so each stays under the 4096-byte code limit.
CHUNK = 7


def table_for(export):
    return WIDE if export.endswith('W') else ANSI


def suites(export):
    count = (len(table_for(export)) + CHUNK - 1) // CHUNK
    return [f'split-{index}' for index in range(count)] + ['edge', 'null-line']


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for export in EXPORTS:
            for suite in suites(export):
                yield f'{architecture}-{export}-{suite}', dict(
                    module='shell32', export=export, suite=suite, architecture=architecture, width=width)


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def encode(text, wide):
    return (text + '\0').encode('utf-16le', 'surrogatepass') if wide else (text + '\0').encode('latin-1')


def block_layout(argv, wide, width):
    """Pointer-table size, string offsets and the packed strings of the native block."""
    table = (len(argv) + 1) * width
    offsets, strings = [], b''
    for item in argv:
        offsets.append(table + len(strings))
        strings += encode(item, wide)
    return table, offsets, strings


class Builder:
    def __init__(self, case, header):
        self.case = case
        self.width = case['width']
        self.wide = case['export'].endswith('W')
        self.unit = 2 if self.wide else 1
        self.x64 = self.width == 8
        self.helpers = ('SetLastError', 'GetLastError', 'LocalSize', 'LocalFree',
                        'GetModuleFileName' + ('W' if self.wide else 'A'))
        self.p = Probe(case, header, helpers=self.helpers)
        self.target_index = len(self.helpers)
        self.mask = (1 << (8 * self.width)) - 1
        self.calls = []
        self.high = HIGH

    def place(self, raw):
        """Place guest data high in the image, 16-byte aligned and 0xCC padded."""
        size = (len(raw) + 15) & ~15
        address = self.p.base + self.high
        self.p.write(self.high, raw.ljust(size, bytes([CC])))
        self.high += size
        assert self.high <= 0x7000
        return address

    def emit(self, hexcode, *values):
        self.p.code += bytes.fromhex(hexcode)
        for value, size in values:
            self.p.code += packed(value, size)

    def load_block(self, slot):
        """ecx/rcx = the saved block pointer."""
        if self.x64:
            self.emit('48b9', (slot, 8))
            self.emit('488b09')
        else:
            self.emit('8b0d', (slot, 4))

    def nonzero(self):
        self.emit('4885c07501cc' if self.x64 else '85c07501cc')

    def compare_bytes(self, slot, offset, expected, length=None):
        """repe cmpsb the block bytes at offset with an expected copy; length None uses the copy's size."""
        self.emit('5657')
        if self.x64:
            self.emit('48be', (slot, 8))
            self.emit('488b36')
            self.emit('4881c6', (offset, 4))
            self.emit('48bf', (expected, 8))
        else:
            self.emit('8b35', (slot, 4))
            self.emit('81c6', (offset, 4))
            self.emit('bf', (expected, 4))
        if length is None:
            self.emit('b9', (len(self.expected_raw), 4))
        else:
            self.emit(length)
        self.emit('fcf3a65f5e7401cc')

    def table_check(self, slot, offsets):
        self.load_block(slot)
        for index, offset in enumerate(offsets + [None]):
            disp = index * self.width
            self.emit('488b81' if self.x64 else '8b81', (disp, 4))
            if offset is None:
                self.emit('4885c07401cc' if self.x64 else '85c07401cc')
            else:
                self.emit('4829c8' if self.x64 else '29c8')
                self.emit('483d' if self.x64 else '3d', (offset, 4))
                self.emit('7401cc')

    def split(self, line, argv):
        slot = self.place(bytes(8))
        count = self.place(bytes([CC]) * 4)
        source = self.place(encode(line, self.wide))
        table, offsets, strings = block_layout(argv, self.wide, self.width)
        expected = self.place(strings)
        self.p.call(0, [POISON])
        self.p.call(self.target_index, [source, count])
        self.nonzero()
        self.p.save(slot)
        self.p.call(1, [])
        self.p.expect(0)
        self.p.code += b'\xa1' + packed(count, self.width)
        self.p.expect(len(argv))
        self.table_check(slot, offsets)
        self.expected_raw = strings
        self.compare_bytes(slot, table, expected)
        self.p.call(2, [(slot,)])
        self.p.expect(table + len(strings))
        self.p.call(3, [(slot,)])
        self.p.expect(0, pointer=True)
        self.calls.append(dict(arguments=[source, count], line=line, argv=argv, size=table + len(strings),
                               last_error=0, count=len(argv)))

    def edge(self):
        # An empty line answers the image path that GetModuleFileName reports.
        image = self.place(bytes([CC]) * 1040)
        length = self.place(bytes(4))
        self.p.call(4, [0, image, 260])
        self.nonzero()
        self.p.code += (b'\x48' if self.x64 else b'') + b'\xa3' + packed(length, self.width)
        self.calls.append(dict(api='GetModuleFileName', arguments=[0, image, 260]))
        slot = self.place(bytes(8))
        count = self.place(bytes([CC]) * 4)
        empty = self.place(encode('', self.wide))
        table = 2 * self.width
        self.p.call(0, [POISON])
        self.p.call(self.target_index, [empty, count])
        self.nonzero()
        self.p.save(slot)
        self.p.call(1, [])
        self.p.expect(0)
        self.p.code += b'\xa1' + packed(count, self.width)
        self.p.expect(1)
        self.table_check(slot, [table])
        # ecx = (length + 1) * unit, the image path and its terminator.
        load = (f'48b9{packed(length, 8).hex()}8b09' if self.x64 else f'b9{packed(length, 4).hex()}8b09')
        self.compare_bytes(slot, table, image, length=load + 'ffc1' + ('d1e1' if self.wide else ''))
        self.p.call(2, [(slot,)])
        # LocalSize == table + (length + 1) * unit.
        self.emit('48ba' if self.x64 else 'ba', (length, self.width))
        self.emit('8b12ffc2' + ('d1e2' if self.wide else ''))
        self.emit('81c2', (table, 4))
        self.emit('39d07401cc')
        self.p.call(3, [(slot,)])
        self.p.expect(0, pointer=True)
        self.calls.append(dict(arguments=[empty, count], line='', argv=None, last_error=0, count=1))
        # A null count pointer fails with ERROR_INVALID_PARAMETER before the line is read.
        for source in (self.place(encode('a b', self.wide)), 0):
            self.p.call(0, [POISON])
            self.p.call(self.target_index, [source, 0])
            self.p.expect(0, pointer=True)
            self.p.call(1, [])
            self.p.expect(ERROR_INVALID_PARAMETER)
            self.calls.append(dict(arguments=[source, 0], line=None if source == 0 else 'a b', argv=None,
                                   result=0, last_error=ERROR_INVALID_PARAMETER))

    def null_line(self):
        count = self.place(bytes([CC]) * 4)
        self.p.call(0, [POISON])
        self.p.call(self.target_index, [0, count])
        self.calls.append(dict(arguments=[0, count], line=None, fault=True))


def program(case, header):
    b = Builder(case, header)
    suite = case['suite']
    if suite.startswith('split-'):
        index = int(suite.split('-')[1])
        for line, argv in table_for(case['export'])[index * CHUNK:(index + 1) * CHUNK]:
            b.split(line, argv)
    elif suite == 'edge':
        b.edge()
    else:
        b.null_line()
    return b.p.finish(), b.calls


# Frozen reference ---------------------------------------------------------------------------------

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
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    sources = {path: (ROOT / path).read_bytes() for path in PINNED}
    assert {path: hashlib.sha256(sources[path]).hexdigest() for path in PINNED} == PINNED
    row, = [row for row in inventory['entries'] if row['module'] == 'shell32' and row['export'] == CALLBACK]
    assert row['source'] == SOURCE and row['argc'] == ARGC and row['character_width_dispatch'], row
    node, = _methods(SOURCE, raw, {CALLBACK})
    assert node.lineno == row['line'], (node.lineno, row['line'])
    assert b'\nimport shlex\n' in raw
    methods = {}
    exec(compile(ast.Module(body=[node], type_ignores=[]), SOURCE, 'exec'), dict(shlex=shlex), methods)
    api = {}
    exec(compile(ast.Module(body=_methods(API, sources[API], {'read_mem_string', 'get_char_width'}),
                            type_ignores=[]), API, 'exec'), dict(ApiEmuError=RuntimeError), api)
    emu = {}
    exec(compile(ast.Module(body=_methods(BINEMU, sources[BINEMU], {'read_mem_string'}), type_ignores=[]),
                 BINEMU, 'exec'), {}, emu)
    return methods[CALLBACK], api, emu


class FrozenMemory:
    """The sample image and a page allocator, as seen by the pinned callback."""

    HEAP = 0x30000000

    def __init__(self, case, image):
        self.base = 0x140000000 if case['width'] == 8 else 0x400000
        self.width = case['width']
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

    def get_ptr_size(self):
        return self.width


def frozen_guest(case, image, api, emu):
    memory = FrozenMemory(case, image)
    machine = SimpleNamespace(mem_read=memory.mem_read, mem_write=memory.mem_write)
    for name, function in emu.items():
        setattr(machine, name, function.__get__(machine))
    handler = SimpleNamespace(emu=machine, mem_read=memory.mem_read, mem_write=memory.mem_write,
                              mem_alloc=memory.mem_alloc)
    for name, function in api.items():
        setattr(handler, name, function.__get__(handler))
    return handler, memory


def frozen_argv(memory, block, count, wide, width):
    """Decode the frozen block's pointer table and strings."""
    unit = 2 if wide else 1
    argv = []
    for index in range(count):
        pointer = int.from_bytes(memory.mem_read(block + index * width, width), 'little')
        raw = b''
        while True:
            chunk = memory.mem_read(pointer + len(raw), unit)
            if chunk == bytes(unit):
                break
            raw += chunk
        argv.append(raw.decode('utf-16le', 'surrogatepass') if wide else raw.decode('latin-1'))
    return argv


def frozen_controls(fixtures):
    callback, api, emu = frozen_callbacks()
    headers = templates(fixtures)
    results = []
    for name, case in cases():
        image, calls = program(case, headers[case['width']])
        handler, memory = frozen_guest(case, image, api, emu)
        wide = case['export'].endswith('W')
        mask = (1 << (8 * case['width'])) - 1
        observed = []
        for call in calls:
            if call.get('api') == 'GetModuleFileName':
                continue
            source, count = call['arguments']
            if count:
                memory.mem_write(count, bytes([CC]) * 4)
            try:
                value = callback(handler, memory, list(call['arguments']), dict(func_name=case['export']))
                error = None
            except Exception as exc:  # The pinned callback raises on several inputs.
                value, error = None, f'{type(exc).__name__}: {exc}'
            result = None if value is None else int(value) & mask
            stored = int.from_bytes(memory.mem_read(count, 4), 'little') if count else None
            argv = None
            if result and stored is not None and stored != 0xCCCCCCCC:
                argv = frozen_argv(memory, result, stored, wide, case['width'])
            # The pinned callback never touches the last error.
            if call.get('fault'):
                matches = error is not None
            elif call['argv'] is None and call.get('result') == 0:
                matches = error is None and result == 0 and call['last_error'] == POISON
            else:
                expected = call['argv']
                matches = (error is None and result != 0 and stored == call['count'] and call['last_error'] == POISON
                           and (expected is None or argv == expected))
            observed.append(dict(result=result, error=error, count=stored, argv=argv, matches=matches))
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in observed)))
    return results


# Native reference ---------------------------------------------------------------------------------

def native_controls(probes):
    """Run every wide vector and the edge inputs on the installed x86 and x64 shell32."""
    results = {}
    payload = ['IMAGE', *(line.encode('utf-16le', 'surrogatepass').hex() for line, _ in WIDE), '',
               'NULLCOUNT']
    for architecture, executable, width in (('x86', 'probe-x86.exe', 4), ('x64', 'probe-amd64.exe', 8)):
        completed = subprocess.run([str(probes / executable)], input='\n'.join(payload) + '\n',
                                   capture_output=True, text=True, check=True, timeout=60)
        records = [json.loads(line) for line in completed.stdout.splitlines()]
        image = bytes.fromhex(records[0]['image']).decode('utf-16le')
        answers = []
        for (line, argv), record in zip(WIDE + [('', [image])], records[1:-1], strict=True):
            table, offsets, strings = block_layout(argv, True, width)
            got = [bytes.fromhex(item).decode('utf-16le', 'surrogatepass') for item in record['args']]
            assert got == argv and record['count'] == len(argv), (architecture, line, got)
            assert record['offsets'] == offsets and record['size'] == table + len(strings), (architecture, line)
            assert record['terminator'] == 0 and record['last_error'] == 0, (architecture, line)
            assert bytes.fromhex(record['block'])[table:] == strings, (architecture, line)
            answers.append(dict(line=line.encode('utf-16le', 'surrogatepass').hex(), argv=record['args'],
                                size=record['size'], offsets=record['offsets'], last_error=record['last_error']))
        assert records[-1] == dict(null=True, count=-7, last_error=ERROR_INVALID_PARAMETER), records[-1]
        fault = subprocess.run([str(probes / executable)], input='NULLLINE\n', capture_output=True, text=True,
                               timeout=60)
        assert json.loads(fault.stdout) == dict(fault=ACCESS_VIOLATION), fault.stdout
        results[architecture] = dict(vectors=answers, null_count=records[-1], null_line=json.loads(fault.stdout))
    assert [item['argv'] for item in results['x86']['vectors'][:-1]] == \
        [item['argv'] for item in results['x64']['vectors'][:-1]]
    return results


# Guest verification -------------------------------------------------------------------------------

def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, calls = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    helpers = {f'kernel32.{name}' for name in ('SetLastError', 'GetLastError', 'LocalSize', 'LocalFree')}
    events = [event for event in execution['api_events'] if event['api'] not in helpers]
    target = f'shell32.{case["export"]}'
    if calls[0].get('fault'):
        event, = events
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        assert event['api'] == target and event['arguments'] == calls[0]['arguments'], event
        assert event['result'] is None and event['error'] is not None and event['error'] == execution['error']
        # The first character read faults on the null page, as it does natively.
        unit = 2 if case['export'].endswith('W') else 1
        assert event['error'].startswith(f'API guest range0x0+{unit:#x} lacks permission'), event['error']
        return dict(case=directory.name, error=event['error'])
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    for event, call in zip(events, calls, strict=True):
        assert event['arguments'] == call['arguments'], (event, call)
        assert not event['pending'] and event['error'] is None, event
        if call.get('api') == 'GetModuleFileName':
            assert event['api'].startswith('kernel32.GetModuleFileName') and event['result'], event
            continue
        assert event['api'] == target, event
        assert event['last_error'] == call['last_error'], (event, call)
        if 'result' in call:
            assert event['result'] == call['result'], (event, call)
        else:
            # Each block is freed before the next call, so the heap may hand the same address back.
            assert event['result'], event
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
        clean = completed.returncode == 0 or case['suite'] == 'null-line'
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
