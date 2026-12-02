"""Verify the kernel32 local atom table through submitted x86 and x64 guests."""

import argparse
import ast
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


SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
# The frozen callbacks reach these helpers; pin them as the text-address controls do.
PINNED = {
    '.venv/Lib/site-packages/speakeasy/winenv/api/api.py':
        '20e27073f1601f44421c57fcfa56c8858716c440dc802359c2a65ea4e67076df',
    '.venv/Lib/site-packages/speakeasy/binemu.py':
        '82839652a20f204a7c5a602f17374748e10136ab2c6cc1fe84bc2288565fbb89',
    '.venv/Lib/site-packages/speakeasy/winenv/defs/windows/windows.py':
        '16d7c463b868188f6dfee76293c6561555cbffeb60bb2570a500a902cd964131',
}
API, BINEMU, WINDOWS = PINNED
# Export -> (argc, frozen callback, character width or None)
EXPORTS = {
    'AddAtomA': (1, 'AddAtom', 1), 'AddAtomW': (1, 'AddAtom', 2),
    'FindAtomA': (1, 'FindAtom', 1), 'FindAtomW': (1, 'FindAtom', 2),
    'GetAtomNameA': (3, 'GetAtomName', 1), 'GetAtomNameW': (3, 'GetAtomName', 2),
    'DeleteAtom': (1, 'DeleteAtom', None),
}
HELPERS = ('SetLastError', 'GetLastError')
# Bits above the typed ATOM and int arguments; Windows ignores them on x64.
ATOM_UPPER = 0x517293B4ABCD0000
UPPER = 0x517293B400000000
CC = 0xCC
HIGH = 0x3400


def zeros():
    return '#' + '0' * 300 + '5'


def add_script(w):
    ops = [('add', w, 'Alpha'), ('add', w, 'alpha'), ('add', w, 'Beta'), ('add', w, 0), ('add', w, 5),
           ('add', w, 49151), ('add', w, 49152), ('add', w, 65535), ('add', w, '#5'), ('add', w, '#0'),
           ('add', w, '#49151'), ('add', w, '#49152'), ('add', w, '#00012'), ('add', w, '#4294967301'),
           ('add', w, '#99999999999'), ('add', w, '#abc'), ('add', w, '#'), ('add', w, '#+5'), ('add', w, '# 12'),
           ('add', w, ''), ('add', w, 'A' * 255), ('add', w, 'B' * 256), ('add', w, zeros()),
           ('del', 0xC001), ('add', w, 'Gamma'), ('del', 0xC000), ('find', w, 'ALPHA'), ('del', 0xC000),
           ('find', w, 'Alpha'), ('add', w, 'Delta')]
    if w:
        ops += [('add', w, 'Äb'), ('add', w, 'äB'), ('add', w, 'ÄB')]
    return ops


def find_script(w):
    ops = [('add', w, 'Alpha'), ('add', w, 'A' * 255), ('find', w, 'ALPHA'), ('find', w, 'alpha'),
           ('find', w, 'Alph'), ('find', w, 'Nope'), ('find', w, ''), ('find', w, 0), ('find', w, 5),
           ('find', w, 49152), ('find', w, 65535), ('find', w, '#7'), ('find', w, '#0'), ('find', w, '#49152'),
           ('find', w, '#00012'), ('find', w, 'a' * 255), ('find', w, 'A' * 256), ('find', w, zeros()),
           ('del', 0xC000), ('find', w, 'Alpha')]
    if w:
        ops += [('add', w, 'Äb'), ('find', w, 'äB'), ('find', w, 'ÄB')]
    return ops


def name_script(w):
    ops = [('add', w, 'Alpha'), ('add', w, 'A' * 255)]
    ops += [('name', w, 0xC000, size, False) for size in (64, 6, 5, 2, 1, 0, -1, 0x10006)]
    ops += [('name', w, 5, size, False) for size in (64, 3, 2, 1)]
    ops += [('name', w, 49151, 64, False), ('name', w, 0, 64, False), ('name', w, 0, 0, False),
            ('name', w, 60000, 1, False), ('name', w, 60000, 0, False), ('name', w, 0xC001, 300, False),
            ('name', w, 0xC001, 10, False)]
    if w:
        ops += [('name', w, 0xC000, 64, True), ('name', w, 0xC000, 1, True), ('name', w, 5, 3, True),
                ('name', w, 0xC000, 0, True), ('name', w, 60000, 64, True), ('name', w, 0, -1, True),
                ('name', w, 0xC000, 0x7FFFFFFF, True), ('add', w, 'Äb'), ('name', w, 0xC002, 64, False)]
    else:
        ops += [('name', w, 0xC000, 1, True), ('name', w, 0xC000, 0, True), ('name', w, 60000, 64, True),
                ('name', w, 0, 64, True)]
    ops += [('del', 0xC000), ('name', w, 0xC000, 64, False)]
    return ops


def delete_script(_):
    ops = [('add', False, name) for name in 'ABCD']
    ops += [('del', 0xC001), ('del', 0xC003), ('add', False, 'E'), ('add', False, 'F'), ('add', False, 'G'),
            ('del', 0xC000), ('del', 0xC002), ('add', False, 'H'), ('add', False, 'I'), ('del', 0), ('del', 5),
            ('del', 49151), ('del', 60000), ('add', False, 'e'), ('del', 0xC003), ('find', False, 'E'),
            ('del', 0xC003), ('find', False, 'E'), ('del', 0xC003)]
    return ops


# Samples that end in a native access violation: (export, label) -> script.
FAULTS = {
    ('GetAtomNameA', 'null-buffer'): [('add', False, 'Alpha'), ('name', False, 0xC000, 64, True)],
    ('GetAtomNameW', 'null-negative'): [('add', True, 'Alpha'), ('name', True, 0xC000, -1, True)],
}
SCRIPTS = {'AddAtom': add_script, 'FindAtom': find_script, 'GetAtomName': name_script, 'DeleteAtom': delete_script}

# Measured on the installed x86 and x64 kernel32 (identical on both), one process per script:
# (result, last error) and, for a name query with a buffer, the text written or None for no write.
# Fault scripts end with 'fault'.
P = POISON
EXPECTED = {
    'AddAtomA': [(49152, P), (49152, P), (49153, P), (0, P), (5, P), (49151, P), (0, 87), (0, 87), (5, P), (0, 87),
        (49151, P), (0, 87), (12, P), (5, P), (0, 87), (49154, P), (49155, P), (49156, P), (49157, P), (0, 123),
        (49158, P), (0, 87), (5, P), (0, P), (49153, P), (0, P), (49152, P), (0, P), (0, 2), (49152, P)],
    'AddAtomW': [(49152, P), (49152, P), (49153, P), (0, P), (5, P), (49151, P), (0, 87), (0, 87), (5, P), (0, 87),
        (49151, P), (0, 87), (12, P), (5, P), (0, 87), (49154, P), (49155, P), (49156, P), (49157, P), (0, 123),
        (49158, P), (0, 87), (5, P), (0, P), (49153, P), (0, P), (49152, P), (0, P), (0, 2), (49152, P),
        (49159, P), (49160, P), (49159, P)],
    'FindAtomA': [(49152, P), (49153, P), (49152, P), (49152, P), (0, 2), (0, 2), (0, 123), (0, P), (5, P),
        (0, 87), (0, 87), (7, P), (0, 87), (0, 87), (12, P), (49153, P), (0, 2), (5, P), (0, P), (0, 2)],
    'FindAtomW': [(49152, P), (49153, P), (49152, P), (49152, P), (0, 2), (0, 2), (0, 123), (0, P), (5, P),
        (0, 87), (0, 87), (7, P), (0, 87), (0, 87), (12, P), (49153, P), (0, 2), (5, P), (0, P), (0, 2),
        (49152, P), (0, 2), (49152, P)],
    'GetAtomNameA': [(49152, P), (49153, P), (5, P, 'Alpha'), (5, P, 'Alpha'), (4, P, 'Alph'), (1, P, 'A'),
        (0, 122, None), (0, 234, None), (5, P, 'Alpha'), (5, P, 'Alpha'), (2, P, '#5'), (2, P, '#5'), (1, P, '#'),
        (0, 122, None), (6, P, '#49151'), (0, 87, None), (0, 234, None), (0, 6, None), (0, 234, None),
        (255, P, 'A' * 255), (9, P, 'AAAAAAAAA'), (0, 122), (0, 234), (0, 6), (0, 87), (0, P), (0, 6, None)],
    'GetAtomNameA-fault-null-buffer': [(49152, P), 'fault'],
    'GetAtomNameW': [(49152, P), (49153, P), (5, P, 'Alpha'), (5, P, 'Alpha'), (4, P, 'Alph'), (1, P, 'A'),
        (0, 122, None), (0, 234, None), (5, P, 'Alpha'), (5, P, 'Alpha'), (2, P, '#5'), (2, P, '#5'), (1, P, '#'),
        (0, 122, None), (6, P, '#49151'), (0, 87, None), (0, 234, None), (0, 6, None), (0, 234, None),
        (255, P, 'A' * 255), (9, P, 'AAAAAAAAA'), (64, P), (1, P), (3, P), (0, 234), (0, 6), (0, 87),
        (2147483647, P), (49154, P), (2, P, 'Äb'), (0, P), (0, 6, None)],
    'GetAtomNameW-fault-null-negative': [(49152, P), 'fault'],
    'DeleteAtom': [(49152, P), (49153, P), (49154, P), (49155, P), (0, P), (0, P), (49155, P), (49153, P),
        (49156, P), (0, P), (0, P), (49154, P), (49152, P), (0, P), (0, P), (0, P), (0, 6), (49155, P), (0, P),
        (49155, P), (0, P), (0, 2), (0, 6)],
}


def script(case):
    if case['fault']:
        return FAULTS[case['export'], case['fault']]
    _, callback, width = EXPORTS[case['export']]
    return SCRIPTS[callback](width == 2)


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for export in EXPORTS:
            yield f'{architecture}-{export}', dict(module='kernel32', export=export, fault=None,
                                                   architecture=architecture, width=width)
            for (faulting, label) in FAULTS:
                if faulting == export:
                    yield f'{architecture}-{export}-fault-{label}', dict(
                        module='kernel32', export=export, fault=label, architecture=architecture, width=width)


def identity(case):
    return 'kernel32', case['export'], 'function', case['architecture']


def export_of(op):
    kind = op[0]
    if kind == 'del':
        return 'DeleteAtom'
    stem = {'add': 'AddAtom', 'find': 'FindAtom', 'name': 'GetAtomName'}[kind]
    return stem + ('W' if op[1] else 'A')


def encoded(text, wide):
    return (text + '\0').encode('utf-16le' if wide else 'ascii')


def written(text, wide):
    """The text and its terminator padded to a dword, then one untouched 0xCC dword."""
    raw = b'' if text is None else encoded(text, wide)
    return raw + bytes([CC]) * (-len(raw) % 4 + 4)


def expected_for(case):
    key = case['export'] + (f'-fault-{case["fault"]}' if case['fault'] else '')
    return EXPECTED[key]


class Builder:
    def __init__(self, case, header):
        self.case = case
        self.width = case['width']
        self.names = HELPERS + tuple(export for export in EXPORTS if export != case['export'])
        self.p = Probe(case, header, helpers=self.names)
        self.index = {name: index for index, name in enumerate(self.names)}
        self.index[case['export']] = len(self.names)
        self.mask = (1 << (8 * self.width)) - 1
        self.calls = []
        self.cursor = self.room = 0
        self.high = HIGH

    def place(self, raw):
        """Pack small guest data into 0xCC-filled blobs, dword aligned; large data goes high."""
        size = (len(raw) + 3) & ~3
        if size > 64:
            address = self.p.base + self.high
            self.p.write(self.high, raw.ljust(size, bytes([CC])))
            self.high += (size + 15) & ~15
            assert self.high <= 0x7000
            return address
        if self.room < size:
            self.cursor, self.room = self.p.blob(bytes([CC]) * 128), 128
        address = self.cursor
        self.p.write(address - self.p.base, raw)
        self.cursor += size
        self.room -= size
        return address

    def dirty(self, value, upper):
        return value | upper if self.width == 8 else value

    def dword_check(self, address, raw):
        if len(raw) > 32:
            # Compare a long buffer with an expected copy in one repe cmpsd, preserving esi/edi.
            expected = self.place(raw)
            wide = self.width == 8
            self.p.code += bytes.fromhex('5657')  # push esi/rsi; push edi/rdi
            self.p.code += bytes.fromhex('48be' if wide else 'be') + packed(address, self.width)
            self.p.code += bytes.fromhex('48bf' if wide else 'bf') + packed(expected, self.width)
            self.p.code += bytes.fromhex('b9') + packed(len(raw) // 4, 4)  # mov ecx, dwords
            self.p.code += bytes.fromhex('fcf3a7')  # cld; repe cmpsd
            self.p.code += bytes.fromhex('5f5e7401cc')  # pop; pop; je +1; int3
            return
        for offset in range(0, len(raw), 4):
            self.p.code += b'\xa1' + packed(address + offset, self.width)
            self.p.expect(int.from_bytes(raw[offset:offset + 4], 'little'))

    def operation(self, op, expected):
        export = export_of(op)
        memory = []
        if op[0] in ('add', 'find'):
            argument = op[2]
            arguments = [argument if isinstance(argument, int) else self.place(encoded(argument, op[1]))]
        elif op[0] == 'del':
            arguments = [self.dirty(op[1], ATOM_UPPER)]
        else:
            _, wide, atom, size, null = op
            buffer = 0
            if not null:
                buffer = self.place(bytes([CC]) * (608 if size >= 64 and atom == 0xC001 else 64))
            arguments = [self.dirty(atom, ATOM_UPPER), buffer, self.dirty(size & 0xFFFFFFFF, UPPER)]
            if not null and expected != 'fault':
                memory = [(buffer, written(expected[2], wide))]
        self.p.call(0, [POISON])
        self.p.call(self.index[export], arguments)
        call = dict(api=f'kernel32.{export}', arguments=[value & self.mask for value in arguments])
        if expected == 'fault':
            call['fault'] = True
            self.calls.append(call)
            return
        result, error = expected[0], expected[1]
        self.p.expect(result)
        self.p.call(1, [])
        self.p.expect(error)
        for address, raw in memory:
            self.dword_check(address, raw)
        call.update(result=result, last_error=error, memory=[[address, raw.hex()] for address, raw in memory])
        self.calls.append(call)


def program(case, header):
    b = Builder(case, header)
    for op, expected in zip(script(case), expected_for(case), strict=True):
        b.operation(op, expected)
    return b.p.finish(), b.calls


# Native reference ---------------------------------------------------------------------------------

def probe_line(op):
    kind = op[0]
    if kind == 'del':
        return f'del {op[1]}'
    wide = op[1]
    verb = {'add': 'add', 'find': 'find', 'name': 'name'}[kind] + ('w' if wide else 'a')
    if kind == 'name':
        _, _, atom, size, null = op
        return f'{verb} {atom} {size & 0xFFFFFFFF}' + (' null' if null else '')
    argument = op[2]
    if isinstance(argument, int):
        return f'{verb} ' + ('null' if argument == 0 else f'int:{argument}')
    return f'{verb} {encoded(argument, wide)[:-2 if wide else -1].hex()}'


def measured(record, op):
    """Reduce one probe record to its EXPECTED form."""
    if 'fault' in record:
        assert record['fault'] == 0xC0000005, record
        return 'fault'
    if op[0] != 'name' or op[4]:
        return record['result'], record['last_error']
    buffer = bytes.fromhex(record['buffer'])
    body = buffer.rstrip(bytes([CC]))
    text = None
    if body:
        decoded = body.decode('utf-16le' if op[1] else 'ascii')
        assert decoded.endswith(chr(0)), record
        text = decoded[:-1]
    image = written(text, op[1])
    assert buffer[:len(image)] == image and not buffer[len(image):].strip(bytes([CC])), record
    return record['result'], record['last_error'], text


def native_scripts(probes):
    """Run every script, one process each, on the installed x86 and x64 kernel32."""
    results = {}
    for case_name, case in cases():
        if case['architecture'] != 'x86':
            continue
        ops = script(case)
        lines = [probe_line(op) for op in ops]
        answers = []
        for executable in ('probe-x86.exe', 'probe-amd64.exe'):
            completed = subprocess.run([str(probes / executable)], input='\n'.join(lines) + '\n',
                                       capture_output=True, text=True, check=True, timeout=60)
            records = [json.loads(line) for line in completed.stdout.splitlines()]
            answers.append([measured(record, op) for record, op in zip(records, ops, strict=True)])
        assert answers[0] == answers[1], case_name
        key = case['export'] + (f'-fault-{case["fault"]}' if case['fault'] else '')
        results[key] = answers[0]
    return results


def native_controls(probes):
    results = native_scripts(probes)
    assert results == EXPECTED
    return results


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


def _namespace(path, raw, names, env=None):
    namespace = {}
    exec(compile(ast.Module(body=_methods(path, raw, names), type_ignores=[]), path, 'exec'),
         {} if env is None else env, namespace)
    return namespace


def frozen_callbacks():
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    sources = {path: (ROOT / path).read_bytes() for path in PINNED}
    assert {path: hashlib.sha256(raw).hexdigest() for path, raw in sources.items()} == PINNED
    # The definitions module imports speakeasy, so read its literal constants instead of running it.
    constants = {node.targets[0].id: ast.literal_eval(node.value) for node in ast.parse(sources[WINDOWS]).body
                 if isinstance(node, ast.Assign) and len(node.targets) == 1
                 and isinstance(node.targets[0], ast.Name) and node.targets[0].id.startswith('ERROR_')
                 and isinstance(node.value, ast.Constant)}
    windefs = SimpleNamespace(ERROR_INVALID_PARAMETER=constants['ERROR_INVALID_PARAMETER'],
                              ERROR_FILE_NOT_FOUND=constants['ERROR_FILE_NOT_FOUND'],
                              ERROR_INVALID_HANDLE=constants['ERROR_INVALID_HANDLE'])
    callbacks = {'AddAtom', 'FindAtom', 'GetAtomName', 'DeleteAtom', 'add_local_atom', 'find_local_atom',
                 'get_local_atom', 'delete_local_atom', 'get_local_atom_name'}
    kernel = _namespace(SOURCE, raw, callbacks, dict(windefs=windefs))
    rows = {row['export']: row for row in inventory['entries']
            if row['module'] == 'kernel32' and row['source'] == SOURCE
            and row['export'] in {callback for _, callback, _ in EXPORTS.values()}}
    tree = ast.parse(raw)
    lines = {node.name: node.lineno for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    for export, (argc, callback, width) in EXPORTS.items():
        # The A and W exports share one width-dispatching callback, inventoried under its stem.
        row = rows[callback]
        assert row['argc'] == argc and row['character_width_dispatch'] == (width is not None), export
        assert row['line'] == lines[callback], (export, row['line'])
    api = _namespace(API, sources[API], {'read_mem_string', 'write_mem_string', 'get_char_width'})
    emu = _namespace(BINEMU, sources[BINEMU], {'read_mem_string', 'write_mem_string'})
    return kernel, api, emu


class FrozenMemory:
    """The sample image, as seen by the pinned callbacks."""

    def __init__(self, case, image):
        self.base = 0x140000000 if case['width'] == 8 else 0x400000
        self.memory = bytearray(image)
        self.last_error = POISON

    def _locate(self, address, size):
        rva = address - self.base
        if 0x2000 <= rva and rva + size <= 0x7000:
            return rva - 0xe00
        raise MemoryError(f'unmapped frozen access at {address:#x}')

    def mem_read(self, address, size):
        offset = self._locate(address, size)
        return bytes(self.memory[offset:offset + size])

    def mem_write(self, address, data):
        offset = self._locate(address, len(data))
        self.memory[offset:offset + len(data)] = data

    def set_last_error(self, error):
        self.last_error = error


def frozen_controls(fixtures):
    kernel, api, emu = frozen_callbacks()
    headers = templates(fixtures)
    results = []
    for name, case in cases():
        if case['fault']:
            continue
        image, calls = program(case, headers[case['width']])
        memory = FrozenMemory(case, image)
        machine = SimpleNamespace(mem_read=memory.mem_read, mem_write=memory.mem_write,
                                  set_last_error=memory.set_last_error)
        for helper, function in emu.items():
            setattr(machine, helper, function.__get__(machine))
        handler = SimpleNamespace(emu=machine, curr_local_atom=0xC000, local_atom_table={},
                                  mem_read=memory.mem_read, mem_write=memory.mem_write)
        for helper, function in {**api, **kernel}.items():
            setattr(handler, helper, function.__get__(handler))
        observed = []
        for call in calls:
            export = call['api'].split('.', 1)[1]
            _, callback, _ = EXPORTS[export]
            memory.last_error = POISON
            try:
                value = getattr(handler, callback)(machine, list(call['arguments']), {'func_name': export})
                error = None
            except Exception as exc:  # The pinned callbacks raise on several inputs.
                value, error = None, f'{type(exc).__name__}: {exc}'
            contents = []
            for address, raw in call['memory']:
                contents.append(memory.mem_read(address, len(bytes.fromhex(raw))).hex())
            result = None if value is None else int(value) & 0xFFFFFFFF
            matches = (error is None and result == call['result'] and memory.last_error == call['last_error']
                       and contents == [raw for _, raw in call['memory']])
            observed.append(dict(api=call['api'], result=result, last_error=memory.last_error, error=error,
                                 memory=contents, matches=matches))
        mine = [item for item in observed if item['api'] == f'kernel32.{case["export"]}']
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in mine)))
    return results


# Guest verification -------------------------------------------------------------------------------

def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, calls = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    helpers = {f'kernel32.{name}' for name in HELPERS}
    events = [event for event in execution['api_events'] if event['api'] not in helpers]
    assert len(events) == len(calls), (len(events), len(calls))
    for event, call in zip(events, calls, strict=True):
        assert event['api'] == call['api'] and event['arguments'] == call['arguments'], (event, call)
        if call.get('fault'):
            continue
        assert event['result'] == call['result'] and event['last_error'] == call['last_error'], (event, call)
        assert not event['pending'] and event['error'] is None, event
    if case['fault']:
        event = events[-1]
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        assert event['result'] is None and event['error'] == execution['error'], (event, execution['error'])
        # The name store faults on the null page, as it does natively.
        assert event['error'].startswith('API guest range0x0+') and 'lacks permission' in event['error'], event
        return dict(case=directory.name, error=event['error'])
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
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
        # A fault sample ends the run with an error, so only the others must exit cleanly.
        clean = completed.returncode == 0 or case['fault'] is not None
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
    parser.add_argument('--measure', action='store_true', help='Print the measured EXPECTED literal')
    parser.add_argument('--record-only', action='store_true')
    args = parser.parse_args()
    if args.native and args.measure:
        print(json.dumps(native_scripts(args.native.resolve())))
    elif args.native:
        print(json.dumps(native_controls(args.native.resolve()), indent=1))
    elif args.output is None:
        print(json.dumps(dict(frozen=frozen_controls(args.fixtures.resolve())), indent=1))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), record_only=args.record_only)
