"""Verify kernel32 lstrcpyA/W, lstrcpynA/W and lstrcatA/W through submitted x86 and x64 guests."""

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
WRAPPER = 'src/emumee/virtualprocess.py'
# The frozen callbacks and the wrapper reach these helpers; pin them as the command-line controls do.
PINNED = {
    '.venv/Lib/site-packages/speakeasy/winenv/api/api.py':
        '20e27073f1601f44421c57fcfa56c8858716c440dc802359c2a65ea4e67076df',
    '.venv/Lib/site-packages/speakeasy/binemu.py':
        '82839652a20f204a7c5a602f17374748e10136ab2c6cc1fe84bc2288565fbb89',
    'src/emumee/artifacts.py':
        'e8c0ab7ff5f018bd60255268a0266a0173287e5f984370226b50ca4670660351',
}
API, BINEMU, ARTIFACTS = PINNED
# Export -> (frozen callback, argc)
EXPORTS = {
    'lstrcpyA': ('lstrcpy', 2), 'lstrcpyW': ('lstrcpy', 2),
    'lstrcpynA': ('lstrcpyn', 3), 'lstrcpynW': ('lstrcpyn', 3),
    'lstrcatA': ('lstrcat', 2), 'lstrcatW': ('lstrcat', 2),
}
HELPERS = ('VirtualAlloc', 'VirtualProtect', 'WriteProcessMemory', 'SetLastError', 'GetLastError')
ARENA = 0x26000000
PAGE = 0x1000
WINDOW = 96
HIGH = 0x3400
CC = 0xCC
PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE = 1, 2, 4
LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
LONG = '0123456789abcdefghijklmnopqrstuvwxyzABCD'
CHUNK = 7

# Destination kinds: null; rw (page 0 + 0x100, unterminated 'X'); prefix (rw holding "pq"); ro (the
# read-only page); edge (4 units before the no-access page); edgeprefix (edge holding "pq"); at<k> (k units
# before the no-access page, holding "pq"). Source kinds: null; empty; short ("abc"); long (40 units); edge
# (6 units running into the no-access page); self (the destination); len<k> (k letters). Measured on the
# installed x86 and x64 kernel32 (native.json); the reference below matches every vector on both.
COPY = [('rw', 'short', 0), ('rw', 'empty', 0), ('rw', 'long', 0), ('prefix', 'short', 0),
        ('null', 'short', 0), ('rw', 'null', 0), ('null', 'null', 0), ('ro', 'short', 0), ('ro', 'empty', 0),
        ('edge', 'short', 0), ('edge', 'long', 0), ('edge', 'empty', 0), ('rw', 'edge', 0), ('at6', 'len3', 0),
        ('at5', 'len7', 0), ('at4', 'len0', 0), ('at1', 'len0', 0), ('at2', 'len9', 0), ('rw', 'self', 0),
        ('prefix', 'self', 0), ('ro', 'null', 0)]
COPYN = [('rw', 'short', 0), ('rw', 'null', 0), ('null', 'short', 0), ('null', 'null', 3), ('rw', 'null', 1),
         ('rw', 'short', 1), ('rw', 'short', 2), ('rw', 'short', 3), ('rw', 'short', 4), ('rw', 'short', 5),
         ('rw', 'long', -1), ('rw', 'long', -5), ('rw', 'long', 0x7FFFFFFF), ('rw', 'long', 10),
         ('rw', 'edge', 5), ('rw', 'edge', 6), ('rw', 'edge', 7), ('rw', 'edge', -1), ('edge', 'long', 4),
         ('edge', 'long', 5), ('ro', 'short', 1), ('ro', 'short', 0), ('prefix', 'self', 3),
         ('at3', 'len5', 100), ('at3', 'len1', 3), ('at2', 'len9', 2), ('rw', 'empty', -0x80000000)]
CAT = [('prefix', 'short', 0), ('prefix', 'empty', 0), ('prefix', 'long', 0), ('rw', 'short', 0),
       ('null', 'short', 0), ('prefix', 'null', 0), ('prefix', 'edge', 0), ('prefix', 'self', 0),
       ('ro', 'short', 0), ('ro', 'empty', 0), ('ro', 'long', 0), ('edgeprefix', 'short', 0),
       ('edgeprefix', 'empty', 0), ('edgeprefix', 'long', 0), ('at7', 'len20', 0), ('at5', 'len6', 0),
       ('at6', 'len5', 0), ('at9', 'len6', 0), ('at10', 'len5', 0), ('at12', 'len9', 0), ('at3', 'len0', 0),
       ('at4', 'len1', 0), ('rw', 'self', 0), ('edge', 'short', 0), ('null', 'null', 0), ('ro', 'null', 0),
       ('at8', 'len2', 0), ('at11', 'len3', 0)]
VECTORS = {'lstrcpy': COPY, 'lstrcpyn': COPYN, 'lstrcat': CAT}


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for export, (callback, _) in EXPORTS.items():
            vectors = VECTORS[callback]
            for index, start in enumerate(range(0, len(vectors), CHUNK)):
                yield f'{architecture}-{export}-{index}', dict(
                    module='kernel32', export=export, architecture=architecture, width=width,
                    vectors=vectors[start:start + CHUNK])


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


# Layout --------------------------------------------------------------------------------------------

def units(text, step, terminate=True):
    return b''.join(ord(char).to_bytes(step, 'little') for char in text + ('\0' if terminate else ''))


def layout(dst_kind, src_kind, step):
    """The destination, source and the text each needs, as absolute arena addresses."""
    texts = []
    if dst_kind.startswith('at'):
        dst = ARENA + PAGE - int(dst_kind[2:]) * step
    else:
        dst = {'null': 0, 'rw': ARENA + 0x100, 'prefix': ARENA + 0x100, 'ro': ARENA + 2 * PAGE,
               'edge': ARENA + PAGE - 4 * step, 'edgeprefix': ARENA + PAGE - 4 * step}[dst_kind]
    if dst_kind in ('prefix', 'edgeprefix') or dst_kind.startswith('at'):
        texts.append((dst, units('pq', step)))
    source = ARENA + 3 * PAGE
    if src_kind == 'null':
        src = 0
    elif src_kind == 'self':
        src = dst
    elif src_kind == 'edge':
        src = ARENA + PAGE - 6 * step
        texts.append((src, units('uvwxyz', step, False)))
    else:
        text = {'empty': '', 'short': 'abc', 'long': LONG}.get(src_kind)
        if text is None:
            text = LETTERS[:int(src_kind[3:])]
        src = source
        texts.append((src, units(text, step)))
    return dst, src, texts


def guest_texts(texts):
    """The guest keeps page 1 inaccessible, so it writes only the part of each text before that page. The
    native probe wrote the rest before protecting the page; nothing can read or write it afterwards."""
    clipped = []
    for address, raw in texts:
        if address < ARENA + PAGE:
            raw = raw[:ARENA + PAGE - address]
        clipped.append((address, raw))
    return clipped


def window(dst_kind, dst, step):
    """The checked destination window and how much of it the guest can read."""
    if dst_kind.startswith('edge'):
        start = ARENA + PAGE - 8 * step
    elif dst_kind.startswith('at'):
        start = ARENA + PAGE - WINDOW
    else:
        start = dst or ARENA + 0x100
    readable = min(WINDOW, ARENA + PAGE - start) if start < ARENA + PAGE else WINDOW
    return start, readable


# Reference -----------------------------------------------------------------------------------------

class Fault(Exception):
    pass


class Arena:
    """Page 0 RW, page 1 no access, page 2 read-only and page 3 RW, every byte 'X'."""

    PERMISSIONS = ('rw', 'none', 'ro', 'rw')

    def __init__(self, step):
        self.step = step
        self.data = bytearray(b'X' * 4 * PAGE)

    def offset(self, address, write):
        if not ARENA <= address < ARENA + 4 * PAGE:
            raise Fault
        offset = address - ARENA
        permission = self.PERMISSIONS[offset // PAGE]
        if permission == 'none' or (write and permission != 'rw'):
            raise Fault
        return offset

    def read(self, address, size=None):
        size = size or self.step
        offsets = [self.offset(address + index, False) for index in range(size)]
        return int.from_bytes(bytes(self.data[offset] for offset in offsets), 'little')

    def write(self, address, value, size=None):
        size = size or self.step
        offsets = [self.offset(address + index, True) for index in range(size)]
        for index, offset in enumerate(offsets):
            self.data[offset] = (value >> (8 * index)) & 0xFF


def reference_copy(arena, dst, src):
    step, index = arena.step, 0
    while True:
        unit = arena.read(src + index * step)
        arena.write(dst + index * step, unit)
        if unit == 0:
            return dst
        index += 1


def reference_copyn(arena, dst, src, count):
    step, count, index = arena.step, count & 0xFFFFFFFF, 0
    if count == 0:
        return dst
    while count:
        unit = arena.read(src + index * step)
        if unit == 0:
            break
        arena.write(dst + index * step, unit)
        index += 1
        count -= 1
    if count == 0:
        index -= 1
    arena.write(dst + index * step, 0)
    return dst


def reference_cat(arena, dst, src, x86):
    step, length = arena.step, 0
    while arena.read(dst + length * step):
        length += 1
    if not x86:
        reference_copy(arena, dst + length * step, src)
        return dst
    count = 0
    while arena.read(src + count * step):
        count += 1
    total, start, offset = (count + 1) * step, dst + length * step, 0
    while offset < total:
        size = 4 if total - offset >= 4 else 1
        arena.write(start + offset, arena.read(src + offset, size), size)
        offset += size
    return dst


def reference(export, vector, x86):
    """The result (null or the destination) and the arena after one call, from fresh contents."""
    dst_kind, src_kind, count = vector
    step = 2 if export.endswith('W') else 1
    arena = Arena(step)
    dst, src, texts = layout(dst_kind, src_kind, step)
    for address, raw in texts:
        arena.data[address - ARENA:address - ARENA + len(raw)] = raw
    callback = EXPORTS[export][0]
    try:
        if callback == 'lstrcpy':
            result = reference_copy(arena, dst, src)
        elif callback == 'lstrcpyn':
            result = reference_copyn(arena, dst, src, count)
        else:
            result = reference_cat(arena, dst, src, x86)
    except Fault:
        result = 0
    return result, bytes(arena.data)


# Guest -----------------------------------------------------------------------------------------------

class Builder:
    def __init__(self, case, header):
        self.case = case
        self.width = case['width']
        self.x64 = self.width == 8
        self.step = 2 if case['export'].endswith('W') else 1
        self.p = Probe(case, header, helpers=HELPERS)
        self.target = len(HELPERS)
        self.mask = (1 << (8 * self.width)) - 1
        self.high = HIGH
        self.placed = {}
        self.calls = []

    def place(self, raw):
        """Place guest data high in the image, 16-byte aligned and 0xCC padded; reuse equal blobs."""
        if raw in self.placed:
            return self.placed[raw]
        size = (len(raw) + 15) & ~15
        address = self.p.base + self.high
        self.p.write(self.high, raw.ljust(size, bytes([CC])))
        self.high += size
        assert self.high <= 0x7000, hex(self.high)
        self.placed[raw] = address
        return address

    def helper(self, name, arguments, result=None, pointer=False):
        self.p.call(HELPERS.index(name), arguments)
        if result is not None:
            self.p.expect(result, pointer=pointer)

    def fill(self, address, raw):
        self.helper('WriteProcessMemory', [-1, address, self.place(raw), len(raw), 0], 1)

    def compare(self, address, expected):
        """repe cmpsb over the guest bytes at address against an expected blob."""
        source = self.place(expected)
        if self.x64:
            self.p.code += b'\x48\xbe' + packed(address, 8) + b'\x48\xbf' + packed(source, 8)
        else:
            self.p.code += b'\xbe' + packed(address, 4) + b'\xbf' + packed(source, 4)
        self.p.code += b'\xb9' + packed(len(expected), 4) + bytes.fromhex('f3a67401cc')

    def prologue(self):
        filler = b'X' * PAGE
        self.helper('VirtualAlloc', [ARENA, 4 * PAGE, 0x3000, PAGE_READWRITE], ARENA, pointer=True)
        for page in range(4):
            self.fill(ARENA + page * PAGE, filler)
        old = self.place(bytes(16))
        self.helper('VirtualProtect', [ARENA + PAGE, PAGE, PAGE_NOACCESS, old], 1)
        self.helper('VirtualProtect', [ARENA + 2 * PAGE, PAGE, PAGE_READONLY, old], 1)

    def vector(self, vector):
        dst_kind, src_kind, count = vector
        export = self.case['export']
        filler = b'X' * PAGE
        # Pages 0 and 3 start every vector as 'X'; pages 1 and 2 never change.
        self.fill(ARENA, filler)
        self.fill(ARENA + 3 * PAGE, filler)
        dst, src, texts = layout(dst_kind, src_kind, self.step)
        for address, raw in guest_texts(texts):
            self.fill(address, raw)
        self.helper('SetLastError', [POISON])
        arguments = [dst, src] + ([count & 0xFFFFFFFF] if EXPORTS[export][1] == 3 else [])
        result, memory = reference(export, vector, not self.x64)
        self.p.call(self.target, arguments)
        self.p.expect(result, pointer=True)
        self.helper('GetLastError', [], POISON)
        start, readable = window(dst_kind, dst, self.step)
        self.compare(start, memory[start - ARENA:start - ARENA + readable])
        self.calls.append(dict(arguments=[value & self.mask for value in arguments], result=result,
                               vector=list(vector), window=memory[start - ARENA:start - ARENA + WINDOW].hex()))


def program(case, header):
    b = Builder(case, header)
    b.prologue()
    for vector in case['vectors']:
        b.vector(vector)
    return b.p.finish(), b.calls


# Frozen reference ----------------------------------------------------------------------------------

def _methods(path, raw, names):
    nodes = [node for node in ast.walk(ast.parse(raw)) if isinstance(node, ast.FunctionDef) and node.name in names]
    assert sorted(node.name for node in nodes) == sorted(names), (path, [node.name for node in nodes])
    for node in nodes:
        node.decorator_list.clear()
        for argument in node.args.args + node.args.kwonlyargs:
            argument.annotation = None
        node.returns = None
    return nodes


def _constant(raw, name):
    value, = [ast.literal_eval(node.value) if not isinstance(node.value, ast.BinOp) else eval(  # noqa: S307
        compile(ast.Expression(node.value), name, 'eval'), {})
        for node in ast.parse(raw).body if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    return value


def frozen_callbacks():
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    wrapper = (ROOT / WRAPPER).read_bytes()
    assert hashlib.sha256(wrapper).hexdigest() == inventory['sources'][WRAPPER]
    sources = {path: (ROOT / path).read_bytes() for path in PINNED}
    assert {path: hashlib.sha256(sources[path]).hexdigest() for path in PINNED} == PINNED
    names = {callback for callback, _ in EXPORTS.values()}
    nodes = {node.name: node for node in _methods(SOURCE, raw, names)}
    for callback in names:
        argc = next(argc for name, argc in EXPORTS.values() if name == callback)
        row, = [row for row in inventory['entries'] if row['module'] == 'kernel32' and row['export'] == callback]
        assert row['source'] == SOURCE and row['argc'] == argc and row['character_width_dispatch'], row
        assert nodes[callback].lineno == row['line'], (callback, nodes[callback].lineno, row['line'])
    for export, (_, argc) in EXPORTS.items():
        row, = [row for row in inventory['entries'] if row['module'] == 'kernel32' and row['export'] == export]
        assert row['source'] == WRAPPER and row['argc'] == argc, row
    hooks = {}
    exec(compile(ast.Module(body=list(nodes.values()), type_ignores=[]), SOURCE, 'exec'), {}, hooks)
    wrapper_globals = dict(MAX_GUEST_STRING_CHARS=_constant(wrapper, 'MAX_GUEST_STRING_CHARS'),
                           MAX_ARTIFACT=_constant(sources[ARTIFACTS], 'MAX_ARTIFACT'))
    guard = {}
    exec(compile(ast.Module(body=_methods(WRAPPER, wrapper, {
        '_string_memory_api', '_released_range', '_owner_conflict', '_halt_guest_after_isolation_denial'}),
        type_ignores=[]), WRAPPER, 'exec'), wrapper_globals, guard)
    api = {}
    exec(compile(ast.Module(body=_methods(API, sources[API], {
        'read_mem_string', 'write_mem_string', 'get_char_width', 'mem_write'}), type_ignores=[]), API, 'exec'),
        dict(ApiEmuError=RuntimeError), api)
    emu = {}
    exec(compile(ast.Module(body=_methods(BINEMU, sources[BINEMU], {'read_mem_string', 'write_mem_string'}),
                            type_ignores=[]), BINEMU, 'exec'), {}, emu)
    return hooks, guard, api, emu


class FrozenArena:
    """The guest arena as the frozen emulator sees it: mapped pages, protections ignored."""

    def __init__(self, step):
        self.data = bytearray(b'X' * 4 * PAGE)

    def _offset(self, address, size):
        if not (ARENA <= address and address + size <= ARENA + 4 * PAGE):
            raise MemoryError(f'unmapped frozen access at {address:#x}')
        return address - ARENA

    def mem_read(self, address, size):
        offset = self._offset(address, size)
        return bytes(self.data[offset:offset + size])

    def mem_write(self, address, data):
        offset = self._offset(address, len(data))
        self.data[offset:offset + len(data)] = data

    def get_address_map(self, address):
        if ARENA <= address < ARENA + 4 * PAGE:
            return SimpleNamespace(base=ARENA, size=4 * PAGE, shared=False, process=None)
        return None


def frozen_call(callbacks, export, vector):
    """One wrapped frozen call: ('halt', reason) or ('return', value, arena bytes) or ('error', text)."""
    hooks, guard, api, emu_methods = callbacks
    dst_kind, src_kind, count = vector
    step = 2 if export.endswith('W') else 1
    arena = FrozenArena(step)
    dst, src, texts = layout(dst_kind, src_kind, step)
    for address, raw in guest_texts(texts):
        arena.mem_write(address, raw)
    stopped = []
    machine = SimpleNamespace(mem_read=arena.mem_read, mem_write=arena.mem_write,
                              get_address_map=arena.get_address_map, get_current_process=lambda: None,
                              curr_run=SimpleNamespace(error=None), get_error_info=lambda text, pc: text,
                              get_pc=lambda: 0, stop=lambda: stopped.append(True), child_processes=[])
    for name, function in emu_methods.items():
        setattr(machine, name, function.__get__(machine))
    handler = SimpleNamespace(emu=machine)
    for name, function in api.items():
        setattr(handler, name, function.__get__(handler))
    process = SimpleNamespace(events=[], _released_extents={}, isolation_denied=False,
                              _owner_conflict=guard['_owner_conflict'])
    for name in ('_released_range', '_halt_guest_after_isolation_denial', '_string_memory_api'):
        setattr(process, name, guard[name].__get__(process))
    callback, argc = EXPORTS[export]
    params = [dst, src] + ([count if count < 0x80000000 else count - (1 << 32)] if argc == 3 else [])
    original = lambda values: hooks[callback](handler, machine, values, {'func_name': export})  # noqa: E731
    try:
        value = process._string_memory_api(machine, f'kernel32.{export}', original, list(params))
    except Exception as exc:  # The frozen emulator surfaces callback exceptions as run errors.
        return ('error', f'{type(exc).__name__}: {exc}')
    if stopped:
        return ('halt', machine.curr_run.error)
    return ('return', value, bytes(arena.data))


def frozen_controls(fixtures=None):
    callbacks = frozen_callbacks()
    results = []
    for name, case in cases():
        observed = []
        for vector in case['vectors']:
            outcome = frozen_call(callbacks, case['export'], tuple(vector))
            result, memory = reference(case['export'], tuple(vector), case['architecture'] == 'x86')
            dst, _, _ = layout(vector[0], vector[1], 2 if case['export'].endswith('W') else 1)
            start, readable = window(vector[0], dst, 2 if case['export'].endswith('W') else 1)
            span = slice(start - ARENA, start - ARENA + readable)
            matches = outcome[0] == 'return' and outcome[1] == result and outcome[2][span] == memory[span]
            observed.append(dict(vector=list(vector), outcome=outcome[0],
                                 detail=outcome[1] if outcome[0] != 'return' else outcome[1],
                                 matches=matches))
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in observed)))
    return results


# Native reference ----------------------------------------------------------------------------------

def native_controls(probes):
    """Both probes answer every control vector as the reference does (window included)."""
    results = {}
    for executable, x86 in (('probe-x86.exe', True), ('probe-amd64.exe', False)):
        lines, expected = [], []
        for export, (callback, _) in EXPORTS.items():
            for vector in VECTORS[callback]:
                dst_kind, src_kind, count = vector
                lines.append(f'{export} {dst_kind} {src_kind} {count if count < 0x80000000 else count - (1 << 32)}')
                step = 2 if export.endswith('W') else 1
                result, memory = reference(export, vector, x86)
                dst, _, _ = layout(dst_kind, src_kind, step)
                # The probe's windows: edge kinds 8 units before the no-access page, at<k> one window
                # before it, otherwise the destination (or page 0 + 0x100 for a null destination).
                start, _ = window(dst_kind, dst, step)
                expected.append(dict(result=None if result == 0 else result - dst,
                                     window=memory[start - ARENA:start - ARENA + WINDOW].hex()))
        completed = subprocess.run([str(probes / executable)], input='\n'.join(lines) + '\n',
                                   capture_output=True, text=True, check=True, timeout=600)
        answers = [json.loads(line) for line in completed.stdout.splitlines()]
        assert len(answers) == len(lines), executable
        for line, answer, want in zip(lines, answers, expected, strict=True):
            assert answer['error'] == 0x0BADF00D, (executable, line, answer)
            assert (answer['result'], answer['window']) == (want['result'], want['window']), (executable, line,
                                                                                               answer, want)
        results[executable] = dict(vectors=len(lines))
    return results


# Guest verification -------------------------------------------------------------------------------

def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, calls = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    helpers = {f'kernel32.{name}' for name in HELPERS}
    events = [event for event in execution['api_events'] if event['api'] not in helpers]
    target = f'kernel32.{case["export"]}'
    for event, call in zip(events, calls, strict=True):
        assert event['api'] == target, event
        assert event['arguments'] == call['arguments'], (event, call)
        assert event['result'] == call['result'] and event['last_error'] == POISON, (event, call)
        assert not event['pending'] and event['error'] is None, event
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
        assert completed.returncode == 0, (name, completed.returncode, completed.stderr)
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
