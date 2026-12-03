"""Verify kernel32 TLS and FLS slots through submitted x86 and x64 guests."""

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
WINDEFS = '.venv/Lib/site-packages/speakeasy/winenv/defs/windows/windows.py'
WINDEFS_SHA256 = '16d7c463b868188f6dfee76293c6561555cbffeb60bb2570a500a902cd964131'
SPEAKEASY = '.venv/Lib/site-packages/speakeasy'
# Export -> argc. Every export is its own frozen callback in SOURCE.
EXPORTS = {
    'TlsAlloc': 0, 'TlsFree': 1, 'TlsGetValue': 1, 'TlsSetValue': 2,
    'FlsAlloc': 1, 'FlsFree': 1, 'FlsGetValue': 1, 'FlsGetValue2': 1, 'FlsSetValue': 2,
}
POINTER_RESULTS = {'TlsGetValue', 'FlsGetValue', 'FlsGetValue2'}
HELPERS = ('SetLastError', 'GetLastError', 'CreateThread', 'WaitForSingleObject', 'CloseHandle', 'CreateEventW',
           'SetEvent', 'GetCurrentThreadId')
NAMES = HELPERS + tuple(EXPORTS)
MAX_TLS, MAX_FLS = 1088, 4080
# Windows' own DLLs hold these TLS indices before the program runs.
HELD_TLS = {0, 16}
FLS_CHUNKS = (16, 32, 64, 128, 256, 512, 1024, 2048)
FAILED = 0xFFFFFFFF
# The native runner poisons the last error with this value instead.
NATIVE_POISON = 0x0BADF00D
# Guest layout: code offsets inside the 4 KiB routine and data RVAs.
WORKER, CALLBACK = 0x900, 0xF00
THREAD, MAIN_GO, WORKER_GO, MAIN_TID, COUNT = 0x3400, 0x3408, 0x3410, 0x3418, 0x3420
VALUES, LABELS, DATA = 0x3500, 0x3600, 0x3700


def wide(width):
    """A value that uses every byte of a pointer."""
    return 0x1122334455667788 if width == 8 else 0x55667788


# Scripts ------------------------------------------------------------------------------------------
# One script per export, the same on both architectures except for pointer-wide values (V). Each line
# is "<m|w> <step> [arguments]"; see native_slot_runner.c. The guests run the same steps.

SCRIPTS = {
    # Lowest free index; index 0 is held before the program runs. Allocation clears only the caller's
    # stale value. An index the worker allocated stays allocated after it exits.
    'TlsAlloc': '''
        m TlsSetValue 1 0x99
        m spawn
        w TlsSetValue 1 0xAA
        m TlsAlloc
        m TlsGetValue 1
        m TlsAlloc
        m TlsSetValue 2 V
        w TlsGetValue 1
        w TlsAlloc
        w exit
        m TlsGetValue 2
        m TlsFree 1
        m TlsAlloc
        m TlsAlloc
    ''',
    'TlsAlloc-exhaust': '''
        m TlsAlloc
        m tlsexhaust
        m TlsFree 1087
        m TlsAlloc
    ''',
    # Free clears the index in every thread; failures leave values alone.
    'TlsFree': '''
        m TlsAlloc
        m TlsSetValue 1 0x11
        m spawn
        w TlsSetValue 1 0x22
        w TlsSetValue 5 0x55
        m TlsFree 1
        m TlsGetValue 1
        m TlsFree 1
        m TlsFree 5
        m TlsFree 1088
        m TlsFree 0xFFFFFFFF
        w TlsGetValue 1
        w TlsGetValue 5
        w exit
        m TlsAlloc
    ''',
    'TlsGetValue': '''
        m TlsGetValue 1
        m TlsGetValue 63
        m TlsGetValue 64
        m TlsGetValue 1087
        m TlsGetValue 1088
        m TlsGetValue 0xFFFFFFFF
        m TlsAlloc
        m TlsSetValue 1 V
        m TlsGetValue 1
        m TlsSetValue 1000 0x3E8
        m TlsGetValue 1000
        m spawn
        w TlsGetValue 1
        w TlsGetValue 1000
        w TlsGetValue 1088
        w exit
        m TlsGetValue 1
    ''',
    'TlsSetValue': '''
        m TlsSetValue 2 0x22
        m TlsGetValue 2
        m TlsSetValue 1088 1
        m TlsSetValue 0xFFFFFFFF 1
        m TlsSetValue 64 V
        m TlsGetValue 64
        m TlsSetValue 2 0
        m TlsGetValue 2
        m spawn
        w TlsSetValue 2 0x33
        w TlsGetValue 2
        w exit
        m TlsGetValue 2
        m TlsGetValue 64
    ''',
    # Index 0 is never handed out; any callback pointer is accepted; allocation keeps values and does
    # not give the thread FLS storage.
    'FlsAlloc': '''
        m FlsSetValue 1 9
        m FlsAlloc cb
        m FlsGetValue 1
        m FlsAlloc 0
        m FlsAlloc data
        m FlsFree 2
        m FlsAlloc 0
        m spawn
        w FlsAlloc cb
        w FlsGetValue 1
        w exit
        m FlsFree 3
        m FlsFree 1
        m log
    ''',
    # Free runs the callback on the calling thread for every thread's non-null value, main first.
    'FlsFree': '''
        m FlsAlloc cb
        m FlsAlloc 0
        m FlsSetValue 1 0x11
        m FlsSetValue 2 0x22
        m spawn
        w FlsSetValue 1 0x33
        w FlsSetValue 2 0x44
        m FlsFree 1
        m log
        m FlsGetValue 1
        m FlsFree 2
        m log
        m FlsFree 1
        m FlsFree 0
        m FlsFree 4080
        m FlsFree 0xFFFFFFFF
        m FlsFree 5
        w FlsGetValue 1
        w FlsGetValue 2
        w exit
        m log
        m FlsAlloc cb
        m FlsSetValue 1 0
        m FlsFree 1
        m log
    ''',
    # No FLS storage until the thread's first successful set; then 1..4079 read.
    'FlsGetValue': '''
        m FlsAlloc cb
        m FlsGetValue 1
        m FlsGetValue 0
        m FlsSetValue 2 5
        m FlsGetValue 1
        m FlsGetValue 2
        m FlsGetValue 0
        m FlsGetValue 4079
        m FlsGetValue 4080
        m FlsGetValue 0xFFFFFFFF
        m FlsSetValue 1 V
        m spawn
        w FlsGetValue 1
        w FlsGetValue 4080
        w FlsSetValue 3 0
        w FlsGetValue 1
        w exit
        m FlsGetValue 1
        m log
        m FlsFree 1
        m log
    ''',
    'FlsGetValue2': '''
        m FlsAlloc cb
        m FlsGetValue2 1
        m FlsGetValue2 0
        m FlsSetValue 1 V
        m FlsGetValue2 1
        m FlsGetValue2 0
        m FlsGetValue2 4080
        m FlsGetValue2 0xFFFFFFFF
        m FlsGetValue2 7
        m spawn
        w FlsGetValue2 1
        w exit
        m FlsFree 1
        m log
    ''',
    # Failed sets create no storage. On thread exit the callbacks of allocated indices run on the
    # exiting thread for its non-null values.
    'FlsSetValue': '''
        m FlsSetValue 0 1
        m FlsSetValue 4080 1
        m FlsSetValue 0xFFFFFFFF 1
        m FlsGetValue 1
        m FlsAlloc cb
        m FlsAlloc cb
        m FlsAlloc 0
        m FlsSetValue 4079 V
        m FlsGetValue 4079
        m spawn
        w FlsSetValue 2 0x22
        w FlsSetValue 1 0x11
        w FlsSetValue 3 0x33
        w FlsSetValue 5 0x55
        w exit
        m log
        m FlsSetValue 1 0
        m FlsFree 1
        m log
        m FlsFree 2
        m log
    ''',
}


def steps(name, width):
    parsed = []
    for line in SCRIPTS[name].strip().splitlines():
        thread, step, *arguments = line.split()
        parsed.append((thread, step, [wide(width) if item == 'V' else item if item in ('cb', 'data')
                                      else int(item, 0) for item in arguments]))
    return parsed


def native_script(name, width):
    return ''.join(' '.join([thread, step, *(str(item) for item in arguments)]) + '\n'
                   for thread, step, arguments in steps(name, width))


# Exhaustion takes over 1,000 calls; a submitted run records at most 512 API events and the evidence
# requires every event, so only the native runners run this script. The unit tests cover the model.
NATIVE_ONLY = {'TlsAlloc-exhaust'}


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for name in [name for name in SCRIPTS if name not in NATIVE_ONLY]:
            export = name.split('-')[0]
            yield f'{architecture}-{name}', dict(module='kernel32', export=export, script=name,
                                                 architecture=architecture, width=width)


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


# Reference model -------------------------------------------------------------------------------------

class Model:
    """The installed kernel32 rules, as measured. Results carry POISON for an untouched last error."""

    def __init__(self, width):
        self.mask = (1 << (8 * width)) - 1
        self.tls = set(HELD_TLS)
        self.fls = {0: None}
        self.tls_values = {'m': {}, 'w': {}}
        self.fls_values = {}
        self.log = []

    def call(self, thread, api, arguments, callback):
        index = arguments[0] & 0xFFFFFFFF if arguments else None
        if api == 'TlsAlloc':
            free = [index for index in range(MAX_TLS) if index not in self.tls]
            if not free:
                return FAILED, 8
            self.tls.add(free[0])
            self.tls_values[thread].pop(free[0], None)
            return free[0], POISON
        if api == 'TlsFree':
            if index not in self.tls:
                return 0, 87
            self.tls.remove(index)
            for values in self.tls_values.values():
                values.pop(index, None)
            return 1, POISON
        if api == 'TlsGetValue':
            return (self.tls_values[thread].get(index, 0), 0) if index < MAX_TLS else (0, 87)
        if api == 'TlsSetValue':
            if index >= MAX_TLS:
                return 0, 87
            self.tls_values[thread][index] = arguments[1] & self.mask
            return 1, POISON
        if api == 'FlsAlloc':
            start = 0
            for size in FLS_CHUNKS:
                used = sum(start + offset in self.fls for offset in range(size))
                for offset in [*range(used, size), *range(used)]:
                    if start + offset not in self.fls:
                        self.fls[start + offset] = callback
                        return start + offset, POISON
                start += size
            return FAILED, 8
        if api == 'FlsFree':
            if index not in self.fls or index == 0:
                return 0, 87
            for owner in ('m', 'w'):
                value = self.fls_values.get(owner, {}).pop(index, 0)
                if value and self.fls[index]:
                    self.log.append((value, int(thread == 'm')))
            del self.fls[index]
            return 1, POISON
        in_range = 1 <= index < MAX_FLS
        if api == 'FlsGetValue':
            if thread not in self.fls_values or not in_range:
                return 0, 87
            return self.fls_values[thread].get(index, 0), 0
        if api == 'FlsGetValue2':
            return (self.fls_values[thread].get(index, 0) if thread in self.fls_values and in_range else 0), POISON
        assert api == 'FlsSetValue', api
        if not in_range:
            return 0, 87
        self.fls_values.setdefault(thread, {})[index] = arguments[1] & self.mask
        return 1, POISON

    def exit_worker(self):
        values = self.fls_values.pop('w', {})
        for index in sorted(self.fls.keys() - {0}):
            value = values.get(index, 0)
            if value and self.fls[index]:
                self.log.append((value, 0))
        self.tls_values['w'] = {}


def expected(name, width, *, callback_address, data_address):
    """Each step's expected output and every slot call as the guest should report it."""
    model = Model(width)
    mask = (1 << (8 * width)) - 1
    outputs, calls = [], []
    for thread, step, arguments in steps(name, width):
        if step == 'spawn':
            continue
        if step == 'exit':
            model.exit_worker()
            continue
        if step == 'log':
            outputs.append([list(entry) for entry in model.log])
            model.log = []
            continue
        if step == 'tlsexhaust':
            last = 0
            while True:
                result, error = model.call(thread, 'TlsAlloc', [], None)
                calls.append(dict(api='kernel32.TlsAlloc', arguments=[], result=result, last_error=error,
                                  thread=thread))
                if result == FAILED:
                    break
                last = result
            outputs.append([last, error])
            continue
        values = [callback_address if item == 'cb' else data_address if item == 'data' else item
                  for item in arguments]
        callback = values[0] if step == 'FlsAlloc' else None
        result, error = model.call(thread, step, values, callback)
        outputs.append([result, error])
        calls.append(dict(api=f'kernel32.{step}', arguments=[value & mask for value in values], result=result,
                          last_error=error, thread=thread))
    return outputs, calls


# Guest program ---------------------------------------------------------------------------------------

class Builder:
    def __init__(self, case, header):
        self.width = case['width']
        self.x64 = self.width == 8
        self.p = Probe(dict(case, export=NAMES[-1]), header, helpers=NAMES[:-1])
        assert self.p.slots == list(range(len(NAMES)))
        self.base = self.p.base
        self.steps = steps(case['script'], self.width)
        # Count emitted helper calls; each runs once, except the callback's, counted in program().
        self.helper_calls = 0
        emit = self.p.call

        def call(index, arguments, **options):
            if NAMES[index] in HELPERS:
                self.helper_calls += 1
            emit(index, arguments, **options)
        self.p.call = call

    def address(self, rva):
        return self.base + rva

    def index(self, name):
        return NAMES.index(name)

    def nonzero(self):
        self.p.code += bytes.fromhex('4885c07501cc' if self.x64 else '85c07501cc')

    def load(self, rva):
        self.p.code += (b'\x48\xa1' if self.x64 else b'\xa1') + packed(self.address(rva), self.width)

    def argument(self, item):
        if item == 'cb':
            return self.address(0x1000 + CALLBACK)
        if item == 'data':
            return self.address(DATA)
        return item

    def api(self, step, arguments, result, error):
        self.p.call(self.index('SetLastError'), [POISON])
        self.p.call(self.index(step), [self.argument(item) for item in arguments])
        self.p.expect(result, pointer=step in POINTER_RESULTS)
        self.p.call(self.index('GetLastError'), [])
        self.p.expect(error)

    def main_wait(self, position):
        rest = [thread for thread, _, _ in self.steps[position:]]
        segment = rest[:rest.index('m')] if 'm' in rest else rest
        assert segment, position
        exits = self.steps[position + len(segment) - 1][1] == 'exit'
        self.p.call(self.index('WaitForSingleObject'), [(self.address(THREAD if exits else MAIN_GO),), FAILED])
        self.p.expect(0)
        if exits:
            self.p.call(self.index('CloseHandle'), [(self.address(THREAD),)])
            self.p.expect(1)

    def log(self, entries):
        self.load(COUNT)
        self.p.expect(len(entries))
        for position, (value, main) in enumerate(entries):
            self.load(VALUES + position * self.width)
            self.p.expect(value, pointer=True)
            self.load(LABELS + position * self.width)
            self.p.expect(main)
        self.p.code += b'\x31\xc0'
        self.p.save(self.address(COUNT))

    def routine(self, me, outputs):
        """Emit this thread's steps in script order, giving the turn away where the other thread's begin."""
        position = 0
        output = iter(outputs)
        previous = None
        if me == 'w':
            # The worker starts at the first step after "spawn"; the main thread waits for it there.
            position = next(index for index, (_, step, _) in enumerate(self.steps) if step == 'spawn') + 1
            for _, step, _ in self.steps[:position]:
                if step not in ('spawn', 'exit'):
                    next(output)
        while position < len(self.steps):
            thread, step, arguments = self.steps[position]
            if thread != me:
                skipped = position
                while position < len(self.steps) and self.steps[position][0] != me:
                    position += 1
                for other_thread, other_step, _ in self.steps[skipped:position]:
                    assert other_thread != me
                    if other_step not in ('spawn', 'exit'):
                        next(output)
                if position == len(self.steps):
                    break
                if me == 'm' and previous != 'spawn':
                    self.p.call(self.index('SetEvent'), [(self.address(WORKER_GO),)])
                    self.p.expect(1)
                    self.main_wait(skipped)
                elif me == 'w':
                    self.p.call(self.index('SetEvent'), [(self.address(MAIN_GO),)])
                    self.p.expect(1)
                    self.p.call(self.index('WaitForSingleObject'), [(self.address(WORKER_GO),), FAILED])
                    self.p.expect(0)
                previous = None
                continue
            position += 1
            previous = step
            if step == 'exit':
                return
            if step == 'spawn':
                self.p.call(self.index('CreateThread'), [0, 0, self.address(0x1000 + WORKER), 0, 0, 0])
                self.nonzero()
                self.p.save(self.address(THREAD))
                self.main_wait(position)
                continue
            if step == 'log':
                self.log(next(output))
            else:
                assert step != 'tlsexhaust', 'Exhaustion runs only natively'
                result, error = next(output)
                self.api(step, arguments, result, error)

    def callback(self):
        main_tid, count, labels, values = (self.address(rva) for rva in (MAIN_TID, COUNT, LABELS, VALUES))
        if self.x64:
            self.p.code += bytes.fromhex('4883ec28') + bytes.fromhex('48894c2430')
            self.p.call(self.index('GetCurrentThreadId'), [])
            self.p.code += b'\x49\xbb' + packed(main_tid, 8) + bytes.fromhex('413b03') + bytes.fromhex('0f94c00fb6c0')
            self.p.code += b'\x49\xb9' + packed(count, 8) + bytes.fromhex('4d8b11')
            self.p.code += b'\x49\xbb' + packed(labels, 8) + bytes.fromhex('4b8904d3')
            self.p.code += bytes.fromhex('488b442430')
            self.p.code += b'\x49\xbb' + packed(values, 8) + bytes.fromhex('4b8904d3')
            self.p.code += bytes.fromhex('49ffc24d89114883c428c3')
        else:
            self.p.call(self.index('GetCurrentThreadId'), [])
            self.p.code += b'\x3b\x05' + packed(main_tid, 4) + bytes.fromhex('0f94c00fb6c0')
            self.p.code += b'\x8b\x0d' + packed(count, 4)
            self.p.code += b'\x89\x04\x8d' + packed(labels, 4)
            self.p.code += bytes.fromhex('8b442404')
            self.p.code += b'\x89\x04\x8d' + packed(values, 4)
            self.p.code += b'\x41\x89\x0d' + packed(count, 4) + bytes.fromhex('c20400')

    def pad(self, offset):
        assert len(self.p.code) <= offset, (hex(len(self.p.code)), hex(offset))
        self.p.code += b'\xcc' * (offset - len(self.p.code))

    def build(self, outputs):
        self.p.call(self.index('GetCurrentThreadId'), [])
        self.p.save(self.address(MAIN_TID))
        spawns = any(step == 'spawn' for _, step, _ in self.steps)
        if spawns:
            for rva in (MAIN_GO, WORKER_GO):
                self.p.call(self.index('CreateEventW'), [0, 0, 0, 0])
                self.nonzero()
                self.p.save(self.address(rva))
        self.routine('m', outputs)
        self.p.code += b'\xb8\x01\0\0\0' + (bytes.fromhex('4883c478c3') if self.x64 else b'\xc3')
        if spawns:
            self.pad(WORKER)
            if self.x64:
                self.p.code += bytes.fromhex('4883ec78')
            self.routine('w', outputs)
            self.p.code += b'\x31\xc0' + (bytes.fromhex('4883c478c3') if self.x64 else bytes.fromhex('c20400'))
        self.pad(CALLBACK)
        self.callback()
        self.p.write(DATA, b'\xc3' * 4)
        return self.p.finish()


def program(case, header, *, totals=False):
    b = Builder(case, header)
    outputs, calls = expected(case['script'], case['width'], callback_address=b.address(0x1000 + CALLBACK),
                              data_address=b.address(DATA))
    image = b.build(outputs)
    # The callback's GetCurrentThreadId runs once per callback invocation rather than once.
    invocations = sum(len(item) for item in outputs if not item or isinstance(item[0], list))
    return (image, calls, b.helper_calls - 1 + invocations) if totals else (image, calls)


# Frozen reference ------------------------------------------------------------------------------------

def frozen_callbacks():
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    windefs_raw = (ROOT / WINDEFS).read_bytes()
    assert hashlib.sha256(windefs_raw).hexdigest() == WINDEFS_SHA256
    nodes = {node.name: node for node in ast.walk(ast.parse(raw))
             if isinstance(node, ast.FunctionDef) and node.name in EXPORTS}
    assert nodes.keys() == EXPORTS.keys()
    for export, argc in EXPORTS.items():
        row, = [row for row in inventory['entries'] if row['module'] == 'kernel32' and row['export'] == export]
        assert row['source'] == SOURCE and row['argc'] == argc, row
        assert nodes[export].lineno == row['line'], (export, nodes[export].lineno, row['line'])
    for node in nodes.values():
        node.decorator_list.clear()
        for argument in node.args.args:
            argument.annotation = None
    # FlsGetValue2 calls emu.get_fls_value, which no speakeasy class defines, so it always takes its
    # exception path.
    assert not any('def get_fls_value' in path.read_text(encoding='utf-8', errors='replace')
                   for path in (ROOT / SPEAKEASY).rglob('*.py'))
    constants = {}
    for node in ast.parse(windefs_raw).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id in (
                'ERROR_SUCCESS', 'ERROR_INVALID_PARAMETER'):
            constants[node.targets[0].id] = ast.literal_eval(node.value)
    assert constants == dict(ERROR_SUCCESS=0, ERROR_INVALID_PARAMETER=87)
    hooks = {}
    exec(compile(ast.Module(body=list(nodes.values()), type_ignores=[]), SOURCE, 'exec'),
         dict(windefs=SimpleNamespace(**constants)), hooks)
    return hooks


def frozen_controls(fixtures):
    """Replay every slot call against the pinned per-thread speakeasy hooks."""
    hooks = frozen_callbacks()
    headers = templates(fixtures)
    results = []
    for name, case in cases():
        _, calls = program(case, headers[case['width']])
        threads = dict(m=SimpleNamespace(tls=[], fls=[]), w=SimpleNamespace(tls=[], fls=[]))
        emu = SimpleNamespace(last_error=POISON, current=None)
        emu.get_current_thread = lambda: emu.current
        emu.set_last_error = lambda value: setattr(emu, 'last_error', value)
        observed = []
        for call in calls:
            api = call['api'].split('.', 1)[1]
            emu.current = threads[call['thread']]
            emu.last_error = POISON
            value = hooks[api](None, emu, list(call['arguments']))
            result = int(value) & 0xFFFFFFFFFFFFFFFF
            matches = result == call['result'] and emu.last_error == call['last_error']
            observed.append(dict(api=api, result=result, last_error=emu.last_error, matches=matches))
        own = [item for item in observed if item['api'] == case['export']]
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in own)))
    return results


# Native reference ------------------------------------------------------------------------------------

def native_controls(probes):
    """Both runners must print, for every script, exactly the reference model's outputs."""
    report = {}
    for executable, width in (('runner-x86.exe', 4), ('runner-amd64.exe', 8)):
        lines = 0
        for name in SCRIPTS:
            completed = subprocess.run([str(probes / executable)], input=native_script(name, width),
                                       capture_output=True, text=True, check=True, timeout=60)
            answers = [json.loads(line) for line in completed.stdout.splitlines()]
            outputs, _ = expected(name, width, callback_address=1, data_address=2)

            def native(value):
                if isinstance(value, list) and len(value) == 2 and not isinstance(value[0], list):
                    return [value[0], NATIVE_POISON if value[1] == POISON else value[1]]
                return value
            want = [native(item) if not (item and isinstance(item[0], list)) else item for item in outputs]
            assert answers == want, (executable, name, answers, want)
            lines += len(answers)
        report[executable] = dict(scripts=len(SCRIPTS), outputs=lines)
    return report


# Guest verification ----------------------------------------------------------------------------------

def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, calls, helper_calls = program(case, header, totals=True)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    assert execution['api_calls'] == helper_calls + len(calls), (execution['api_calls'], helper_calls, len(calls))
    slots = {f'kernel32.{name}' for name in EXPORTS}
    events = [event for event in execution['api_events'] if event['api'] in slots]
    threads = {}
    for event in events:
        assert not event['pending'] and event['error'] is None, event
        threads.setdefault(event['thread_id'], []).append(event)
    expected_calls = {}
    for call in calls:
        expected_calls.setdefault(call['thread'], []).append(call)
    assert 1 in threads or 'm' not in expected_calls, threads.keys()
    assert len(threads) == len(expected_calls), (threads.keys(), expected_calls.keys())
    for thread, observed in threads.items():
        label = 'm' if thread == 1 else 'w'
        for event, call in zip(observed, expected_calls[label], strict=True):
            assert event['api'] == call['api'], (event, call)
            assert event['arguments'] == call['arguments'], (event, call)
            assert event['result'] == call['result'] and event['last_error'] == call['last_error'], (event, call)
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
    parser.add_argument('--native', type=Path, help='Directory holding runner-x86.exe and runner-amd64.exe')
    parser.add_argument('--record-only', action='store_true')
    args = parser.parse_args()
    if args.native:
        print(json.dumps(native_controls(args.native.resolve()), indent=1))
    elif args.output is None:
        print(json.dumps(dict(frozen=frozen_controls(args.fixtures.resolve())), indent=1))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), record_only=args.record_only)
