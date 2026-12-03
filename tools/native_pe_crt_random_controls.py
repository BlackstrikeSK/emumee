"""Verify msvcrt rand, srand and abs and ntdll RtlGetLastWin32Error through submitted x86 and x64 guests."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe, packed


MSVCRT = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/msvcrt.py'
NTDLL = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/ntdll.py'
# Export -> (module, argc, convention, frozen source)
EXPORTS = {
    'rand': ('msvcrt', 0, 'cdecl', MSVCRT),
    'srand': ('msvcrt', 1, 'cdecl', MSVCRT),
    'abs': ('msvcrt', 1, 'cdecl', MSVCRT),
    'RtlGetLastWin32Error': ('ntdll', 0, 'stdcall', NTDLL),
}
SUITES = {'rand': ('default', 'thread'), 'srand': ('seeds', 'thread'), 'abs': ('values',),
          'RtlGetLastWin32Error': ('values',)}
KERNEL32 = ('SetLastError', 'GetLastError', 'CreateThread', 'WaitForSingleObject', 'CloseHandle')
# Bits above the typed 32-bit arguments; Windows ignores them on x64.
UPPER = 0x517293B400000000
THREAD_OFFSET = 0x800

# Measured on the installed x86 and x64 msvcrt and ntdll (identical); see native.json. None of the
# CRT functions touches the last error. Each thread starts its generator from seed 1.
DEFAULT = [41, 18467, 6334, 26500, 19169]
SEEDS = [(0, [38, 7719, 21238]), (0xFFFFFFFF, [35, 29739, 3374]), (12345, [7584, 19164, 25795])]
THREAD_SEED = (7, [61, 17422, 15215])
# After the thread ran, the main thread continues its own seed-12345 sequence.
MAIN_AFTER_THREAD = [22125, 5828, 23405]
ABS = [(0, 0), (1, 1), (-1, 1), (5, 5), (-5, 5), (0x7FFFFFFF, 0x7FFFFFFF), (-0x80000000, -0x80000000),
       (-0x7FFFFFFF, 0x7FFFFFFF), (-123456789, 123456789)]
ERRORS = [0, 5, POISON, 0xFFFFFFFF]
# The native probes poison the last error with this value instead.
NATIVE_POISON = 0x0BADF00D


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for export, (module, *_rest) in EXPORTS.items():
            for suite in SUITES[export]:
                yield f'{architecture}-{export}-{suite}', dict(
                    module=module, export=export, suite=suite, architecture=architecture, width=width)


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


class MultiProbe(Probe):
    """A Probe whose second import group holds several exports of one module."""

    def __init__(self, case, template, *, helpers, module, names):
        super().__init__(dict(case, module='kernel32', export=helpers[-1]), template, helpers=helpers[:-1])
        assert self.slots == list(range(len(helpers)))
        slot = len(helpers) + 1  # The kernel32 null thunk.
        module_rva = 0x2900 + 0x80
        descriptor = struct.pack('<IIIII', 0x2180 + slot * self.width, 0, 0, module_rva, 0x2080 + slot * self.width)
        self.write(0x2000 + 20, descriptor)
        self.write(module_rva, module.encode('ascii') + b'\0')
        for name in names:
            name_rva = 0x2300 + 48 * slot
            for thunk in (0x2080, 0x2180):
                self.write(thunk + slot * self.width, packed(name_rva, self.width))
            self.write(name_rva, b'\0\0' + name.encode('ascii') + b'\0')
            self.slots.append(slot)
            slot += 1


class Builder:
    def __init__(self, case, header):
        self.case = case
        self.width = case['width']
        self.x64 = self.width == 8
        module = EXPORTS[case['export']][0]
        self.names = ['rand', 'srand', 'abs'] if module == 'msvcrt' else ['RtlGetLastWin32Error']
        self.p = MultiProbe(case, header, helpers=KERNEL32, module=module + '.dll', names=self.names)
        self.mask = (1 << (8 * self.width)) - 1
        self.calls = []

    def index(self, name):
        return KERNEL32.index(name) if name in KERNEL32 else len(KERNEL32) + self.names.index(name)

    def typed(self, value):
        value &= 0xFFFFFFFF
        return value | UPPER if self.x64 else value

    def crt(self, name, arguments, result=None, thread='main'):
        """One CRT call with the last error poisoned first and checked unchanged afterwards."""
        self.p.call(0, [POISON])
        self.p.call(self.index(name), arguments, cdecl=True)
        if result is not None:
            self.p.expect(result & 0xFFFFFFFF)
        self.p.call(1, [])
        self.p.expect(POISON)
        self.calls.append(dict(api=f'msvcrt.{name}', arguments=[value & self.mask for value in arguments],
                               result=None if result is None else result & 0xFFFFFFFF, last_error=POISON,
                               thread=thread))

    def sequence(self, values, thread='main'):
        for value in values:
            self.crt('rand', [], value, thread)

    def epilogue(self, ret):
        self.p.code += bytes.fromhex('4883c478c3' if self.x64 else ('c2' + struct.pack('<H', ret).hex()))

    def with_thread(self, body):
        """Run body on a new thread at THREAD_OFFSET and wait for it; the main code continues after."""
        handle = self.p.base + 0x3400
        start = self.p.base + 0x1000 + THREAD_OFFSET
        self.p.call(self.index('CreateThread'), [0, 0, start, 0, 0, 0])
        self.p.code += bytes.fromhex('4885c07501cc' if self.x64 else '85c07501cc')
        self.p.save(handle)
        self.calls.append(dict(api='kernel32.CreateThread', thread='main'))
        self.p.call(self.index('WaitForSingleObject'), [(handle,), 0xFFFFFFFF])
        self.p.expect(0)
        self.calls.append(dict(api='kernel32.WaitForSingleObject', thread='main'))
        return body, handle

    def finish(self, thread_body=None, handle=None):
        if thread_body is not None:
            self.p.call(self.index('CloseHandle'), [(handle,)])
            self.p.expect(1)
        # The main routine returns 1 to its caller.
        self.p.code += b'\xb8\x01\0\0\0'
        self.epilogue(0) if self.x64 else self.p.code.extend(b'\xc3')
        if thread_body is not None:
            assert len(self.p.code) <= THREAD_OFFSET, len(self.p.code)
            self.p.code += b'\xcc' * (THREAD_OFFSET - len(self.p.code))
            if self.x64:
                self.p.code += bytes.fromhex('4883ec78')
            thread_body()
            self.p.code += b'\x31\xc0'  # xor eax, eax
            self.epilogue(4)
        # Probe.finish appends an unreachable epilogue after the last routine.
        return self.p.finish()


def program(case, header):
    b = Builder(case, header)
    export, suite = case['export'], case['suite']
    thread_body = handle = None
    if export == 'rand' and suite == 'default':
        b.sequence(DEFAULT)
    elif export == 'rand':
        # The main thread advances its own generator; a new thread still starts from seed 1.
        b.sequence(DEFAULT[:2])
        thread_body, handle = b.with_thread(lambda: b.sequence(DEFAULT, 'worker'))
        b.sequence(DEFAULT[2:])
    elif export == 'srand' and suite == 'seeds':
        for seed, values in SEEDS:
            b.crt('srand', [b.typed(seed)])
            b.sequence(values)
    elif export == 'srand':
        seed, values = SEEDS[-1]
        b.crt('srand', [b.typed(seed)])
        b.sequence(values)

        def worker():
            b.crt('srand', [b.typed(THREAD_SEED[0])], thread='worker')
            b.sequence(THREAD_SEED[1], 'worker')
        thread_body, handle = b.with_thread(worker)
        b.sequence(MAIN_AFTER_THREAD)
    elif export == 'abs':
        for value, result in ABS:
            b.crt('abs', [b.typed(value)], result)
    else:
        for error in ERRORS:
            b.p.call(0, [error])
            b.p.call(b.index('RtlGetLastWin32Error'), [])
            b.p.expect(error)
            b.p.call(1, [])
            b.p.expect(error)
            b.calls.append(dict(api='ntdll.RtlGetLastWin32Error', arguments=[], result=error, last_error=error,
                                thread='main'))
    return b.finish(thread_body, handle), b.calls


# Frozen reference ---------------------------------------------------------------------------------

def frozen_callbacks():
    inventory = json.loads(INVENTORY.read_bytes())
    sources = {}
    for path in (MSVCRT, NTDLL):
        raw = (ROOT / path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == inventory['sources'][path]
        sources[path] = raw
    for export, (module, argc, _, path) in EXPORTS.items():
        row, = [row for row in inventory['entries'] if row['module'] == module and row['export'] == export]
        assert row['source'] == path and row['argc'] == argc, row
    text = sources[MSVCRT].decode('utf-8')
    assert '\nRAND_BASE = 0\n' in text and 'self.rand_int = RAND_BASE' in text
    crt = functions(MSVCRT, sources[MSVCRT], {'rand', 'srand', 'abs'})
    # The hooks are methods, so `abs(x)` inside the hook names the builtin, not the hook itself.
    crt['abs'].__globals__.pop('abs')
    ntdll = functions(NTDLL, sources[NTDLL], {'RtlGetLastWin32Error'})
    return crt, ntdll


def frozen_controls(fixtures):
    """Replay every call against the pinned callbacks with one shared handler, as the frozen runtime does."""
    crt, ntdll = frozen_callbacks()
    headers = templates(fixtures)
    results = []
    for name, case in cases():
        _, calls = program(case, headers[case['width']])
        handler = SimpleNamespace(rand_int=0)
        emu = SimpleNamespace(last_error=POISON)
        emu.get_last_error = lambda: emu.last_error
        observed = []
        for call in calls:
            api = call['api'].split('.', 1)[1]
            if api not in EXPORTS:
                continue
            emu.last_error = call['last_error'] if api == 'RtlGetLastWin32Error' else POISON
            arguments = list(call['arguments'])
            if api in ('srand', 'abs') and case['width'] == 4:
                arguments = [arguments[0] & 0xFFFFFFFF]
            function = ntdll[api] if api == 'RtlGetLastWin32Error' else crt[api]
            value = function(handler, emu, arguments)
            result = None if value is None else int(value) & 0xFFFFFFFF
            matches = (call['result'] is None or result == call['result']) and emu.last_error == call['last_error']
            observed.append(dict(api=api, result=result, matches=matches))
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in observed)))
    return results


# Native reference ---------------------------------------------------------------------------------

def native_controls(probes):
    """Both probes must print the same measurements, and those must equal the control tables."""
    answers = []
    for executable in ('probe-x86.exe', 'probe-amd64.exe'):
        completed = subprocess.run([str(probes / executable)], capture_output=True, text=True, check=True,
                                   timeout=60)
        answers.append(json.loads(completed.stdout))
    assert answers[0] == answers[1]
    measured = answers[0]

    def values(label):
        assert all(error == NATIVE_POISON for _, error in measured[label]), label
        return [value for value, _ in measured[label]]

    assert values('initial') == DEFAULT and values('fresh_thread') == DEFAULT
    assert [values('seed0'), values('seedmax'), values('seed12345')] == [values for _, values in SEEDS]
    assert values('thread_after_srand7') == THREAD_SEED[1]
    assert values('main_after_thread') == MAIN_AFTER_THREAD
    assert measured['srand_error'] == measured['thread_srand_error'] == NATIVE_POISON
    assert [(value, result) for value, result, error in measured['abs']] == ABS
    assert all(error == NATIVE_POISON for *_, error in measured['abs'])
    native_errors = [NATIVE_POISON if error == POISON else error for error in ERRORS]
    assert measured['rtl'] == [[error, error, error] for error in native_errors]
    return dict(x86=measured, x64=answers[1])


# Guest verification -------------------------------------------------------------------------------

def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, calls = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    helpers = {f'kernel32.{name}' for name in KERNEL32}
    events = [event for event in execution['api_events'] if event['api'] not in helpers]
    lifecycle = [event for event in execution['api_events']
                 if event['api'] in ('kernel32.CreateThread', 'kernel32.WaitForSingleObject')]
    # The worker runs while the main thread waits; compare each thread's calls in its own order.
    threads = {}
    for event in events:
        assert not event['pending'] and event['error'] is None, event
        threads.setdefault(event['thread_id'], []).append(event)
    expected = {}
    for call in calls:
        if 'arguments' in call:
            expected.setdefault(call['thread'], []).append(call)
    worker = 'worker' in expected
    assert [event['api'] for event in lifecycle] == (
        ['kernel32.CreateThread', 'kernel32.WaitForSingleObject'] if worker else []), lifecycle
    if worker:
        assert lifecycle[0]['thread_id'] == 1 and lifecycle[0]['result'], lifecycle
    assert 1 in threads and len(threads) == 1 + worker, threads
    labels = {thread: 'main' if thread == 1 else 'worker' for thread in threads}
    for thread, label in labels.items():
        for event, call in zip(threads[thread], expected[label], strict=True):
            assert event['api'] == call['api'], (event, call)
            assert event['arguments'] == call['arguments'], (event, call)
            assert event['last_error'] == call['last_error'], (event, call)
            if call['result'] is not None:
                assert event['result'] == call['result'], (event, call)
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
