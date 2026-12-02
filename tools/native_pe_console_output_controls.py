"""Check the frozen console output, mode, code-page and screen APIs."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from types import MethodType, SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, Guest, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


SOURCE = 'src/emumee/console_output.py'
BINDINGS = {
    'GetConsoleCP': ('_get_code_page', 0), 'GetConsoleOutputCP': ('_get_code_page', 0),
    'GetConsoleMode': ('_get_console_mode', 2), 'SetConsoleMode': ('_set_console_mode', 2),
    'GetConsoleScreenBufferInfo': ('_screen_buffer_info', 2),
    'WriteConsoleA': ('_write_console', 5), 'WriteConsoleW': ('_write_console', 5),
}
MODULES = ('kernel32', 'api-ms-win-core-console-l1-1-0', 'api-ms-win-core-console-l2-1-0', 'kernelbase')
STANDARD = (0xf001, 0xf002, 0xf003)
FILL = b'\xa5' * 32
SCREEN = struct.pack('<11h', 80, 25, 0, 0, 7, 0, 0, 79, 24, 80, 25)


def cases():
    for width, architecture in ((4, 'x86'), (8, 'x64')):
        for module in MODULES:
            for export in BINDINGS:
                if module == 'kernelbase' and not export.startswith('WriteConsole'):
                    continue
                yield f'{architecture}-{module}-{export}', dict(
                    width=width, architecture=architecture, module=module, export=export)


def program(case, header):
    export = case['export']
    helpers = ('SetLastError', 'GetLastError', 'GetStdHandle')
    if export == 'GetConsoleMode':
        helpers += ('SetConsoleMode',)
    elif export == 'SetConsoleMode':
        helpers += ('GetConsoleMode',)
    probe = Probe(case, header, helpers=helpers)
    target = len(helpers)
    for position, handle in enumerate(STANDARD):
        probe.call(2, [0xfffffff6 - position])
        probe.expect(handle, pointer=True)
    controls = []

    def check(api, args, result, error, buffer=0, contents=b'', *, slot=target):
        probe.call(0, [POISON])
        probe.call(slot, args)
        probe.expect(result)
        probe.call(1, [])
        probe.expect(error)
        if buffer:
            contents = (contents + FILL)[:len(FILL)]
            for offset in range(0, len(contents), 4):
                read_dword(probe, buffer + offset, int.from_bytes(contents[offset:offset+4], 'little'))
        controls.append(dict(api=api, arguments=args, result=result, last_error=error,
                             buffer=buffer, bytes=contents.hex(), target=slot == target))

    def mode(handle, value, *, slot=target):
        destination = probe.blob(FILL)
        check('GetConsoleMode', [handle, destination], 1, 0, destination,
              struct.pack('<I', value), slot=slot)

    stdin, stdout, stderr = STANDARD
    streams = {'stdout': '', 'stderr': ''}
    final_modes = [0xf7, 3]
    if export in ('GetConsoleCP', 'GetConsoleOutputCP'):
        check(export, [], 437, POISON)
    elif export == 'GetConsoleMode':
        for handle, value in ((stdin, 0xf7), (stdout, 3), (stderr, 3)):
            mode(handle, value)
        check('SetConsoleMode', [stderr, 7], 1, 0, slot=3)
        final_modes[1] = 7
        mode(stdout, 7)
        destination = probe.blob(FILL)
        check(export, [0, destination], 0, 6, destination)
        check(export, [stdout, 0], 0, 998)
    elif export == 'SetConsoleMode':
        check(export, [stdin, 4], 0, 87)
        mode(stdin, 0xf7, slot=3)
        check(export, [stdin, 6], 1, 0)
        final_modes[0] = 6
        mode(stdin, 6, slot=3)
        check(export, [stderr, 5], 1, 0)
        final_modes[1] = 5
        mode(stdout, 5, slot=3)
        check(export, [0, 3], 0, 6)
    elif export == 'GetConsoleScreenBufferInfo':
        for handle in (stdout, stderr):
            destination = probe.blob(FILL)
            check(export, [handle, destination], 1, 0, destination, SCREEN)
        destination = probe.blob(FILL)
        check(export, [stdin, destination], 0, 6, destination)
        check(export, [stdout, 0], 0, 87)
    else:
        wide = export.endswith('W')
        text = 'ß🙂' if wide else 'é─'
        data = text.encode('utf-16le' if wide else 'cp437')
        count = len(data) // (2 if wide else 1)
        source = probe.blob(data)
        destination = probe.blob(FILL)
        check(export, [stdout, source, count, destination, 0], 1, 0, destination, struct.pack('<I', count))
        check(export, [stderr, source, count, 0, 0], 1, 0)
        streams = dict(stdout=text, stderr=text)
        empty = probe.blob(FILL)
        check(export, [stdout, 0, 0, empty, 0], 1, 0, empty, struct.pack('<I', 0))
        for args, error in (
            ([stdin, source, count, 0, 0], 6),
            ([stdout, source, count, 0, 1], 87),
            ([stdout, 0, count, 0, 0], 87),
            ([stdout, 1, count, 0, 0], 998),
            ([stdout, source, count, 1, 0], 998),
            ([stdout, source, 1048577, 0, 0], 8),
        ):
            check(export, args, 0, error)
    return probe.finish(), controls, streams, final_modes


def frozen_controls(fixtures):
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == load(INVENTORY)['sources'][SOURCE]
    names = {hook for hook, _ in BINDINGS.values()}
    names.update(('__init__', '_console_kind', '_stream', 'append_text', 'report'))
    callbacks = functions(SOURCE, raw, names, {
        'struct': struct, 'MAX_CONSOLE_CHARS': 128 * 1024, 'MAX_CONSOLE_WRITE_BYTES': 1024 * 1024,
    })
    headers = templates(fixtures)
    handles = {0xfffffff6 - index: handle for index, handle in enumerate(STANDARD)}
    for name, case in cases():
        sample, controls, streams, final_modes = program(case, headers[case['width']])
        guest = Guest(case, sample)
        process = SimpleNamespace(get_std_handle=handles.__getitem__)
        guest.get_current_process = lambda: process
        guest.set_last_error = lambda error: setattr(guest, 'last_error', error)

        def accessible(emu, address, length):
            try:
                emu.mem_read(address, length)
            except MemoryError:
                emu.set_last_error(998)
                return False
            return True

        model = SimpleNamespace()
        for key, function in callbacks.items():
            setattr(model, key, MethodType(function, model))
        model.__init__()
        model.read_guard = model.write_guard = accessible
        captured = []
        for control in controls:
            export = control['api']
            callback = getattr(model, BINDINGS[export][0])
            guest.last_error = POISON
            module = case['module'] if control['target'] else 'kernel32'
            result = callback(guest, f'{module}.{export}', None, list(control['arguments']))
            assert (result, guest.last_error) == (control['result'], control['last_error']), (name, control)
            memory = guest.mem_read(control['buffer'], len(FILL)).hex() if control['buffer'] else ''
            assert memory == control['bytes']
            captured.append(dict(result=result, last_error=guest.last_error, bytes=memory))
        assert [model._input_mode, model._output_mode] == final_modes
        report = model.report()
        assert {key: report[key] for key in streams} == streams
        yield dict(case=name, observations=captured, report=report, modes=final_modes)


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image, vectors, streams, final_modes = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return'
    assert execution['guest_entry_return'] == 1 and execution['error'] is None
    assert not execution['artifacts'] and execution['network']['calls'] == 0
    names = {f"{case['module'] if vector['target'] else 'kernel32'}.{vector['api']}" for vector in vectors}
    events = [event for event in execution['api_events'] if event['api'] in names]
    for event, vector in zip(events, vectors, strict=True):
        module = case['module'] if vector['target'] else 'kernel32'
        assert event['api'] == f"{module}.{vector['api']}"
        assert all(event[key] == vector[key] for key in ('arguments', 'result', 'last_error'))
        assert not event['pending'] and event['error'] is None
    state = execution['console_session']
    assert [state['input_mode'], state['output_mode']] == final_modes and state['code_page'] == 437
    report = execution['console']
    assert {key: report[key] for key in streams} == streams
    assert not report['stdout_truncated'] and not report['stderr_truncated']
    assert load(directory / 'stdout') == load(directory / 'run/manifest.json')
    wide = case['export'].endswith('W')
    payload = streams['stdout'].encode('utf-16le' if wide else 'cp437')
    assert base64.b64decode(report['raw_base64'], validate=True) == payload * 2
    assert report['raw_bytes'] == len(payload) * 2
    assert report['omitted_events'] == report['omitted_raw_bytes'] == 0
    writes = report['write_events']
    if payload:
        assert len(writes) == 2
        for index, event in enumerate(writes):
            assert event['descriptor'] == index + 1 and event['raw_offset'] == index * len(payload)
            assert event['bytes'] == event['retained_bytes'] == len(payload)
            assert event['sha256'] == hashlib.sha256(payload).hexdigest()
            assert event['kind'] == ('write_console_w' if wide else 'write_console_a')
            assert event['encoding'] == ('utf16_le_lossy' if wide else 'cp437') and event['mode'] == 3
    else:
        assert not writes
    return dict(case=directory.name, events=events, report=report, modes=final_modes)


def run(output, fixtures, bundle):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        directory = output / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample), '--output',
            str(directory / 'run'), '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120)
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
        print(json.dumps(list(frozen_controls(args.fixtures)), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve())
