"""Verify COM/OLE apartment transitions on two real emulated guest threads."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import dynamic_call
from native_pe_semantic_strlen import load
from native_pe_semantic_thread_ui_language import HELPERS, make_thread, return_from_guest, thread_body
from native_pe_semantic_user_memory_voids import void_call
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/ole32.py'
INIT, INIT_EX, UNINIT = 'CoInitialize', 'CoInitializeEx', 'CoUninitialize'
OLE, OLE_UNINIT = 'OleInitialize', 'OleUninitialize'
TARGETS = (INIT, INIT_EX, UNINIT, OLE)
S_OK, S_FALSE = 0, 1
INVALID, CHANGED = 0x80070057, 0x80010106


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for export in TARGETS:
            yield f'{architecture}-{export}', dict(module='ole32', export=export, architecture=architecture,
                                                   width=pointer_width)


def program(case, header):
    p = Probe(case, header, helpers=HELPERS)
    selected = case['export']
    targets = {}
    library, handle, status = (p.base + offset for offset in (0x3400, 0x34a0, 0x34b0))
    p.call(2, [p.blob(b'ole32.dll\0')])
    p.save(library)
    def resolve(index, export):
        slot = p.base + 0x3410 + index * 16
        p.call(3, [(library,), p.blob(export.encode('ascii') + b'\0')])
        p.save(slot)
        targets[export] = slot

    for index, export in enumerate(TARGETS):
        if export != selected:
            resolve(index, export)

    def emit(sequence, *, thread_id=1):
        events = []
        for export, args, expected in sequence:
            p.call(0, [POISON])
            if export == selected:
                if expected is None:
                    void_call(p, len(HELPERS), args)
                else:
                    p.call(len(HELPERS), args)
                events.append(dict(arguments=args, result=expected, thread_id=thread_id))
            else:
                dynamic_call(p, targets[export], args)
            if expected is not None:
                p.expect(expected)
            p.call(1, [])
            p.expect(POISON)
        return events

    before = emit((
        (UNINIT, [], None),
        (INIT_EX, [1, 0], INVALID),
        (INIT_EX, [0, 1], INVALID),
        (INIT, [1], INVALID),
        (OLE, [1], INVALID),
        (INIT_EX, [0, 0], S_OK),
        (INIT_EX, [0, 4], S_FALSE),
        (INIT, [0], CHANGED),
        (OLE, [0], CHANGED),
    ))
    resolve(len(TARGETS), OLE_UNINIT)
    make_thread(p, handle, status)
    after = emit((
        (INIT_EX, [0, 2], CHANGED),
        (UNINIT, [], None),
        (INIT_EX, [0, 2], CHANGED),
        (UNINIT, [], None),
        (INIT, [0], S_OK),
        (UNINIT, [], None),
    ))
    return_from_guest(p, 1)
    thread_body(p)
    child = emit((
        (INIT, [0], S_OK),
        (OLE, [0], S_OK),
        (OLE, [0], S_FALSE),
        (INIT_EX, [0, 0], CHANGED),
        (UNINIT, [], None),
        (OLE_UNINIT, [], None),
        (INIT_EX, [0, 0], CHANGED),
        (OLE_UNINIT, [], None),
        (INIT_EX, [0, 0], S_OK),
        (UNINIT, [], None),
    ), thread_id=2)
    return_from_guest(p, 17, thread=True)
    return p.finish(), [*before, *child, *after]


def frozen_controls(fixtures):
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(INVENTORY.read_bytes())['sources'][SOURCE]
    callbacks = functions(SOURCE, raw, set(TARGETS), {'windefs': SimpleNamespace(S_OK=0)})
    headers = templates(fixtures)
    for label, case in cases():
        _, vectors = program(case, headers[case['width']])
        callback = callbacks[case['export']]
        legacy = [callback(None, None, vector['arguments'].copy()) for vector in vectors]
        assert all(result == (None if case['export'] == UNINIT else S_OK) for result in legacy)
        assert (legacy == [vector['result'] for vector in vectors]) == (case['export'] == UNINIT)
        yield dict(case=label, statuses=legacy)


def verify_case(directory, case, header, receipt, *, negative=False):
    sample = directory / 'sample.exe'
    image, vectors = program(case, header)
    assert sample.read_bytes() == image
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    if negative:
        assert execution['guest_entry_return'] != 1
        events = [event for event in execution['api_events'] if event['api'] == f'ole32.{INIT_EX}']
        assert len(events) == 1 and events[0]['arguments'] == [1, 0] and events[0]['result'] == 0
        return
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    # Dynamic support functions also appear. The exact target never uses that route.
    events = [event for event in execution['api_events'] if event['api'] == f"ole32.{case['export']}"]
    for event, vector in zip(events, vectors, strict=True):
        assert all(event[field] == vector[field] for field in ('arguments', 'result', 'thread_id'))
        assert event['last_error'] == POISON and not event['pending'] and event['error'] is None
    return dict(case=directory.name, events=events)


def run(output, fixtures, bundle, *, negative=False):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for label, case in cases():
        directory = output / label
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--max-instructions', str(BUDGET),
            '--timeout-us', str(TIMEOUT_US)], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        if not negative:
            assert completed.returncode == 0, (label, completed.stderr)
        verify_case(directory, case, header, receipt, negative=negative)
        print(f'{label} ' + ('caught the old apartment behavior' if negative else 'verified'), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--negative', action='store_true')
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(list(frozen_controls(args.fixtures.resolve())), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), negative=args.negative)
