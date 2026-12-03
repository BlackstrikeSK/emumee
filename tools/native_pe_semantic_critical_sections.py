"""Verify kernel32 critical-section initialization, ownership and deletion through submitted guests."""
import argparse
import ast
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe, packed
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

PROFILE = 'emumee.native-semantic.critical-sections.v1'
OUTPUT = 'semantic-critical-sections'
REVIEW = ROOT / 'docs/native-pe/critical-section-contracts.md'
SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
WINDEFS = '.venv/Lib/site-packages/speakeasy/winenv/defs/windows/windows.py'
WINDEFS_SHA256 = '16d7c463b868188f6dfee76293c6561555cbffeb60bb2570a500a902cd964131'
COUNT = 12
CONTROLS = 12
EXPORTS = {
    'InitializeCriticalSection': 1, 'InitializeCriticalSectionAndSpinCount': 2,
    'InitializeCriticalSectionEx': 3, 'EnterCriticalSection': 1, 'LeaveCriticalSection': 1,
    'DeleteCriticalSection': 1,
}
VOID = {'InitializeCriticalSection', 'EnterCriticalSection', 'LeaveCriticalSection', 'DeleteCriticalSection'}
HELPERS = ('SetLastError', 'GetLastError', 'GetCurrentThreadId')
DEFAULT_SPIN = 0x020007D0
FILL = 0xA5
TID = 0x3400
SECTIONS = 0x3500  # One 0x40-byte section per slot, prefilled with 0xA5.
CHANGES = {
    'InitializeCriticalSection': 'Write DebugInfo -1, LockCount -1, zero recursion, owner and semaphore, and '
                                 'SpinCount 0x020007D0, leaving the last error untouched; an unowned section '
                                 'may be initialized again.',
    'InitializeCriticalSectionAndSpinCount': 'Initialize the same words with SpinCount taken from the low 24 '
                                             'bits of the count, or 0x020007D0 when they are zero, and return '
                                             'TRUE with the last error untouched.',
    'InitializeCriticalSectionEx': 'Fail with ERROR_INVALID_PARAMETER and no write for a count above 24 bits, '
                                   'reserved flags or both debug-info flags; otherwise store the count (or '
                                   '0x020007D0 for zero or dynamic spin) with the no-debug-info and '
                                   'resource-type flags, with the last error untouched.',
    'EnterCriticalSection': 'Take ownership with LockCount -2, the owner thread ID and a recursion count that '
                            'grows on reentry, with the last error untouched.',
    'LeaveCriticalSection': 'Decrement the recursion count and, at zero, clear the owner and restore '
                            'LockCount -1, with the last error untouched.',
    'DeleteCriticalSection': 'Zero every word of the unowned section, with the last error untouched.',
}


# Reference model --------------------------------------------------------------------------------------

def initialize(kind, spin=0, flags=0):
    """Return the SpinCount word, or None when InitializeCriticalSectionEx fails with ERROR_INVALID_PARAMETER."""
    count = spin & 0xFFFFFF
    base = count or DEFAULT_SPIN
    if kind == 'InitializeCriticalSection':
        return DEFAULT_SPIN
    if kind == 'InitializeCriticalSectionAndSpinCount':
        return base
    if spin & 0xFF000000 or flags & 0xE0000000 or flags & 0x11000000 == 0x11000000:
        return None
    if flags & 0x02000000:
        base = DEFAULT_SPIN
    return base | (flags & 0x09000000)


def words(state, width):
    """The section's words (DebugInfo, LockCount, RecursionCount, OwningThread, LockSemaphore, SpinCount)."""
    if state is None:
        return None
    if state == 'deleted':
        return (0, 0, 0, 0, 0, 0)
    pointer = (1 << (8 * width)) - 1
    owned = state['recursion'] > 0
    return (pointer, 0xFFFFFFFE if owned else 0xFFFFFFFF, state['recursion'], 'tid' if owned else 0, 0,
            state['spin'])


def filled(width):
    pointer = int('A5' * width, 16)
    return (pointer, 0xA5A5A5A5, 0xA5A5A5A5, pointer, pointer, pointer)


# Scripts ----------------------------------------------------------------------------------------------
# Each step calls one export on a section slot; every call is followed by checks of the result, the
# last error and all six words of the section.

def scripts():
    ex_inputs = [(0, 0), (4000, 0), (0, 0x01000000), (4000, 0x01000000), (4000, 0x02000000),
                 (0, 0x08000000), (4000, 0x08000000), (4000, 0x00800001), (0x01000000, 0), (0x80000FA0, 0),
                 (4000, 0x20000000), (4000, 0x80000000), (4000, 0x11000000)]
    return {
        'InitializeCriticalSection': [
            ('InitializeCriticalSection', 0, ()), ('InitializeCriticalSection', 0, ()),
            ('EnterCriticalSection', 0, ()), ('LeaveCriticalSection', 0, ()),
            ('InitializeCriticalSection', 0, ()), ('DeleteCriticalSection', 0, ()),
            ('InitializeCriticalSection', 0, ()),
        ],
        'InitializeCriticalSectionAndSpinCount': [
            ('InitializeCriticalSectionAndSpinCount', slot, (spin,))
            for slot, spin in enumerate((0, 1, 4000, 0xFFFFFF, 0x1000000, 0x2000000, 0x80000FA0, 0xFFFFFFFF))
        ],
        'InitializeCriticalSectionEx': [
            ('InitializeCriticalSectionEx', slot, inputs) for slot, inputs in enumerate(ex_inputs)
        ],
        'EnterCriticalSection': [
            ('InitializeCriticalSection', 0, ()), ('EnterCriticalSection', 0, ()),
            ('EnterCriticalSection', 0, ()), ('EnterCriticalSection', 0, ()),
            ('InitializeCriticalSectionEx', 1, (4000, 0x01000000)), ('EnterCriticalSection', 1, ()),
        ],
        'LeaveCriticalSection': [
            ('InitializeCriticalSectionAndSpinCount', 0, (4000,)), ('EnterCriticalSection', 0, ()),
            ('EnterCriticalSection', 0, ()), ('LeaveCriticalSection', 0, ()), ('LeaveCriticalSection', 0, ()),
            ('EnterCriticalSection', 0, ()), ('LeaveCriticalSection', 0, ()),
        ],
        'DeleteCriticalSection': [
            ('InitializeCriticalSection', 0, ()), ('DeleteCriticalSection', 0, ()),
            ('InitializeCriticalSectionEx', 1, (4000, 0x09000000)), ('EnterCriticalSection', 1, ()),
            ('LeaveCriticalSection', 1, ()), ('DeleteCriticalSection', 1, ()),
            ('InitializeCriticalSectionAndSpinCount', 1, (77,)), ('DeleteCriticalSection', 1, ()),
        ],
    }


def expected(script, width):
    """Native results, last errors and words after each step of a script."""
    states = {}
    outputs = []
    for export, slot, arguments in script:
        result, error = None, POISON
        if export.startswith('Initialize'):
            spin = initialize(export, *arguments)
            if spin is None:
                result, error = 0, 87
            else:
                states[slot] = dict(spin=spin, recursion=0)
                result = None if export in VOID else 1
        elif export == 'EnterCriticalSection':
            states[slot]['recursion'] += 1
        elif export == 'LeaveCriticalSection':
            states[slot]['recursion'] -= 1
        else:
            assert states[slot]['recursion'] == 0
            states[slot] = 'deleted'
        outputs.append(dict(result=result, last_error=error,
                            words=words(states.get(slot), width) or filled(width)))
    return outputs


def cases():
    result = {}
    for export in EXPORTS:
        for architecture, width in (('x86', 4), ('x64', 8)):
            result[f'{architecture}-{export}'] = dict(module='kernel32', export=export, architecture=architecture,
                                                      width=width)
    return result


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


# Guest ------------------------------------------------------------------------------------------------

def load_field(guest, address, pointer):
    if guest.wide and pointer:
        guest.code += b'\x48\xa1' + packed(address, 8)
    else:
        guest.code += b'\xa1' + packed(address, guest.width)


def xor_tid(guest):
    """Exclusive-or the accumulator with the saved thread ID."""
    if guest.wide:
        displacement = TID - (0x1000 + len(guest.code) + 7)
        guest.code += b'\x48\x33\x05' + struct.pack('<i', displacement)
    else:
        guest.code += b'\x33\x05' + packed(guest.base + TID, 4)


def program(case, header):
    width = case['width']
    names = [*HELPERS, *(name for name in EXPORTS if name != case['export']), case['export']]
    guest = Probe(case, header, helpers=tuple(names[:-1]))
    for slot in range(16):
        guest.write(SECTIONS + slot * 0x40, bytes([FILL]) * 0x40)
    guest.call(names.index('GetCurrentThreadId'), [])
    guest.save(guest.base + TID)
    script = scripts()[case['export']]
    offsets = (0, width, width + 4, width + 8, 2 * width + 8, 3 * width + 8)
    pointers = (True, False, False, True, True, True)
    for (export, slot, arguments), output in zip(script, expected(script, width)):
        section = guest.base + SECTIONS + slot * 0x40
        guest.call(0, [POISON])
        guest.call(names.index(export), [section, *arguments])
        if output['result'] is not None:
            guest.expect(output['result'])
        guest.call(1, [])
        guest.expect(output['last_error'])
        for offset, pointer, value in zip(offsets, pointers, output['words']):
            load_field(guest, section + offset, pointer)
            if value == 'tid':
                xor_tid(guest)
                value = 0
            guest.expect(value, pointer=pointer)
    return guest.finish()


def twin(sample, width):
    """The same image with the OS, subsystem, stack and heap fields the Windows loader requires."""
    data = bytearray(sample)
    optional = struct.unpack_from('<I', data, 0x3c)[0] + 24
    struct.pack_into('<HH', data, optional + 0x28, 6, 0)
    struct.pack_into('<HH', data, optional + 0x30, 6, 0)
    struct.pack_into('<IIII' if width == 4 else '<QQQQ', data, optional + 0x48, 0x100000, 0x1000, 0x100000, 0x1000)
    return bytes(data)


def native_exit(path):
    ctypes.windll.kernel32.SetErrorMode(0x8003)  # No loader or fault dialogs; children inherit the mode.
    completed = subprocess.run([str(path)], capture_output=True, timeout=60, cwd=path.parent)
    assert completed.stdout == completed.stderr == b''
    return completed.returncode & 0xFFFFFFFF


# Frozen reference -------------------------------------------------------------------------------------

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
    constants = {}
    for node in ast.parse(windefs_raw).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and \
                node.targets[0].id == 'ERROR_SUCCESS':
            constants['ERROR_SUCCESS'] = ast.literal_eval(node.value)
    assert constants == dict(ERROR_SUCCESS=0)
    hooks = {}
    exec(compile(ast.Module(body=list(nodes.values()), type_ignores=[]), SOURCE, 'exec'),
         dict(windefs=SimpleNamespace(**constants)), hooks)
    return hooks


def frozen_controls():
    """Replay every script against the pinned speakeasy hooks; they never write the section."""
    hooks = frozen_callbacks()
    results = []
    for name, case in cases().items():
        script = scripts()[case['export']]
        observed = []
        for (export, slot, arguments), output in zip(script, expected(script, case['width'])):
            emu = SimpleNamespace(last_error=POISON)
            emu.set_last_error = lambda value, emu=emu: setattr(emu, 'last_error', value)
            value = hooks[export](None, emu, [0x1000 + slot * 0x40, *arguments])
            result = None if export in VOID else int(value)
            matches = (result == output['result'] and emu.last_error == output['last_error']
                       and filled(case['width']) == output['words'])
            observed.append(dict(api=export, result=result, last_error=emu.last_error, matches=matches))
        own = [item for item in observed if item['api'] == case['export']]
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in own)))
    return results


# Submitted runs ---------------------------------------------------------------------------------------

def verify_case(root, name, case, header):
    directory = root / OUTPUT / name
    sample = directory / 'sample.exe'
    image = program(case, header)
    assert sample.read_bytes() == image
    assert load(directory / 'specification.json') == case
    assert (directory / 'native.exe').read_bytes() == twin(image, case['width'])
    native = native_exit(directory / 'native.exe')
    assert native == 1, (name, hex(native))
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    script = scripts()[case['export']]
    apis = [event['api'] for event in execution['api_events']]
    assert apis[0] == 'kernel32.GetCurrentThreadId'
    assert apis[1:] == [f'kernel32.{api}' for export, _, _ in script
                        for api in ('SetLastError', export, 'GetLastError')], apis
    return dict(case=name, identity=list(identity(case)), native_exit=native, steps=len(script),
                api_calls=len(apis))


def run(root, index):
    build_gate(root, index)
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in cases().items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        image = program(case, headers[case['width']])
        sample.write_bytes(image)
        (directory / 'native.exe').write_bytes(twin(image, case['width']))
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        completed = subprocess.run(
            [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
             '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120,
        )
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.returncode)
        verify_case(root, name, case, headers[case['width']])
        print(f'{name} verified', flush=True)
    print(f'All {CONTROLS} critical-section controls passed', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-critical-sections-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    selected = cases()
    headers = templates(root)
    assert {path.name for path in (root / OUTPUT).iterdir() if path.is_dir()} == selected.keys()
    controls = [verify_case(root, name, case, headers[case['width']]) for name, case in selected.items()]
    frozen = frozen_controls()
    # The pinned hooks never write the section, and two of them reset the last error.
    assert {(item['export'], item['architecture']) for item in frozen if item['diverges']} == {
        (export, architecture) for export in EXPORTS for architecture in ('x86', 'x64')}
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, ROOT / WINDEFS, Path(__file__).resolve(),
             *template_paths(root).values()}
    for location in (root / 'bundle', root / OUTPUT):
        paths.update(path for path in location.rglob('*') if path.is_file())
    assert len(set(map(identity, selected.values()))) == COUNT and len(controls) == CONTROLS
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in sorted(map(identity, selected.values()))],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'Critical-section seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=COUNT, controls=len(controls), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    selected = {identity(case): name for name, case in cases().items()}
    artifacts = [record(path) for path in (proof_path(root), ROOT / SOURCE, REVIEW)]
    claims = []
    for row in ledger['entries']:
        name = selected.get(contract_key(row))
        if name is None:
            continue
        export = row['export']
        dispatch = row['rust_dispatch']
        assert row['status'] == 'unverified_binding'
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == (
            'stdcall', EXPORTS[export], 'void' if export in VOID else 'u32'), dispatch
        assert {ref['source'] for ref in row['reference_sources']} == {SOURCE}
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-critical-sections-{row["architecture"]}-{export}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned speakeasy kernel32 critical-section hooks, the same guest run natively on the installed '
                   f'{row["architecture"]} kernel32, and contained guest checks',
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                        pointer_bytes=4 if row['architecture'] == 'x86' else 8),
            tests=[name],
            negative_controls=[f'{name}: every section word, the result and the last error after each call, '
                               'including invalid InitializeCriticalSectionEx inputs that leave the section '
                               'untouched'],
            artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(
            decision='Use the installed Windows critical-section words', policy=record(REVIEW),
            change=CHANGES[export])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == COUNT
    assert {contract_key(claim) for claim in claims} == selected.keys()
    return claims


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--source-index', type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ('run', 'seal', 'check'):
        modes.add_argument(f'--{mode}', action='store_true')
    args = parser.parse_args()
    root, index = args.root.resolve(), args.source_index.resolve()
    if args.run:
        run(root, index)
    else:
        seal(root, index, check=args.check)
