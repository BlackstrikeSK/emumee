"""Verify kernel32 events, mutexes, semaphores and waits through submitted guests checked on Windows."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_script_guest import NONZERO, POISON, ZERO, Buffer, Slot, native_exit, twin
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_sync_scripts import EXPORTS, POINTER_RESULTS, build
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

PROFILE = 'emumee.native-semantic.sync-objects.v1'
OUTPUT = 'semantic-sync-objects'
REVIEW = ROOT / 'docs/native-pe/sync-object-contracts.md'
SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
GUARD = 'src/emumee/virtualprocess.py'
WINDEFS = '.venv/Lib/site-packages/speakeasy/winenv/defs/windows/windows.py'
WINDEFS_SHA256 = '16d7c463b868188f6dfee76293c6561555cbffeb60bb2570a500a902cd964131'
COUNT = 30
CONTROLS = 30
# Width-dispatched hooks are inventoried under the speakeasy stem.
STEMS = {'CreateEventA': 'CreateEvent', 'CreateEventW': 'CreateEvent', 'OpenEventA': 'OpenEvent',
         'OpenEventW': 'OpenEvent', 'CreateMutexA': 'CreateMutex', 'CreateMutexW': 'CreateMutex',
         'OpenMutexA': 'OpenMutex', 'OpenMutexW': 'OpenMutex'}
CHANGES = {
    'CreateEventA': 'Create or open the named event with the last error 0 or ERROR_ALREADY_EXISTS, honor the '
                    'manual-reset and initial-state arguments, ignore SECURITY_ATTRIBUTES.nLength, and fail '
                    'with ERROR_INVALID_HANDLE when the name belongs to another object type.',
    'OpenEventA': 'Open an existing event with the last error untouched and the requested rights enforced; a '
                  'missing name fails with ERROR_FILE_NOT_FOUND, another type with ERROR_INVALID_HANDLE and '
                  'zero access with ERROR_ACCESS_DENIED.',
    'SetEvent': 'Signal the event with the last error untouched; invalid, null and non-event handles fail with '
                'ERROR_INVALID_HANDLE and handles without EVENT_MODIFY_STATE with ERROR_ACCESS_DENIED.',
    'ResetEvent': 'Clear the event with the last error untouched; invalid and non-event handles fail with '
                  'ERROR_INVALID_HANDLE.',
    'CreateMutexA': 'Create or open the named mutex with the last error 0 or ERROR_ALREADY_EXISTS, granting '
                    'initial ownership only to a new mutex, and fail with ERROR_INVALID_HANDLE for another '
                    'object type.',
    'OpenMutexA': 'Open an existing mutex with the last error untouched and the requested rights enforced; a '
                  'missing name fails with ERROR_FILE_NOT_FOUND, another type with ERROR_INVALID_HANDLE and '
                  'zero access with ERROR_ACCESS_DENIED.',
    'ReleaseMutex': 'Release one level of the caller\'s ownership through any handle, with no access right '
                    'required; an unowned mutex fails with ERROR_NOT_OWNER and other handles with '
                    'ERROR_INVALID_HANDLE.',
    'CreateSemaphoreW': 'Create the semaphore with the given counts, failing with ERROR_INVALID_PARAMETER for a '
                        'zero or smaller maximum or an initial count outside it, and open named ones with '
                        'ERROR_ALREADY_EXISTS.',
    'WaitForSingleObject': 'Wait on events, mutexes and semaphores with their acquisition rules, return '
                           'WAIT_TIMEOUT for an unsignaled object or the current process or thread, and fail '
                           'with ERROR_INVALID_HANDLE for invalid handles, all without touching the last error '
                           'on success.',
    'WaitForSingleObjectEx': 'Behave as WaitForSingleObject for an alertable wait with no queued APCs.',
    'WaitForMultipleObjects': 'Return the first signaled index or WAIT_TIMEOUT, acquire every object for '
                              'wait-all, and fail with ERROR_INVALID_PARAMETER for a zero or too-large count or '
                              'the same object twice in wait-all, and with ERROR_INVALID_HANDLE for pseudo '
                              'handles.',
}
CHANGES['CreateEventW'] = CHANGES['CreateEventA']
CHANGES['OpenEventW'] = CHANGES['OpenEventA']
CHANGES['CreateMutexW'] = CHANGES['CreateMutexA']
CHANGES['OpenMutexW'] = CHANGES['OpenMutexA']


def cases():
    return {f'{architecture}-{export}': dict(module='kernel32', export=export, architecture=architecture,
                                             width=width)
            for export in EXPORTS for architecture, width in (('x86', 4), ('x64', 8))}


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


# Frozen reference -------------------------------------------------------------------------------------

def frozen_callbacks():
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    guard = (ROOT / GUARD).read_bytes()
    assert hashlib.sha256(guard).hexdigest() == inventory['sources'][GUARD]
    windefs_raw = (ROOT / WINDEFS).read_bytes()
    assert hashlib.sha256(windefs_raw).hexdigest() == WINDEFS_SHA256
    wanted = {STEMS.get(export, export) for export in EXPORTS}
    nodes = {}
    for node in ast.walk(ast.parse(raw)):
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            assert node.name not in nodes, f'Duplicate frozen hook {node.name}'
            nodes[node.name] = node
    assert nodes.keys() == wanted
    for export, argc in EXPORTS.items():
        stem = STEMS.get(export, export)
        row, = [row for row in inventory['entries'] if row['module'] == 'kernel32' and row['export'] == stem
                and row['source'] == SOURCE]
        assert row['argc'] == argc and nodes[stem].lineno == row['line'], (export, row)
    # The emumee guard replaces WaitForSingleObject for every handle; ReleaseSemaphore has no frozen hook.
    guard_text = guard.decode('utf-8')
    for text in ('emulator.add_api_hook(self._wait_for_single_object, "kernel32", "WaitForSingleObject", argc=2)',
                 'error, reason = 50, "unmodeled wait object"', 'result = WAIT_TIMEOUT', 'emu.set_last_error(0)'):
        assert text in guard_text, text
    assert not [row for row in inventory['entries'] if row['module'] == 'kernel32'
                and row['export'] == 'ReleaseSemaphore']
    for node in nodes.values():
        node.decorator_list.clear()
        for argument in (*node.args.args, *node.args.kwonlyargs):
            argument.annotation = None
    names = ('ERROR_SUCCESS', 'ERROR_ALREADY_EXISTS', 'ERROR_PATH_NOT_FOUND', 'ERROR_INVALID_PARAMETER',
             'WAIT_TIMEOUT', 'WAIT_OBJECT_0')
    constants = {}
    for node in ast.parse(windefs_raw).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id in names:
            constants[node.targets[0].id] = ast.literal_eval(node.value)
    assert constants == dict(ERROR_SUCCESS=0, ERROR_ALREADY_EXISTS=183, ERROR_PATH_NOT_FOUND=3,
                             ERROR_INVALID_PARAMETER=87, WAIT_TIMEOUT=0x102, WAIT_OBJECT_0=0), constants
    hooks = {}
    exec(compile(ast.Module(body=list(nodes.values()), type_ignores=[]), SOURCE, 'exec'),
         dict(windefs=SimpleNamespace(**constants)), hooks)
    return hooks


class FrozenObjects:
    """The speakeasy object manager calls the hooks make: one namespace for every named object."""

    def __init__(self, strings, wide):
        self.strings, self.wide, self.by_name, self.by_handle, self.next = strings, wide, {}, {}, 0x80

    def get_char_width(self, ctx):
        return 2 if ctx['func_name'].endswith('W') else 1

    def read_mem_string(self, address, width):
        return self.strings[(address, width == 2)]

    def get_object_from_name(self, name):
        return self.by_name.get(name) if name else None

    def get_object_from_handle(self, handle):
        return self.by_handle.get(handle)

    def create(self, name):
        self.next += 4
        handle = self.next
        obj = SimpleNamespace(get_handle=lambda: handle)
        self.by_handle[handle] = obj
        if name:
            self.by_name[name] = obj
        return handle, obj


def frozen_controls(fixtures):
    hooks = frozen_callbacks()
    headers = templates(fixtures)
    results = []
    for name, case in cases().items():
        script = build(case, headers[case['width']])
        strings = {(address, wide): text for (text, wide), address in script.strings.items()}
        manager = FrozenObjects(strings, case['export'].endswith('W'))
        emu = SimpleNamespace(last_error=POISON)
        emu.set_last_error = lambda value: setattr(emu, 'last_error', value)
        emu.create_event = manager.create
        emu.create_mutant = manager.create
        emu.get_object_handle = lambda obj: obj.get_handle()
        slots = {}
        mask = (1 << (8 * case['width'])) - 1
        observed = []
        for call in script.calls:
            api = call['api']
            arguments = [slots.get(value.index, 0) if isinstance(value, Slot) else
                         script.buffer(value.index) if isinstance(value, Buffer) else value & mask
                         for value in call['arguments']]
            emu.last_error = POISON
            if api == 'WaitForSingleObject':
                # src/emumee/virtualprocess.py: pseudo process and thread handles time out; every
                # other handle here is an "unmodeled wait object".
                if arguments[0] in (mask, mask - 1) and arguments[1] != 0xFFFFFFFF:
                    result = 0x102
                    emu.last_error = 0
                else:
                    result = 0xFFFFFFFF
                    emu.last_error = 50
            elif api == 'ReleaseSemaphore':
                observed.append(dict(api=api, stopped='no frozen handler'))
                break
            else:
                stem = STEMS.get(api, api)
                value = hooks[stem](manager, emu, list(arguments), dict(func_name=api))
                result = int(value or 0) & (mask if api in POINTER_RESULTS else 0xFFFFFFFF)
            for index in () if call['save'] is None else (call['save'],) if isinstance(call['save'], int) \
                    else call['save']:
                slots[index] = result
            expected = call['result']
            matches = (expected is None or (result != 0 if expected == NONZERO else result == 0 if expected == ZERO
                                            else result == expected & 0xFFFFFFFF)) and \
                      (call['error'] is None or emu.last_error == call['error'])
            observed.append(dict(api=api, result=result, last_error=emu.last_error, matches=matches))
        own = [item for item in observed if item['api'] == case['export']]
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item.get('matches', False) for item in own)))
    return results


# Submitted runs ---------------------------------------------------------------------------------------

def verify_case(root, name, case, header):
    directory = root / OUTPUT / name
    script = build(case, header)
    image = script.finish()
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == image
    assert load(directory / 'specification.json') == case
    assert (directory / 'native.exe').read_bytes() == twin(image, case['width'])
    native = native_exit(directory / 'native.exe')
    assert native == 1, (name, native, script.checks[native - 2] if 2 <= native < len(script.checks) + 2 else '')
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    entry = execution['guest_entry_return']
    assert execution['completion_reason'] == 'entry_return' and entry == 1, (
        name, entry, script.checks[entry - 2] if isinstance(entry, int) and 2 <= entry < len(script.checks) + 2
        else execution['error'])
    assert execution['error'] is None and not execution['artifacts']
    apis = [event['api'] for event in execution['api_events']]
    assert apis == [f'kernel32.{api}' for call in script.calls
                    for api in ('SetLastError', call['api'], 'GetLastError')], apis
    return dict(case=name, identity=list(identity(case)), native_exit=native, calls=len(script.calls),
                checks=len(script.checks))


def run(root, index):
    build_gate(root, index)
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in cases().items():
        directory = output / name
        directory.mkdir()
        image = build(case, headers[case['width']]).finish()
        sample = directory / 'sample.exe'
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
    print(f'All {CONTROLS} sync-object controls passed', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-sync-objects-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    selected = cases()
    headers = templates(root)
    assert {path.name for path in (root / OUTPUT).iterdir() if path.is_dir()} == selected.keys()
    controls = [verify_case(root, name, case, headers[case['width']]) for name, case in selected.items()]
    frozen = frozen_controls(root)
    assert {(item['export'], item['architecture']) for item in frozen if item['diverges']} == {
        (export, architecture) for export in EXPORTS for architecture in ('x86', 'x64')}
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, ROOT / GUARD, ROOT / WINDEFS, Path(__file__).resolve(),
             ROOT / 'tools/native_pe_script_guest.py', ROOT / 'tools/native_pe_sync_scripts.py',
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
        assert load(proof) == json.loads(json.dumps(document)), 'Sync-object seal differs'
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
            'stdcall', EXPORTS[export], 'pointer' if export in POINTER_RESULTS else 'u32'), dispatch
        assert SOURCE in {ref['source'] for ref in row['reference_sources']}
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified', behavioral_evidence=[dict(
            id=f'frozen-sync-objects-{row["architecture"]}-{export}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned speakeasy kernel32 hooks and the emumee wait guard, the same guest run natively on the '
                   f'installed {row["architecture"]} kernel32, and contained guest checks',
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                        pointer_bytes=4 if row['architecture'] == 'x86' else 8),
            tests=[name],
            negative_controls=[f'{name}: every result and last error, including invalid, null, pseudo, '
                               'wrong-type and under-privileged handles and name collisions'],
            artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(
            decision='Use the installed Windows dispatcher-object semantics', policy=record(REVIEW),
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
