"""Verify kernel32 heap creation, allocation, resizing and release through guests checked on Windows."""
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
from native_pe_heap_scripts import EXPORTS, POINTER_RESULTS, build
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

PROFILE = 'emumee.native-semantic.heap-lifecycle.v1'
OUTPUT = 'semantic-heap-lifecycle'
REVIEW = ROOT / 'docs/native-pe/heap-lifecycle-contracts.md'
SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
WINDEFS = '.venv/Lib/site-packages/speakeasy/winenv/defs/windows/windows.py'
WINDEFS_SHA256 = '16d7c463b868188f6dfee76293c6561555cbffeb60bb2570a500a902cd964131'
COUNT = 14
CONTROLS = 14
CHANGES = {
    'GetProcessHeap': 'Return the process heap recorded in PEB.ProcessHeap, distinct from every heap the caller '
                      'creates, with the last error untouched.',
    'HeapAlloc': 'Allocate with the last error untouched on success, zero HEAP_ZERO_MEMORY blocks, align to two '
                 'pointers, and fail with ERROR_NOT_ENOUGH_MEMORY for sizes that cannot be satisfied.',
    'HeapCreate': 'Create a growable private heap with the last error untouched, accepting an initial size, and '
                  'fail with ERROR_NOT_ENOUGH_MEMORY when the initial size cannot be committed.',
    'HeapDestroy': 'Destroy a private heap with its outstanding blocks, succeed for NULL, and refuse the process '
                   'heap with ERROR_INVALID_HANDLE, all without touching the last error on success.',
    'HeapFree': 'Free a block, or nothing for NULL, returning TRUE with the last error untouched.',
    'HeapReAlloc': 'Resize keeping the contents and zeroing growth under HEAP_ZERO_MEMORY, resize in place under '
                   'HEAP_REALLOC_IN_PLACE_ONLY, fail with ERROR_NOT_ENOUGH_MEMORY, and return NULL with the last '
                   'error cleared for a NULL block.',
    'HeapSize': 'Return the requested size of a live block with the last error untouched.',
}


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
    windefs_raw = (ROOT / WINDEFS).read_bytes()
    assert hashlib.sha256(windefs_raw).hexdigest() == WINDEFS_SHA256
    wanted = {*EXPORTS, 'create_heap'}
    nodes = {}
    for node in ast.walk(ast.parse(raw)):
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            assert node.name not in nodes, f'Duplicate frozen function {node.name}'
            nodes[node.name] = node
    assert nodes.keys() == wanted
    for export, argc in EXPORTS.items():
        row, = [row for row in inventory['entries'] if row['module'] == 'kernel32' and row['export'] == export
                and row['source'] == SOURCE]
        assert row['argc'] == argc and nodes[export].lineno == row['line'], (export, row)
    for node in nodes.values():
        node.decorator_list.clear()
        for argument in (*node.args.args, *node.args.kwonlyargs):
            argument.annotation = None
    constants = {}
    for node in ast.parse(windefs_raw).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and \
                node.targets[0].id in ('ERROR_SUCCESS', 'ERROR_INVALID_PARAMETER'):
            constants[node.targets[0].id] = ast.literal_eval(node.value)
    assert constants == dict(ERROR_SUCCESS=0, ERROR_INVALID_PARAMETER=87), constants
    hooks = {}
    exec(compile(ast.Module(body=list(nodes.values()), type_ignores=[]), SOURCE, 'exec'),
         dict(windefs=SimpleNamespace(**constants)), hooks)
    return hooks


class FrozenMemory:
    """The speakeasy calls the heap hooks make: every block, and every heap, is its own mapping."""

    LIMIT = 1 << 30  # speakeasy maps each block eagerly; larger mappings fail in the emulator.

    def __init__(self, hooks):
        self.heaps, self.maps, self.next = [], {}, 0x10000000
        self.create_heap = hooks['create_heap'].__get__(self)

    def mem_alloc(self, size, tag=None, **_):
        if size > self.LIMIT:
            raise MemoryError(f'speakeasy cannot map {size:#x} bytes')
        address = self.next
        self.next += (max(size, 1) + 0xFFF) & ~0xFFF
        self.maps[address] = SimpleNamespace(base=address, size=size, tag=tag, data=bytearray(size))
        return address

    def heap_alloc(self, size, heap):
        return self.mem_alloc(size, tag=f'api.heap.{heap}')

    def mem_free(self, address):
        self.maps.pop(address, None)

    def mem_read(self, address, size):
        return bytes(self.maps[address].data[:size])

    def mem_write(self, address, data):
        mapping = self.get_address_map(address)
        offset = address - mapping.base
        mapping.data[offset:offset + len(data)] = data[:mapping.size - offset]

    def get_address_map(self, address):
        for mapping in self.maps.values():
            if mapping.base <= address < mapping.base + max(mapping.size, 1):
                return mapping
        return None

    def get_mem_maps(self):
        return list(self.maps.values())


def frozen_controls(fixtures):
    hooks = frozen_callbacks()
    headers = templates(fixtures)
    results = []
    for name, case in cases().items():
        script = build(case, headers[case['width']])
        memory = FrozenMemory(hooks)
        emu = SimpleNamespace(last_error=POISON)
        emu.set_last_error = lambda value: setattr(emu, 'last_error', value)
        emu.get_mem_maps = memory.get_mem_maps
        emu.get_address_map = memory.get_address_map
        slots = {}
        mask = (1 << (8 * case['width'])) - 1
        observed = []
        relations = {}
        for relation in script.relations:
            relations.setdefault(relation['after'], []).append(relation)
        for position, call in enumerate(script.calls):
            api = call['api']
            arguments = [slots.get(value.index, 0) if isinstance(value, Slot) else
                         script.buffer(value.index) if isinstance(value, Buffer) else value & mask
                         for value in call['arguments']]
            emu.last_error = POISON
            try:
                value = hooks[api](memory, emu, list(arguments), dict(func_name=api))
            except Exception as error:  # The frozen hook itself fails: the guest cannot continue.
                observed.append(dict(api=api, raised=f'{type(error).__name__}: {error}', matches=False))
                break
            result = int(value or 0) & (mask if api in POINTER_RESULTS else 0xFFFFFFFF)
            for index in () if call['save'] is None else (call['save'],) if isinstance(call['save'], int) \
                    else call['save']:
                slots[index] = result
            expected = call['result']
            matches = (expected is None or (result != 0 if expected == NONZERO else result == 0 if expected == ZERO
                                            else result == expected & 0xFFFFFFFF)) and \
                      (call['error'] is None or emu.last_error == call['error'])
            observed.append(dict(api=api, result=result, last_error=emu.last_error, matches=matches))
            for relation in relations.get(position + 1, ()):
                equal = slots.get(relation['first']) == slots.get(relation['second'])
                observed.append(dict(api=api, relation=relation, matches=equal == relation['equal']))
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
    print(f'All {CONTROLS} heap-lifecycle controls passed', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-heap-lifecycle-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    selected = cases()
    headers = templates(root)
    assert {path.name for path in (root / OUTPUT).iterdir() if path.is_dir()} == selected.keys()
    controls = [verify_case(root, name, case, headers[case['width']]) for name, case in selected.items()]
    frozen = frozen_controls(root)
    assert {(item['export'], item['architecture']) for item in frozen if item['diverges']} == {
        (export, architecture) for export in EXPORTS for architecture in ('x86', 'x64')}
    paths = {INVENTORY, REVIEW, ROOT / SOURCE, ROOT / WINDEFS, Path(__file__).resolve(),
             ROOT / 'tools/native_pe_script_guest.py', ROOT / 'tools/native_pe_heap_scripts.py',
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
        assert load(proof) == json.loads(json.dumps(document)), 'Heap-lifecycle seal differs'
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
            id=f'frozen-heap-lifecycle-{row["architecture"]}-{export}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned speakeasy kernel32 heap hooks, the same guest run natively on the installed '
                   f'{row["architecture"]} kernel32, and contained guest checks',
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                        pointer_bytes=4 if row['architecture'] == 'x86' else 8),
            tests=[name],
            negative_controls=[f'{name}: every result and last error, block contents, alignment, sizes, '
                               'unsatisfiable sizes, NULL blocks and heaps, and the process heap'],
            artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(
            decision='Use the installed Windows heap semantics', policy=record(REVIEW), change=CHANGES[export])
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
