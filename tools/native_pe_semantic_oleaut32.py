"""Qualify frozen OLE Automation string allocation and VARIANT initialization."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BASE, SIZE, BUDGET, TIMEOUT_US, POISON, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe, packed
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = next(path for path in Path(__file__).resolve().parents if (path / 'Cargo.toml').is_file())
SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/oleaut32.py'
READER = '.venv/Lib/site-packages/speakeasy/binemu.py'
READER_SHA256 = '82839652a20f204a7c5a602f17374748e10136ab2c6cc1fe84bc2288565fbb89'
INVENTORY = ROOT / 'rust/api-parity/legacy-inventory.json'
REVIEW = ROOT / 'docs/native-pe/oleaut32-contracts.md'
OUTPUT = 'semantic-oleaut32'
PROFILE = 'emumee.native-semantic.oleaut32.v1'
EXPORTS = {'SysAllocString': (1, 2, 'pointer'), 'SysAllocStringLen': (2, 4, 'pointer'),
           'VariantInit': (1, 8, 'void')}
HELPERS = ('VirtualAlloc', 'WriteProcessMemory', 'SetLastError', 'GetLastError',
           'CreateFileA', 'WriteFile', 'CloseHandle')
MEMORY_PATH = r'C:\Users\Alex\Downloads\oleaut32-control.bin'
ALLOCATION = BASE + SIZE
CANARY = bytes(range(0xa0, 0xc0))
SCENARIOS = {
    'SysAllocString': (
        ('unpaired-unit', b'\x00\xd8\0\0', None, None, 'Invalid UTF-16 guest path'),
        ('null', None, None, None, None),
        ('empty', b'\0\0', None, b'', None),
        ('text', 'A💡z\0'.encode('utf-16le'), None, 'A💡z'.encode('utf-16le'), None),
    ),
    'SysAllocStringLen': (
        ('embedded-null', b'A\0\0\0B\0\0\0', 3, b'A\0\0\0B\0', None),
        ('zero-count', b'A\0\0\0', 0, b'', None),
        ('null-counted', None, 3, bytes(6), None),
        ('unpaired-unit', b'\x00\xd8\0\0', 1, b'\x00\xd8', None),
        ('empty-counted', b'\0\0\0\0', 1, b'\0\0', None),
        ('oversized', None, (1 << 20) + 1, None, 'BSTR length exceeds its modeled bound'),
    ),
    'VariantInit': (
        ('null', None, None, None, None),
        ('variant', CANARY, None, None, None),
    ),
}


class FrozenMemory:
    """Observe the original callbacks in a bounded, zero-initialized guest arena."""

    def __init__(self, width, seed):
        self.width = width
        self.input = bytearray(seed or b'')
        self.allocation = None

    def get_ptr_size(self):
        return self.width

    def mem_read(self, address, size):
        if address == 0:
            raise MemoryError('Unmapped guest input')
        offset = address - BASE
        assert 0 <= offset <= len(self.input) - size
        return bytes(self.input[offset:offset + size])

    def mem_alloc(self, size):
        assert self.allocation is None
        self.allocation = bytearray(size)
        return ALLOCATION

    def mem_write(self, address, data):
        region = self.allocation if address == ALLOCATION else self.input
        offset = 0 if address == ALLOCATION else address - BASE
        assert region is not None and 0 <= offset <= len(region) - len(data)
        region[offset:offset + len(data)] = data


def frozen_callbacks():
    inventory = load(INVENTORY)
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    declarations = {row['export']: row for row in inventory['entries']
                    if row['module'] == 'oleaut32' and row['export'] in EXPORTS}
    assert declarations.keys() == EXPORTS.keys()
    callbacks = {}
    for node in ast.walk(ast.parse(raw)):
        if not isinstance(node, ast.FunctionDef) or node.name not in declarations:
            continue
        row = declarations[node.name]
        argc, ordinal, _ = EXPORTS[node.name]
        assert node.lineno == row['line'] and row['source'] == SOURCE
        assert (row['argc'], row['ordinal'], row['convention']) == (argc, ordinal, 'stdcall')
        node.decorator_list.clear()
        for argument in node.args.args:
            argument.annotation = None
        namespace = {'struct': struct}
        exec(compile(ast.Module(body=[node], type_ignores=[]), SOURCE, 'exec'), namespace)
        callbacks[node.name] = namespace[node.name]
    assert callbacks.keys() == EXPORTS.keys()
    reader = (ROOT / READER).read_bytes()
    assert hashlib.sha256(reader).hexdigest() == READER_SHA256
    read_string, = [node for node in ast.walk(ast.parse(reader))
                    if isinstance(node, ast.FunctionDef) and node.name == 'read_mem_string']
    exec(compile(ast.Module(body=[read_string], type_ignores=[]), READER, 'exec'), callbacks)
    return callbacks


def controls():
    callbacks = frozen_callbacks()
    cases = {}
    for width, architecture in ((4, 'x86'), (8, 'x64')):
        for export, vectors in SCENARIOS.items():
            _, ordinal, _ = EXPORTS[export]
            for label, seed, count, string, error in vectors:
                frozen = FrozenMemory(width, seed)
                pointer = BASE + 4 if label == 'variant' else BASE if seed is not None else 0
                arguments = [pointer] if count is None else [pointer, count]
                frozen.read_mem_string = callbacks['read_mem_string'].__get__(frozen, FrozenMemory)
                read_error = None
                try:
                    result = callbacks[export](frozen, frozen, arguments.copy())
                except MemoryError as exc:
                    assert label == 'null' and export == 'SysAllocString'
                    read_error = str(exc)
                    result = None
                bstr = None if string is None else struct.pack('<I', len(string)) + string + b'\0\0'
                arena = None
                if label == 'variant':
                    size = 24 if width == 8 else 16
                    arena = CANARY[:4] + bytes(size) + CANARY[4 + size:]
                    assert frozen.input == arena and result is None
                allocation = frozen.allocation
                legacy = dict(result=result, error=read_error, size=None if allocation is None else len(allocation),
                              sha256=None if allocation is None else hashlib.sha256(allocation).hexdigest())
                for route in ('name', 'ordinal'):
                    name = f'{architecture}-{export}-{route}-{label}'
                    cases[name] = dict(module='oleaut32', width=width, architecture=architecture,
                                       export=export, ordinal=ordinal, route=route, label=label,
                                       seed=None if seed is None else seed.hex(), count=count,
                                       payload=None if bstr is None else bstr.hex(),
                                       arena=None if arena is None else arena.hex(),
                                       error=error, legacy=legacy)
    return cases


def identity(case):
    export = case['export'] if case['route'] == 'name' else f'#{case["ordinal"]}'
    return 'oleaut32', export, 'function', case['architecture']


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    if case['route'] == 'ordinal':
        slot = probe.slots[len(HELPERS)]
        thunk = packed((1 << (probe.width * 8 - 1)) | case['ordinal'], probe.width)
        for table in (0x2080, 0x2180):
            probe.write(table + slot * probe.width, thunk)

    pointer, handle, written = (probe.base + rva for rva in (0x3400, 0x3410, 0x3420))
    source = 0
    if case['seed'] is not None:
        source = probe.blob(bytes.fromhex(case['seed']))
    if case['arena'] is not None:
        probe.call(0, [BASE, SIZE, 0x3000, 4])
        probe.expect(BASE, pointer=True)
        probe.call(1, [(1 << (probe.width * 8)) - 1, BASE, source, len(CANARY), 0])
        probe.expect(1)
        source = BASE + 4
    arguments = [source] if case['count'] is None else [source, case['count']]
    probe.call(2, [POISON])
    probe.call(len(HELPERS), arguments)
    if case['error']:
        return probe.finish(), arguments
    if case['payload'] is not None:
        probe.code += (b'\x48' if probe.wide else b'') + b'\x83\xe8\x04'
        probe.save(pointer)
    elif case['export'] != 'VariantInit':
        probe.expect(0, pointer=True)
    probe.call(3, [])
    probe.expect(POISON)
    if case['payload'] is not None or case['arena'] is not None:
        path = probe.blob(MEMORY_PATH.encode('ascii') + b'\0')
        probe.call(4, [path, 0x40000000, 0, 0, 2, 0x80, 0])
        probe.save(handle)
        if case['payload'] is not None:
            memory, length = (pointer,), len(bytes.fromhex(case['payload']))
        else:
            memory, length = BASE, SIZE
        probe.call(5, [(handle,), memory, length, written, 0])
        probe.expect(1)
        probe.call(6, [(handle,)])
        probe.expect(1)
    return probe.finish(), arguments


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    image, arguments = program(case, header)
    assert sample.read_bytes() == image
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    event, = [entry for entry in execution['api_events'] if entry['api'] == f'oleaut32.{case["export"]}']
    assert not event['pending'] and event['last_error'] == POISON and event['arguments'] == arguments
    if case['error']:
        assert event['error'] == execution['error'] == case['error']
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        assert event['result'] is None and not execution['artifacts']
        return dict(case=directory.name, identity=list(identity(case)), error=event['error'])
    assert event['error'] is None and execution['error'] is None
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    expected_bytes = None
    if case['arena'] is not None:
        expected_bytes = bytes.fromhex(case['arena']).ljust(SIZE, b'\0')
    elif case['payload'] is not None:
        expected_bytes = bytes.fromhex(case['payload'])
    if case['export'] == 'VariantInit':
        assert event['result'] is None
    elif expected_bytes is None:
        assert event['result'] == 0
    else:
        assert event['result'] >= 4
    digest = None
    if expected_bytes is not None:
        digest = hashlib.sha256(expected_bytes).hexdigest()
        artifact, = execution['artifacts']
        assert artifact['sha256'] == digest and artifact['size'] == len(expected_bytes)
        assert any(entry['kind'] == 'guest_file' and entry['guest_path'].lower() == MEMORY_PATH.lower()
                   for entry in artifact['observations'])
    else:
        assert not execution['artifacts']
    return dict(case=directory.name, identity=list(identity(case)), memory_sha256=digest)


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in controls().items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        image, _ = program(case, header)
        sample.write_bytes(image)
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        process = subprocess.run(
            [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
             '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120,
        )
        (directory / 'stdout').write_bytes(process.stdout)
        (directory / 'stderr').write_bytes(process.stderr)
        assert process.returncode == (1 if case['error'] else 0), (name, process.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-oleaut32-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    observed = [observe(root, output / name, case, headers[case['width']])
                for name, case in cases.items()]
    paths = {ROOT / SOURCE, ROOT / READER, INVENTORY, DECISION, REVIEW, *template_paths(root).values()}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    identities = sorted(set(map(identity, cases.values())))
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in identities], controls=observed,
                    artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    path = proof_path(root)
    if check:
        assert document == load(path), 'OLE Automation semantic proof differs'
    else:
        assert not path.exists(), 'Preserve sealed evidence'
        atomic_write(path, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(observed), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    policy = load(DECISION)
    cases_by_identity = {}
    for name, case in controls().items():
        cases_by_identity.setdefault(identity(case), {})[name] = case
    changes = {
        'SysAllocString': ('Return null for a null source, allocate a zero-length BSTR for an empty source, '
                           'and reject malformed UTF-16.'),
        'SysAllocStringLen': ('Use the requested number of raw UTF-16 units, preserve embedded nulls, '
                              'handle empty input and enforce the modeled allocation bound.'),
    }
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in cases_by_identity:
            continue
        cases = cases_by_identity[key]
        case = next(iter(cases.values()))
        argc, ordinal, return_type = EXPORTS[case['export']]
        assert {source['ordinal'] for source in row['reference_sources']} == {ordinal}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == 'stdcall' and dispatch['argc'] == argc
        assert dispatch['return_type'] == return_type
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        change = changes.get(case['export'])
        claim.update(semantic_status='verified_intentional_change' if change else 'verified_model',
                     submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'frozen-oleaut32-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Pinned callback bytes and explicit Rust behavior checked through submitted PE imports',
                         baseline=record(ROOT / SOURCE),
                         limits=dict(allocation_units=1 << 20, arena_bytes=SIZE, max_instructions=BUDGET),
                         tests=list(cases),
                         negative_controls=[name for name, vector in cases.items()
                                            if vector['error'] or vector['label'] in ('null', 'null-counted', 'empty')],
                         artifacts=[record(path) for path in (proof_path(root), ROOT / SOURCE, REVIEW, DECISION)],
                     )])
        if change:
            claim['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                               policy=record(DECISION), change=change)
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(cases_by_identity) == 12
    return claims


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--source-index', type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ('run', 'seal', 'check'):
        modes.add_argument(f'--{mode}', action='store_true')
    args = parser.parse_args()
    if args.run:
        build_gate(args.root.resolve(), args.source_index.resolve())
        run(args.root.resolve())
    else:
        seal(args.root.resolve(), args.source_index.resolve(), check=args.check)
