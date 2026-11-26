"""Replay the frozen CRT memory helpers against a controlled submitted guest."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BASE, SIZE, BUDGET, TIMEOUT_US, POISON, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = next(path for path in Path(__file__).resolve().parents if (path / 'Cargo.toml').is_file())
INVENTORY = ROOT / 'rust/api-parity/legacy-inventory.json'
SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/msvcrt.py'
WRAPPER = 'src/emumee/virtualprocess.py'
REVIEW = ROOT / 'docs/native-pe/crt-memory-contracts.md'
OUTPUT = 'semantic-crt-memory'
PROFILE = 'emumee.native-semantic.crt-memory.v1'
MAX_TRANSFER = 16 * 1024 * 1024
HELPERS = ('VirtualAlloc', 'WriteProcessMemory', 'SetLastError', 'GetLastError',
           'CreateFileA', 'WriteFile', 'CloseHandle')
MEMORY_PATH = r'C:\Users\Alex\Downloads\crt-memory-control.bin'
SEED = bytes.fromhex('0180003080ffa5c300130540011a0007')
A = BASE
B = BASE + 12
OUT = BASE + 32
BOUND = 'CRT transfer count overflow or bound'
OVERLAP = 'CRT memcpy overlapping regions are outside its defined profile; use memmove'
VECTORS = {
    # (label, arguments, return, changed range, explicit refusal)
    'memcpy': (
        ('copy', [OUT, A, 8], OUT, (32, SEED[:8]), None),
        ('empty', [OUT, A, 0], OUT, None, None),
        ('overlap', [A + 1, A, 5], None, None, OVERLAP),
        ('bounded', [OUT, A, MAX_TRANSFER + 1], None, None, BOUND),
    ),
    'memmove': (
        ('forward-overlap', [A + 2, A, 8], A + 2, (2, SEED[:8]), None),
        ('backward-overlap', [A, A + 2, 8], A, (0, SEED[2:10]), None),
        ('same-address', [A, A, 8], A, None, None),
        ('empty', [OUT, A, 0], OUT, None, None),
        ('bounded', [OUT, A, MAX_TRANSFER + 1], None, None, BOUND),
    ),
    'memset': (
        ('fill', [OUT, 0xa9, 4], OUT, (32, b'\xa9' * 4), None),
        ('truncate', [OUT, 0x1ff, 8], OUT, (32, b'\xff' * 8), None),
        ('empty', [OUT, 0xa9, 0], OUT, None, None),
        ('bounded', [OUT, 0, MAX_TRANSFER + 1], None, None, BOUND),
    ),
    'memcmp': (
        ('positive-after-equal', [A, B, 4], 0x66, None, None),
        ('negative-after-equal', [B, A, 4], (-0x66) & 0xffffffff, None, None),
        ('includes-nul', [A + 2, B + 2, 2], 0x29, None, None),
        ('equal-prefix', [A, B, 1], 0, None, None),
        ('empty', [A, B, 0], 0, None, None),
        ('bounded', [A, B, MAX_TRANSFER + 1], None, None, BOUND),
    ),
}


class FrozenGuest:
    def __init__(self, size):
        self.memory = bytearray(SEED.ljust(size, b'\0'))
        self.events = []
        self.curr_run = SimpleNamespace(error=None)
        self.stopped = False
        self.unsupported = []

    def mem_read(self, address, size):
        start = address - BASE
        assert 0 <= start <= len(self.memory) - size
        return bytes(self.memory[start:start + size])

    def mem_write(self, address, data):
        start = address - BASE
        assert 0 <= start <= len(self.memory) - len(data)
        self.memory[start:start + len(data)] = data

    def get_current_process(self):
        return None


def frozen_callbacks():
    inventory = load(INVENTORY)
    declarations = {row['export']: row['line'] for row in inventory['entries']
                    if row['module'] == 'msvcrt' and row['source'] == SOURCE and row['export'] in VECTORS}
    assert declarations.keys() == VECTORS.keys()
    runtime = {}
    for source, lines in ((SOURCE, declarations), (WRAPPER, {'_bulk_memory_api': None})):
        raw = (ROOT / source).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == inventory['sources'][source]
        for node in ast.walk(ast.parse(raw)):
            if not isinstance(node, ast.FunctionDef) or node.name not in lines:
                continue
            assert lines[node.name] in (None, node.lineno)
            node.decorator_list.clear()
            for argument in node.args.args:
                argument.annotation = None
            exec(compile(ast.Module(body=[node], type_ignores=[]), source, 'exec'),
                 dict(MAX_ARTIFACT=32 * 1024 * 1024), runtime)
    assert set(runtime) == {*VECTORS, '_bulk_memory_api'}
    return runtime


def controls():
    frozen = frozen_callbacks()
    result = {}
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export, vectors in VECTORS.items():
            for label, args, expected, patch, error in vectors:
                # The frozen wrapper accepts counts up to 32 MiB. Only
                # replay in-range vectors to avoid allocating huge controls.
                legacy = None
                if label != 'bounded':
                    guest = FrozenGuest(SIZE)
                    try:
                        value = frozen['_bulk_memory_api'](
                            guest, guest, f'msvcrt.{export}',
                            lambda params: frozen[export](guest, guest, params), args.copy(),
                        )
                        legacy = dict(result=value, sha256=hashlib.sha256(guest.memory).hexdigest())
                    except OverflowError:
                        assert export == 'memset' and label == 'truncate'
                        legacy = dict(error='OverflowError')
                    assert guest.curr_run.error is None and not guest.events and not guest.unsupported
                expected_arena = bytearray(SEED.ljust(SIZE, b'\0'))
                if patch:
                    offset, data = patch
                    expected_arena[offset:offset + len(data)] = data
                name = f'{arch}-{export}-{label}'
                result[name] = dict(module='msvcrt', export=export, width=width, architecture=arch,
                                    label=label, arguments=args, result=expected, error=error, legacy=legacy,
                                    sha256=None if error else hashlib.sha256(expected_arena).hexdigest())
    return result


def identity(case):
    return 'msvcrt', case['export'], 'function', case['architecture']


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    handle, written = (probe.base + rva for rva in (0x3410, 0x3420))
    source = probe.blob(SEED)
    probe.call(0, [BASE, SIZE, 0x3000, 4])
    probe.expect(BASE, pointer=True)
    probe.call(1, [-1, BASE, source, len(SEED), 0])
    probe.expect(1)
    probe.call(2, [POISON])
    probe.call(len(HELPERS), case['arguments'], cdecl=True)
    if case['error']:
        return probe.finish()
    probe.expect(case['result'], pointer=case['export'] != 'memcmp')
    probe.call(3, [])
    probe.expect(POISON)
    path = probe.blob(MEMORY_PATH.encode('ascii') + b'\0')
    probe.call(4, [path, 0x40000000, 0, 0, 2, 0x80, 0])
    probe.save(handle)
    probe.call(5, [(handle,), BASE, SIZE, written, 0])
    probe.expect(1)
    probe.call(6, [(handle,)])
    probe.expect(1)
    return probe.finish()


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == program(case, header)
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    event, = [entry for entry in execution['api_events'] if entry['api'] == f'msvcrt.{case["export"]}']
    assert not event['pending'] and event['last_error'] == POISON
    assert event['arguments'] == case['arguments'] and event['result'] == case['result']
    assert event['error'] == execution['error'] == case['error']
    if case['error']:
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        assert not execution['artifacts']
        return dict(case=directory.name, identity=list(identity(case)), error=event['error'])
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    artifact, = execution['artifacts']
    assert artifact['sha256'] == case['sha256'] and artifact['size'] == SIZE
    assert any(entry['kind'] == 'guest_file' and entry['guest_path'].lower() == MEMORY_PATH.lower()
               for entry in artifact['observations'])
    return dict(case=directory.name, identity=list(identity(case)), sha256=artifact['sha256'])


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in controls().items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header))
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
    return root / f'qualified-semantic-crt-memory-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    observed = [observe(root, output / name, case, headers[case['width']])
                for name, case in cases.items()]
    paths = {ROOT / SOURCE, ROOT / WRAPPER, INVENTORY, REVIEW, DECISION, *template_paths(root).values()}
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
        assert document == load(path), 'CRT memory semantic proof differs'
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
        'memcpy': 'Reject overlapping copies.',
        'memmove': 'Preserve overlapping memmove copies.',
        'memset': 'Convert the value to an unsigned byte before filling.',
        'memcmp': 'Compare all requested bytes and return the first unsigned byte difference.',
    }
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in cases_by_identity:
            continue
        cases = cases_by_identity[key]
        assert {source['source'] for source in row['reference_sources']} == {SOURCE, WRAPPER}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == 'cdecl' and dispatch['argc'] == 3
        assert dispatch['return_type'] == ('u32' if row['export'] == 'memcmp' else 'pointer')
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified',
                     accepted_deviation=dict(decision=policy['decision'], date=policy['date'],
                                             policy=record(DECISION),
                                             change=changes[row['export']] + ' Enforce a 16 MiB transfer bound.'),
                     behavioral_evidence=[dict(
                         id=f'frozen-crt-memory-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Pinned frozen callbacks and wrapper with explicit submitted Rust control vectors',
                         baseline=record(ROOT / SOURCE),
                         limits=dict(transfer_bytes=MAX_TRANSFER, arena_bytes=SIZE, max_instructions=BUDGET),
                         tests=list(cases),
                         negative_controls=[name for name, vector in cases.items()
                                            if vector['error'] or vector['label'] == 'empty'],
                         artifacts=[record(path) for path in (proof_path(root), ROOT / SOURCE, ROOT / WRAPPER,
                                                              REVIEW, DECISION)],
                     )])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(cases_by_identity) == 8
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
