"""Check the existing guest pointer and heap-information policies against frozen handlers."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION, MAPPING, MAPPING_HASH
from native_pe_semantic_ordinals import BASE, SIZE, BUDGET, TIMEOUT_US, POISON, ZERO_HASH, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = Path(__file__).resolve().parents[1]
SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
REVIEW = ROOT / 'docs/native-pe/allocation-query-contracts.md'
OUTPUT = 'semantic-allocation-queries'
PROFILE = 'emumee.native-semantic.allocation-queries.v1'
EXPORTS = {'IsBadReadPtr', 'IsBadWritePtr', 'HeapSetInformation'}
TEST = 'win_alloc_tests::m5_address_probes_and_region_queries_report_actual_guest_backing'
HELPERS = ('VirtualAlloc', 'VirtualProtect', 'SetLastError', 'GetLastError',
           'CreateFileA', 'WriteFile', 'CloseHandle')
MEMORY_PATH = r'C:\Users\Alex\Downloads\allocation-query-memory.bin'


def frozen_callbacks():
    inventory = load(ROOT / 'rust/api-parity/legacy-inventory.json')
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    assert hashlib.sha256((ROOT / MAPPING).read_bytes()).hexdigest() == MAPPING_HASH
    declarations = {row['export']: row for row in inventory['entries']
                    if row['module'] == 'kernel32' and row['export'] in EXPORTS}
    assert set(declarations) == EXPORTS
    functions = [node for node in ast.walk(ast.parse(raw)) if isinstance(node, ast.FunctionDef)
                 and node.name in EXPORTS and node.lineno == declarations[node.name]['line']]
    assert len(functions) == len(EXPORTS)
    for function in functions:
        function.decorator_list = []
        for argument in function.args.args:
            argument.annotation = None
    namespace = {}
    exec(compile(ast.Module(body=functions, type_ignores=[]), SOURCE, 'exec'), namespace)
    return {name: namespace[name] for name in declarations}


def pointer_vectors(export, width):
    end = BASE + SIZE
    return (
        ('read-write', [BASE, 4], 4, 0, POISON),
        ('empty', [BASE, 0], 4, 1, POISON),
        ('null', [0, 4], 4, 1, POISON),
        ('unmapped', [end, 4], 4, 1, POISON),
        ('gap-between-endpoints', [end - 1, SIZE + 2], 4, 1, POISON),
        ('last-byte', [end - 1, 1], 4, 0, POISON),
        ('range-overflow', [(1 << (8 * width)) - 1, 2], 4, 1, POISON),
        ('read-only', [BASE, 4], 2, int(export == 'IsBadWritePtr'), POISON),
        ('no-access', [BASE, 4], 1, 1, POISON),
        ('restored', [BASE, 4], 4, 0, POISON),
    )


def information_vectors():
    return (
        ('compatibility', [0, 0, BASE, 4], 4, 1, 0),
        ('termination', [0, 1, 0, 0], 4, 1, 0),
        ('optimize', [0, 2, BASE, 8], 4, 1, 0),
        ('unknown-class', [0, 3, 0, 0], 4, 0, 87),
        ('unknown-heap', [1, 1, 0, 0], 4, 0, 87),
        ('wrong-size', [0, 0, BASE, 8], 4, 0, 87),
        ('required-null', [0, 1, BASE, 0], 4, 0, 87),
        ('null-information', [0, 0, 0, 4], 4, 0, 87),
        ('read-only', [0, 0, BASE, 4], 2, 1, 0),
        ('no-access', [0, 0, BASE, 4], 1, 0, 87),
        ('restored', [0, 0, BASE, 4], 4, 1, 0),
    )


def controls():
    result = {}
    for export, frozen in sorted(frozen_callbacks().items()):
        for width, arch in ((4, 'x86'), (8, 'x64')):
            # The frozen address predicate asks whether either endpoint is
            # mapped or reserved, independent of CPU access permissions.
            emu = SimpleNamespace(is_address_valid=lambda address:
                BASE <= address < BASE + SIZE or BASE + 2 * SIZE <= address < BASE + 3 * SIZE)
            vectors = information_vectors() if export == 'HeapSetInformation' else pointer_vectors(export, width)
            rows = [dict(label=label, arguments=args, protection=protection, expected=expected,
                         last_error=error, legacy=int(frozen(None, emu, args)), legacy_last_error=POISON)
                    for label, args, protection, expected, error in vectors]
            result[f'{arch}-{export}'] = dict(module='kernel32', export=export, width=width,
                                             architecture=arch, vectors=rows)
    return result


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    old, handle, count = (probe.base + rva for rva in (0x3400, 0x3410, 0x3420))
    path = probe.blob(MEMORY_PATH.encode('ascii') + b'\0')
    for address in (BASE, BASE + 2 * SIZE):
        probe.call(0, [address, SIZE, 0x3000, 4])
        probe.expect(address, pointer=True)
    protection = 4
    for row in case['vectors']:
        if row['protection'] != protection:
            protection = row['protection']
            probe.call(1, [BASE, SIZE, protection, old])
            probe.expect(1)
        probe.call(2, [POISON])
        probe.call(len(HELPERS), row['arguments'])
        probe.expect(row['expected'])
        probe.call(3, [])
        probe.expect(row['last_error'])
    assert protection == 4
    probe.call(4, [path, 0x40000000, 0, 0, 2, 0x80, 0])
    probe.save(handle)
    probe.call(5, [(handle,), BASE, SIZE, count, 0])
    probe.expect(1)
    probe.call(6, [(handle,)])
    probe.expect(1)
    return probe.finish()


def check_case(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    source = directory / 'sample.exe'
    assert source.read_bytes() == program(case, header)
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, source, case['architecture'], receipt, MEMORY_PATH)
    events = [item for item in execution['api_events'] if item['api'] == f'kernel32.{case["export"]}']
    for event, row in zip(events, case['vectors'], strict=True):
        assert event['arguments'] == row['arguments']
        assert event['result'] == row['expected'] and event['last_error'] == row['last_error']
        assert event['error'] is None and not event['pending']
    return dict(case=directory.name, identity=list(identity(case)), vectors=case['vectors'],
                arena_sha256=ZERO_HASH)


def source_test(index):
    run, = [row for row in load(index)['runs'] if row['suite'] == 'rust-tests']
    assert run['exit_code'] == 0
    assert f'test {TEST} ... ok' in (ROOT / run['log']).read_text(encoding='utf-8')


def run(root, index):
    build_gate(root, index)
    source_test(index)
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in controls().items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        sample.write_bytes(program(case, headers[case['width']]))
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        process = subprocess.run(
            [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
             '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120,
        )
        (directory / 'stdout').write_bytes(process.stdout)
        (directory / 'stderr').write_bytes(process.stderr)
        assert process.returncode == 0, (name, process.stderr)
        check_case(root, directory, case, headers[case['width']])
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-allocation-queries-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    source_test(index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir() if path.is_dir()} == set(cases)
    observed = [check_case(root, output / name, case, headers[case['width']])
                for name, case in cases.items()]
    paths = {ROOT / SOURCE, ROOT / MAPPING, REVIEW, DECISION, *template_paths(root).values()}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in sorted(map(identity, cases.values()))],
                    controls=observed, tests=[TEST], artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    path = proof_path(root)
    if check:
        assert load(path) == document, 'Allocation query proof differs'
    else:
        assert not path.exists(), 'Preserve sealed evidence'
        atomic_write(path, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(cases), controls=len(observed), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish allocation queries through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    policy = load(DECISION)
    cases = {identity(case): (name, case) for name, case in controls().items()}
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in cases:
            continue
        name, case = cases[key]
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['return_type'] == 'u32'
        assert dispatch['convention'] == 'stdcall'
        assert {len(vector['arguments']) for vector in case['vectors']} == {dispatch['argc']}
        change = ('Validate the class, heap and information buffer before acknowledging it, with explicit last-error results.'
                  if row['export'] == 'HeapSetInformation'
                  else 'Validate permissions across the full range, preserving last error.')
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified',
                     accepted_deviation=dict(decision=policy['decision'], date=policy['date'],
                                             policy=record(DECISION), change=change),
                     behavioral_evidence=[dict(
                         id=f'allocation-query-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Pinned frozen handlers and explicit expectations for the retained guest allocation behavior',
                         baseline=record(ROOT / SOURCE), limits=dict(arena_bytes=SIZE, max_instructions=BUDGET),
                         tests=[TEST, name], negative_controls=['Unmapped or inaccessible input', 'Rejected arguments'],
                         artifacts=[record(path) for path in (proof_path(root), ROOT / SOURCE, ROOT / MAPPING, REVIEW, DECISION)],
                     )])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(cases) == 6
    return claims


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--source-index', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--seal', action='store_true')
    mode.add_argument('--check', action='store_true')
    options = parser.parse_args()
    root, index = options.root.resolve(), options.source_index.resolve()
    if options.seal or options.check:
        seal(root, index, check=options.check)
    else:
        run(root, index)
