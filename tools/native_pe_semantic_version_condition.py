"""Qualify frozen version-condition mask packing through both submitted ABIs."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, POISON, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe, packed
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = next(path for path in Path(__file__).resolve().parents if (path / 'Cargo.toml').is_file())
INVENTORY = ROOT / 'rust/api-parity/legacy-inventory.json'
CPU = 'src/emumee/cpu.py'
PACKER = 'src/emumee/version_verify.py'
KERNEL_SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
REVIEW = ROOT / 'docs/native-pe/version-condition-contracts.md'
PROFILE = 'emumee.native-semantic.version-condition.v1'
OUTPUT = 'semantic-version-condition'
EXPORT = 'VerSetConditionMask'
MARKER = 1 << 63
HELPERS = ('SetLastError', 'GetLastError')
VECTORS = (
    (0, 2, 3, MARKER | 24),
    (0x100000007, 1, 5, MARKER | 0x100000007),
    (0x123456789a, 0, 3, 0x123456789a),
    (7, 2, 0, MARKER | 7),
    (0, 0x82, 0x0b, MARKER | (3 << 21)),
    (0xffff_ffff_0000_0000, 1, 1, 0xffff_ffff_0000_0001),
    (0, 1 << 20, 1, MARKER | (1 << 60)),
    (0x55, 1 << 21, 7, 0x55),
    (0x11, 0x80000001, 3, 0x11),
)


def frozen_controls():
    inventory = load(INVENTORY)
    namespace = {'e_arch': SimpleNamespace(X86_REG_EDX='edx')}
    for source, names in ((PACKER, ('set_condition',)),
                          (CPU, ('_condition_args', '_ver_set_condition_mask'))):
        raw = (ROOT / source).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == inventory['sources'][source]
        nodes = [node for node in ast.walk(ast.parse(raw))
                 if isinstance(node, ast.FunctionDef) and node.name in names]
        assert len(nodes) == len(names)
        for node in nodes:
            node.decorator_list.clear()
        exec(compile(ast.Module(body=nodes, type_ignores=[]), source, 'exec'), namespace)
    host = SimpleNamespace(_condition_args=namespace['_condition_args'])
    results = {}
    for width, architecture in ((4, 'x86'), (8, 'x64')):
        for module in ('kernel32', 'ntdll'):
            vectors = []
            for mask, types, condition, expected in VECTORS:
                args = [mask & 0xffffffff, mask >> 32, types, condition] if width == 4 else [mask, types, condition]
                registers = {}
                emu = SimpleNamespace(get_ptr_size=lambda: width, reg_write=registers.__setitem__)
                result = namespace['_ver_set_condition_mask'](host, emu, f'{module}.{EXPORT}', None, args)
                if width == 4:
                    result |= registers['edx'] << 32
                assert result == expected
                vectors.append(dict(arguments=args, result=result))
            results[f'{architecture}-{module}'] = dict(module=module, export=EXPORT, width=width,
                                                       architecture=architecture, vectors=vectors)
    return results


def identity(case):
    return case['module'], EXPORT, 'function', case['architecture']


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    for vector in case['vectors']:
        probe.call(0, [POISON])
        probe.call(len(HELPERS), vector['arguments'])
        expected = vector['result']
        probe.expect(expected if probe.wide else expected & 0xffffffff, pointer=True)
        if not probe.wide:
            probe.code += b'\x81\xfa' + packed(expected >> 32, 4) + bytes.fromhex('7401cc')
        probe.call(1, [])
        probe.expect(POISON)
    return probe.finish()


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == program(case, header)
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    events = [event for event in execution['api_events'] if event['api'] == f'{case["module"]}.{EXPORT}']
    for event, vector in zip(events, case['vectors'], strict=True):
        assert event['arguments'] == vector['arguments'] and event['result'] == vector['result']
        assert event['last_error'] == POISON and event['error'] is None and not event['pending']
    return dict(case=directory.name, identity=list(identity(case)), vectors=case['vectors'])


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in frozen_controls().items():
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
        assert process.returncode == 0, (name, process.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-version-condition-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = frozen_controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    observed = [observe(root, output / name, case, headers[case['width']])
                for name, case in cases.items()]
    paths = {ROOT / CPU, ROOT / PACKER, ROOT / KERNEL_SOURCE, INVENTORY, REVIEW, *template_paths(root).values()}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in sorted(map(identity, cases.values()))],
                    controls=observed, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    path = proof_path(root)
    if check:
        assert document == load(path), 'Version-condition semantic proof differs'
    else:
        assert not path.exists(), 'Preserve sealed evidence'
        atomic_write(path, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(cases), controls=len(observed), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    cases = {identity(case): name for name, case in frozen_controls().items()}
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in cases:
            continue
        sources = {CPU, KERNEL_SOURCE} if row['module'] == 'kernel32' else {CPU}
        assert {ref['source'] for ref in row['reference_sources']} == sources
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        argc = 4 if row['architecture'] == 'x86' else 3
        assert (dispatch['argc'], dispatch['convention'], dispatch['return_type']) == (argc, 'stdcall', 'u64')
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_model', submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'frozen-version-condition-{row["module"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Frozen CPU hook, bit packer and both ABI return registers',
                         baseline=record(ROOT / PACKER), limits=dict(max_instructions=BUDGET, result_bits=64),
                         tests=[cases[key]], negative_controls=['Empty type mask', 'Out-of-bounds type slot'],
                         artifacts=[record(path) for path in (proof_path(root), REVIEW, ROOT / CPU, ROOT / PACKER)],
                     )])
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(cases) == 4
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
