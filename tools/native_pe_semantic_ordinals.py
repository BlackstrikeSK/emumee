"""Qualify the two frozen return-only ordinals through the submitted PE route."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from native_pe_legacy_literals import MANIFEST, review
from native_pe_m6 import build_gate
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_staging_seal import binding
from native_pe_winstrings_guest import Probe, packed
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = 'semantic-ordinals'
PROFILE = 'emumee.native-semantic.literal-ordinals.v1'
TEST = 'api::user_providers::tests::frozen_ordinals_match_named_provider_addresses_and_dispatch_metadata'
REVIEW = ROOT / 'docs/native-pe/frozen-ordinal-contracts.md'
TARGETS = {'msi32': ('MsiDatabaseMergeA', 29), 'sfc': ('SfcTerminateWatcherThread', 2)}
HELPERS = ('VirtualAlloc', 'SetLastError', 'GetLastError', 'GetModuleHandleA', 'GetProcAddress',
           'CreateFileA', 'WriteFile', 'CloseHandle')
BASE, SIZE, BUDGET, TIMEOUT_US, POISON = 0x26000000, 65536, 10000, 30000000, 0x12345678
MEMORY_PATH = r'C:\Users\Alex\Downloads\ordinal-memory.bin'
ZERO_HASH = hashlib.sha256(bytes(SIZE)).hexdigest()


def controls():
    cases = {}
    for row in review()['contracts']:
        target = TARGETS.get(row['module'])
        if target is None or row['export'] != target[0]:
            continue
        ordinal = target[1]
        assert {ref['ordinal'] for ref in row['reference_sources']} == {ordinal}
        assert row['oracle_value'] == 0
        width = 4 if row['architecture'] == 'x86' else 8
        variants = (('arena', BASE, None), ('poison', (1 << (8 * width)) - 1, None),
                    ('missing-before', BASE, ordinal - 1), ('missing-after', BASE, ordinal + 1))
        for label, arg, unknown in variants:
            name = f'{row["architecture"]}-{row["module"]}-{ordinal}-{label}'
            cases[name] = dict(module=row['module'], export=row['export'], ordinal=ordinal,
                               architecture=row['architecture'], width=width, label=label,
                               arguments=[arg] * row['argc'], unknown=unknown)
    assert len(cases) == 16
    return cases


def identity(case):
    return case['module'], f'#{case["ordinal"]}', 'function', case['architecture']


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    # Both the original and first thunk carry an actual ordinal import.
    slot = probe.slots[len(HELPERS)]
    thunk = packed((1 << (8 * probe.width - 1)) | case['ordinal'], probe.width)
    for table in (0x2080, 0x2180):
        probe.write(table + slot * probe.width, thunk)

    module, handle, count = (probe.base + rva for rva in (0x3400, 0x3410, 0x3420))
    module_name = probe.blob((case['module'] + '.dll').encode('ascii') + b'\0')
    function_name = probe.blob(case['export'].encode('ascii') + b'\0')
    path = probe.blob(MEMORY_PATH.encode('ascii') + b'\0')
    if case['unknown'] is not None:
        probe.call(3, [module_name])
        probe.save(module)
        probe.call(4, [(module,), case['unknown']])
        return probe.finish()
    probe.call(0, [BASE, SIZE, 0x3000, 4])
    probe.expect(BASE, pointer=True)
    probe.call(1, [POISON])
    probe.call(len(HELPERS), case['arguments'])
    probe.expect(0)
    probe.call(2, [])
    probe.expect(POISON)
    probe.call(3, [module_name])
    probe.save(module)
    probe.call(4, [(module,), case['ordinal']])
    probe.call(4, [(module,), function_name])
    probe.call(5, [path, 0x40000000, 0, 0, 2, 0x80, 0])
    probe.save(handle)
    probe.call(6, [(handle,), BASE, SIZE, count, 0])
    probe.expect(1)
    probe.call(7, [(handle,)])
    probe.expect(1)
    return probe.finish()


def check_case(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    source = directory / 'sample.exe'
    assert source.read_bytes() == program(case, header)
    receipt = load(root / 'bundle/rust-worker-build.json')
    if case['unknown'] is not None:
        execution = check_submitted(directory, source, case['architecture'], receipt, None)
        event, = [item for item in execution['api_events'] if item['api'] == 'kernel32.GetProcAddress']
        reason = (f'Unmodeled synthetic provider export: {case["module"]}.dll!'
                  f'Ordinal {{ ordinal: {case["unknown"]} }}; Windows export availability is not established')
        assert execution['error'] == event['error'] == reason
        assert event['arguments'][1] == case['unknown'] and event['result'] is None and not event['pending']
        assert execution['guest_entry_return'] is None and not execution['artifacts']
        return dict(case=directory.name, identity=list(identity(case)), refused=case['unknown'])
    execution = check_submitted(directory, source, case['architecture'], receipt, MEMORY_PATH)
    events = execution['api_events']
    event, = [item for item in events if item['effect'] == 'frozen_legacy_placeholder']
    assert event['api'] == f'{case["module"]}.{case["export"]}'
    assert event['arguments'] == case['arguments'] and event['result'] == 0
    assert not event['pending'] and event['error'] is None and event['last_error'] == POISON
    lookup = [item for item in events if item['api'] == 'kernel32.GetProcAddress']
    numbered, named = lookup
    assert numbered['arguments'][1] == case['ordinal']
    assert numbered['result'] != 0 and named['result'] == numbered['result']
    return dict(case=directory.name, identity=list(identity(case)), arena_sha256=ZERO_HASH,
                named_and_ordinal_address_equal=True)


def check_submitted(directory, source, architecture, receipt, memory_path):
    output = directory / 'run'
    manifest = binding(output, source)
    assert manifest['bundle_receipt'] == receipt
    assert manifest['source_tree_sha256'] == receipt['source_tree_sha256']
    request = manifest['result']['input_receipt']
    assert request['max_instructions'] == BUDGET and request['timeout_us'] == TIMEOUT_US
    assert request['module_name'] == source.name and not request['staged'] and not request['arguments']
    execution = manifest['result']['execution']
    assert execution['architecture'] == architecture and execution['api_events_omitted'] == 0
    assert execution['configuration']['initialized'] and not execution['configuration']['generated_only']
    assert 0 < execution['instruction_count'] <= BUDGET
    if memory_path is not None:
        assert execution['error'] is None and execution['completion_reason'] == 'entry_return'
        assert execution['guest_entry_return'] == 1
        arena, = [item for item in execution['artifacts'] if any(
            entry['kind'] == 'guest_file' and entry['guest_path'].lower() == memory_path.lower()
            for entry in item['observations']
        )]
        assert arena['size'] == SIZE and arena['sha256'] == ZERO_HASH
    job = load(output / 'general-job-profile.json')
    assert job['profile'] == 'submitted_user_1024_v1' and job['cleanup'] == 'restored'
    assert job['active_process_limit'] == 1 and job['network_capabilities'] == 0
    assert 0 < job['peak_process_memory_bytes'] <= job['process_memory_bytes'] == 1024**3
    stop = load(output / 'worker-stop.json')
    assert stop['cleanup'] == 'restored' and stop['worker']['reason'] == 'exited' and stop['worker']['exit_code'] == 0
    return execution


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
        assert process.returncode == int(case['unknown'] is not None), (name, process.stderr)
        check_case(root, directory, case, headers[case['width']])
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-ordinals-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    source_test(index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir() if path.is_dir()} == set(cases)
    observed = [check_case(root, output / name, case, headers[case['width']])
                for name, case in cases.items()]
    paths = {MANIFEST, REVIEW, *template_paths(root).values()}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    identities = sorted({identity(case) for case in cases.values()})
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in identities], controls=observed, tests=[TEST],
                    artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert load(destination) == document, 'Ordinal proof differs'
    else:
        assert not destination.exists(), 'Preserve sealed evidence'
        atomic_write(destination, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(observed), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish ordinals through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    cases = controls()
    claims = []
    for row in ledger['entries']:
        related = [(name, case) for name, case in cases.items() if identity(case) == contract_key(row)]
        if not related:
            continue
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['legacy_placeholder'] is True
        assert dispatch['return_type'] == 'u32' and dispatch['convention'] == 'stdcall'
        assert {len(case['arguments']) for _, case in related} == {dispatch['argc']}
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_legacy_placeholder', submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'ordinal-{row["module"]}-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Frozen named handler body and exact ordinal declaration; return, guest bytes, ABI and adjacent refusals',
                         baseline=record(MANIFEST), limits=dict(arena_bytes=SIZE, max_instructions=BUDGET),
                         tests=[TEST, *(name for name, _ in related)],
                         negative_controls=['Poison arguments', 'Adjacent unknown ordinals'],
                         artifacts=[record(path) for path in (proof_path(root), MANIFEST, REVIEW)],
                     )])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == 4
    return claims


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--source-index', required=True, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--seal', action='store_true')
    mode.add_argument('--check', action='store_true')
    options = parser.parse_args()
    root, index = options.root.resolve(), options.source_index.resolve()
    if options.seal or options.check:
        seal(root, index, check=options.check)
    else:
        run(root, index)
