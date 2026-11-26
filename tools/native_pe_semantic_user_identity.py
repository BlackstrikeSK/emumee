"""Check frozen pointer helpers and guest identity contracts against submitted runs."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_m3 import verify as verify_bootstrap
from native_pe_m4 import verify as verify_thread_run
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BASE, SIZE, BUDGET, TIMEOUT_US, POISON, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = next(path for path in Path(__file__).resolve().parents if (path / 'Cargo.toml').is_file())
INVENTORY = ROOT / 'rust/api-parity/legacy-inventory.json'
REVIEW = ROOT / 'docs/native-pe/user-identity-contracts.md'
SOURCES = {module: f'.venv/Lib/site-packages/speakeasy/winenv/api/usermode/{module}.py'
           for module in ('kernel32', 'ntdll')}
NATIVE = 'src/emumee/native.py'
PROFILE = 'emumee.native-semantic.user-identity.v1'
OUTPUT = 'semantic-user-identity'
MEMORY_PATH = r'C:\Users\Alex\Downloads\user-identity-control.bin'
HELPERS = ('VirtualAlloc', 'SetLastError', 'CreateFileA', 'WriteFile', 'CloseHandle')
POINTERS = {'kernel32': ('EncodePointer', 'DecodePointer'), 'ntdll': ('RtlEncodePointer', 'RtlDecodePointer')}
ZERO_ARGUMENTS = ('GetCurrentProcess', 'GetCurrentProcessId', 'GetCurrentThreadId',
                  'GetLastError')
BOOTSTRAP = ('exe', 'Basic', 'default')
THREAD_RUNS = ('process-state-isolation', 'actual-Quantum', 'worker-process-detach-owner')


def frozen_callbacks():
    inventory = load(INVENTORY)
    callbacks = {}
    for module, source in SOURCES.items():
        raw = (ROOT / source).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == inventory['sources'][source]
        names = (*POINTERS[module], *ZERO_ARGUMENTS) if module == 'kernel32' else POINTERS[module]
        lines = {row['export']: row['line'] for row in inventory['entries']
                 if row['module'] == module and row['source'] == source and row['export'] in names}
        assert set(lines) == set(names)
        functions = []
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.FunctionDef) and node.name in lines and node.lineno == lines[node.name]:
                node.decorator_list.clear()
                for argument in node.args.args:
                    argument.annotation = None
                functions.append(node)
        namespace = {'windefs': SimpleNamespace(ERROR_SUCCESS=0)}
        exec(compile(ast.Module(body=functions, type_ignores=[]), source, 'exec'), namespace)
        callbacks.update({(module, export): namespace[export] for export in names})
    native = (ROOT / NATIVE).read_bytes()
    assert hashlib.sha256(native).hexdigest() == inventory['sources'][NATIVE]
    declaration, = [row for row in inventory['entries']
                    if row['source'] == NATIVE and row['module'] == 'kernel32'
                    and row['export'] == 'GetCurrentProcessId']
    registrations = [node for node in ast.walk(ast.parse(native))
                     if isinstance(node, ast.Call) and node.lineno == declaration['line']
                     and isinstance(node.func, ast.Attribute) and node.func.attr == 'add_api_hook']
    registration, = registrations
    callback, dll, export = registration.args
    assert isinstance(callback, ast.Lambda)
    assert (ast.literal_eval(dll), ast.literal_eval(export)) == ('kernel32', 'GetCurrentProcessId')
    effective = eval(compile(ast.Expression(callback), NATIVE, 'eval'), {})
    assert effective(SimpleNamespace(get_current_process=lambda: None), None, None, []) == 0

    def process_id(_handler, emu, args):
        return effective(emu, 'GetCurrentProcessId', None, args)

    callbacks['kernel32', 'GetCurrentProcessId'] = process_id
    return callbacks


def oracle_env(maximum, pid=1024, tid=1, last_error=POISON):
    env = SimpleNamespace(last_error=last_error, get_max_int=lambda: maximum,
                          get_current_process=lambda: SimpleNamespace(pid=pid),
                          get_current_thread=lambda: SimpleNamespace(id=tid))
    env.get_last_error = lambda: env.last_error
    env.set_last_error = lambda value: setattr(env, 'last_error', value)
    return env


def controls():
    result = {}
    callbacks = frozen_callbacks()
    for width, arch in ((4, 'x86'), (8, 'x64')):
        maximum = (1 << (width * 8)) - 1
        for (module, export), frozen in callbacks.items():
            if export in POINTERS[module]:
                values = (0, 1, BASE, BASE+1, 0x12345678, (maximum >> 1)+1, maximum-1, maximum)
                arguments = [[value] for value in values]
                expected_type = 'pointer'
            else:
                arguments = [[], []]
                expected_type = 'pointer' if export == 'GetCurrentProcess' else 'u32'
            env = oracle_env(maximum)
            legacy = [int(frozen(env, env, args)) & maximum for args in arguments]
            if export == 'GetLastError':
                assert legacy == [POISON, 0] and env.last_error == 0
                expected = [POISON, POISON]
            else:
                assert env.last_error == POISON
                expected = legacy
            result[f'{arch}-{module}-{export}'] = dict(
                module=module, export=export, architecture=arch, width=width, return_type=expected_type,
                arguments=arguments, expected=expected, legacy=legacy, legacy_last_error=env.last_error,
            )
    return result


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    probe.call(0, [BASE, SIZE, 0x3000, 4])
    probe.expect(BASE, pointer=True)
    probe.call(1, [POISON])
    for args, expected in zip(case['arguments'], case['expected'], strict=True):
        probe.call(len(HELPERS), args)
        probe.expect(expected, pointer=case['return_type'] == 'pointer')
    path = probe.blob(MEMORY_PATH.encode('ascii') + b'\0')
    handle, written = (probe.base + rva for rva in (0x3410, 0x3420))
    probe.call(2, [path, 0x40000000, 0, 0, 2, 0x80, 0])
    probe.save(handle)
    probe.call(3, [(handle,), BASE, SIZE, written, 0])
    probe.expect(1)
    probe.call(4, [(handle,)])
    probe.expect(1)
    return probe.finish()


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == program(case, header)
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, MEMORY_PATH)
    calls = [event for event in execution['api_events'] if event['api'] == f'{case["module"]}.{case["export"]}']
    for event, args, expected in zip(calls, case['arguments'], case['expected'], strict=True):
        assert event['arguments'] == args and event['result'] == expected and event['last_error'] == POISON
        assert event['error'] is None and not event['pending']
    return dict(case=directory.name, identity=list(identity(case)), values=case['expected'])


def identity_observations(root):
    observed = []
    paths = set()
    callbacks = frozen_callbacks()
    for arch in ('X86', 'X64'):
        verify_bootstrap(root, arch, *BOOTSTRAP)
        bootstrap_label = f'{arch}-bootstrap-Basic-exe-default'
        paths.update((root / 'fixtures-final' / bootstrap_label).rglob('*'))
        paths.update((root / 'bootstrap' / bootstrap_label).rglob('*'))
        for kind in THREAD_RUNS:
            label = f'{arch}-m4-{kind}'
            fixture = root / 'fixtures-final' / label
            verify_thread_run(root, fixture)
            run = root / 'm4' / label
            paths.update(fixture.rglob('*'))
            paths.update(run.rglob('*'))
            execution = load(run / 'manifest.json')['result']['execution']
            calls = execution['api_events']
            if kind == 'actual-Quantum':
                parent, thread = [event for event in calls if event['api'] == 'kernel32.GetLastError']
                assert (parent['thread_id'], parent['result'], parent['last_error']) == (1, 0, 0)
                assert (thread['thread_id'], thread['result'], thread['last_error']) == (2, 222, 222)
                observed.append(dict(case=label, parent=parent['result'], worker=thread['result']))
                continue
            for export, field in (('GetCurrentProcessId', 'process_id'), ('GetCurrentThreadId', 'thread_id')):
                events = [event for event in calls if event['api'] == f'kernel32.{export}']
                if kind == 'worker-process-detach-owner' and field == 'process_id':
                    assert not events
                    continue
                event, = events
                env = oracle_env(0, pid=event['process_id'], tid=event['thread_id'],
                                 last_error=event['last_error'])
                assert event['result'] == event[field] == callbacks['kernel32', export](env, env, [])
                assert event['result'] != (1024 if field == 'process_id' else 1)
                assert event['error'] is None and not event['pending']
                observed.append(dict(case=label, export=export, value=event['result']))
    return observed, {path for path in paths if path.is_file()}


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
        assert process.returncode == 0, (name, process.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)
    print(len(identity_observations(root)[0]), 'thread and process observations', flush=True)



def proof_path(root):
    return root / f'qualified-semantic-user-identity-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    observations = [observe(root, output / name, case, headers[case['width']])
                    for name, case in cases.items()]
    scheduled, paths = identity_observations(root)
    paths.update({ROOT / source for source in SOURCES.values()})
    paths.update({ROOT / NATIVE, INVENTORY, DECISION, REVIEW, *template_paths(root).values()})
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in sorted(map(identity, cases.values()))],
                    controls=observations, scheduled=scheduled,
                    artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    path = proof_path(root)
    if check:
        assert document == load(path), 'Pointer and identity semantic proof differs'
    else:
        assert not path.exists(), 'Preserve sealed evidence'
        atomic_write(path, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(cases), controls=len(observations), scheduled=len(scheduled),
                          fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    policy = load(DECISION)
    cases = {identity(case): (name, case) for name, case in controls().items()}
    claims = []
    scheduled_tests = {
        'GetCurrentProcessId': ['Child process identity versus root bootstrap'],
        'GetCurrentThreadId': ['Child primary thread and root-created thread versus root bootstrap'],
        'GetLastError': ['Distinct retained errors across a scheduled thread switch'],
    }
    negatives = {
        'GetCurrentProcess': ['Architecture-width all-ones pseudohandle'],
        'GetCurrentProcessId': ['Child process has a distinct ID'],
        'GetCurrentThreadId': ['Child primary thread and worker thread have distinct IDs'],
        'GetLastError': ['Second read of the same nonzero slot'],
    }
    for row in ledger['entries']:
        if contract_key(row) not in cases:
            continue
        name, case = cases[contract_key(row)]
        source = SOURCES[row['module']]
        expected_sources = {source, NATIVE} if case['export'] == 'GetCurrentProcessId' else {source}
        assert {item['source'] for item in row['reference_sources']} == expected_sources
        if case['export'] == 'GetCurrentProcessId':
            source = NATIVE
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == 'stdcall' and dispatch['argc'] == len(case['arguments'][0])
        assert dispatch['return_type'] == case['return_type']
        intentional = case['export'] == 'GetLastError'
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change' if intentional else 'verified_model',
                     submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'frozen-user-identity-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Pinned frozen callbacks, exact guest register-width returns, and thread/process observations',
                         baseline=record(ROOT / source),
                         limits=dict(pointer_bytes=case['width'], arena_bytes=SIZE, max_instructions=BUDGET),
                         tests=[name, *scheduled_tests.get(case['export'], [])],
                         negative_controls=negatives.get(case['export'], ['Null and unmapped pointer bits', 'Wrapping width boundary']),
                         artifacts=[record(path) for path in (proof_path(root), ROOT / source, REVIEW, DECISION)],
                     )])
        if intentional:
            claim['accepted_deviation'] = dict(
                decision=policy['decision'], date=policy['date'], policy=record(DECISION),
                change='Read the current thread last-error slot without clearing it.',
            )
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(cases) == 16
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
