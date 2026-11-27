"""Qualify guest memory and last-error ABIs, BSTR retirement and debugger observations."""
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
from native_pe_winstrings_guest import Probe, packed
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = next(path for path in Path(__file__).resolve().parents if (path / 'Cargo.toml').is_file())
INVENTORY = ROOT / 'rust/api-parity/legacy-inventory.json'
REVIEW = ROOT / 'docs/native-pe/user-memory-void-contracts.md'
PROFILE = 'emumee.native-semantic.user-memory-voids.v1'
OUTPUT = 'semantic-user-memory-voids'
WRAPPER = 'src/emumee/virtualprocess.py'
FROZEN = {module: f'.venv/Lib/site-packages/speakeasy/winenv/api/usermode/{module}.py'
          for module in ('kernel32', 'ntdll', 'oleaut32')}


def void_call(probe, target, arguments):
    probe.call(target, arguments)
    call = probe.code[-6:]
    assert call[:2] == bytes.fromhex('ff15')
    del probe.code[-6:]
    sentinel = 0x456781239acef012 if probe.wide else 0x9acef012
    load_code = bytes.fromhex('48b8' if probe.wide else 'b8') + packed(sentinel, probe.width)
    if probe.wide:
        displacement = int.from_bytes(call[2:], 'little', signed=True)
        call[2:] = packed(displacement - len(load_code), 4)
    probe.code += load_code + call
    probe.expect(sentinel, pointer=True)


BSTR_HELPERS = ('GetModuleHandleA', 'GetProcAddress', 'SetLastError', 'GetLastError', 'IsBadReadPtr')
BSTR_EXPORT = 'SysFreeString'
BSTR_ORDINAL = 6
SCENARIOS = ('valid', 'null', 'bad-underflow', 'bad-zero-prefix', 'double-free')


def bootstrap_string(probe, allocation, pointer):
    module = probe.blob(b'oleaut32.dll\0')
    name = probe.blob(b'SysAllocStringLen\0')
    text = probe.blob(b'o\x00k\x00\0\0')
    probe.call(0, [module])
    probe.save(allocation)
    probe.call(1, [(allocation,), name])
    probe.save(allocation)
    if probe.wide:
        probe.code += b'\x48\xb9' + packed(text, 8)
        probe.code += b'\xba' + packed(2, 4)
        probe.code += b'\x48\xa1' + packed(allocation, 8) + b'\xff\xd0'
    else:
        probe.code += b'\x68' + packed(2, 4) + b'\x68' + packed(text, 4)
        probe.code += b'\xff\x15' + packed(allocation, 4)
    probe.save(pointer)
    probe.call(4, [(pointer,), 6])
    probe.expect(0)


def bstr_program(width, route, scenario, header):
    probe = Probe(dict(module='oleaut32', export=BSTR_EXPORT, width=width), header, helpers=BSTR_HELPERS)
    if route == 'ordinal':
        slot = probe.slots[len(BSTR_HELPERS)]
        value = packed((1 << (width * 8 - 1)) | BSTR_ORDINAL, width)
        for table in (0x2080, 0x2180):
            probe.write(table + slot * width, value)
    allocation, pointer = (probe.base + rva for rva in (0x3400, 0x3410))
    target = len(BSTR_HELPERS)
    if scenario in ('valid', 'double-free'):
        bootstrap_string(probe, allocation, pointer)
        probe.call(2, [POISON])
        void_call(probe, target, [(pointer,)])
        probe.call(4, [(pointer,), 6])
        probe.expect(1)
        probe.call(3, [])
        probe.expect(POISON)
        if scenario == 'double-free':
            void_call(probe, target, [(pointer,)])
    elif scenario == 'null':
        probe.call(2, [POISON])
        void_call(probe, target, [0])
        void_call(probe, target, [0])
        probe.call(3, [])
        probe.expect(POISON)
    else:
        probe.call(2, [POISON])
        void_call(probe, target, [1 if scenario == 'bad-underflow' else 4])
    return probe.finish()


MEMORY_HELPERS = ('VirtualAlloc', 'WriteProcessMemory', 'VirtualProtect', 'SetLastError',
                  'GetLastError', 'CreateFileA', 'WriteFile', 'CloseHandle')
MEMORY_PATH = r'C:\Users\Alex\Downloads\rtl-memory-control.bin'
SEED = bytes(range(1, 49))
BOTH = ('kernel32', 'ntdll')
MEMORY_EXPORTS = ('RtlCopyMemory', 'RtlMoveMemory', 'RtlZeroMemory')


def memory_case(export, label):
    multi = export != 'RtlZeroMemory'
    size = 16 if multi else 10
    source = 8
    destination = {'RtlCopyMemory':32, 'RtlMoveMemory':10, 'RtlZeroMemory':5}[export]
    args = [BASE+destination, BASE+source, size] if multi else [BASE+destination, size]
    changed = bytearray(SEED.ljust(SIZE, b'\0'))
    if label == 'empty':
        args[-1] = 0
    if label == 'destination-readonly':
        error = f'API guest range0x{args[0]:x}+0x{size:x} lacks permission2'
    else:
        error = None
    if label == 'normal':
        changed[destination:destination+size] = SEED[source:source+size] if multi else bytes(size)
    return args, error, hashlib.sha256(changed).hexdigest()


def memory_program(width, module, export, label, header):
    probe = Probe(dict(module=module,export=export,width=width), header, helpers=MEMORY_HELPERS)
    old, handle, written = (probe.base+rva for rva in (0x3400,0x3410,0x3420))
    source = probe.blob(SEED)
    args, error, digest = memory_case(export,label)
    probe.call(0,[BASE,SIZE,0x3000,4])
    probe.expect(BASE,pointer=True)
    probe.call(1,[-1,BASE,source,len(SEED),0])
    probe.expect(1)
    if label == 'destination-readonly':
        probe.call(2,[BASE,SIZE,2,old])
        probe.expect(1)
    probe.call(3,[POISON])
    void_call(probe, len(MEMORY_HELPERS), args)
    if error:
        return probe.finish(), error, digest
    probe.call(4,[])
    probe.expect(POISON)
    path=probe.blob(MEMORY_PATH.encode('ascii')+b'\0')
    probe.call(5,[path,0x40000000,0,0,2,0x80,0])
    probe.save(handle)
    probe.call(6,[(handle,),BASE,SIZE,written,0])
    probe.expect(1)
    probe.call(7,[(handle,)])
    probe.expect(1)
    return probe.finish(), error, digest


def last_error_program(width, header):
    probe = Probe(dict(module='kernel32',export='SetLastError',width=width),header,
                  helpers=('GetLastError',))
    probe.call(0,[])
    probe.expect(0)
    for value in (0xffffffff, 0, 0x12345678):
        void_call(probe, 1, [value])
        probe.call(0,[])
        probe.expect(value)
    return probe.finish()




def debugger_program(width, header):
    probe = Probe(dict(module='kernel32', export='IsDebuggerPresent', width=width), header,
                  helpers=('SetLastError', 'GetLastError'))
    probe.call(0, [POISON])
    for _ in range(2):
        probe.call(2, [])
        probe.expect(0)
        probe.call(1, [])
        probe.expect(POISON)
    return probe.finish()


def controls():
    cases = {}
    for architecture, width in (('x86', 4), ('x64', 8)):
        for module in BOTH:
            for export in MEMORY_EXPORTS:
                for label in ('normal', 'empty', 'destination-readonly'):
                    arguments, error, sha256 = memory_case(export, label)
                    name = f'{architecture}-{module}-{export}-{label}'
                    cases[name] = dict(architecture=architecture, width=width, module=module, export=export,
                                       label=label, route='name', arguments=arguments, error=error, sha256=sha256)
        for route in ('name', 'ordinal'):
            for label in SCENARIOS:
                error = {
                    'bad-underflow': 'Invalid BSTR pointer',
                    'bad-zero-prefix': 'Invalid BSTR pointer',
                    'double-free': 'Guest heap ownership/backing violation: unknown, freed or wrong-heap pointer',
                }.get(label)
                name = f'{architecture}-oleaut32-{BSTR_EXPORT}-{route}-{label}'
                cases[name] = dict(architecture=architecture, width=width, module='oleaut32',
                                   export=BSTR_EXPORT, route=route, label=label, error=error)
        for export in ('SetLastError', 'IsDebuggerPresent'):
            cases[f'{architecture}-kernel32-{export}'] = dict(
                architecture=architecture, width=width, module='kernel32', export=export,
                route='name', label='direct', error=None,
            )
    return cases


def identity(case):
    name = f'#{BSTR_ORDINAL}' if case['route'] == 'ordinal' else case['export']
    return case['module'], name, 'function', case['architecture']


def program(case, header):
    width, module, export, label = (case[key] for key in ('width', 'module', 'export', 'label'))
    if export in MEMORY_EXPORTS:
        return memory_program(width, module, export, label, header)[0]
    if export == BSTR_EXPORT:
        return bstr_program(width, case['route'], label, header)
    if export == 'SetLastError':
        return last_error_program(width, header)
    assert export == 'IsDebuggerPresent'
    return debugger_program(width, header)


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == program(case, header)
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    events = execution['api_events']
    export = case['export']
    calls = [event for event in events if event['api'] == f'{case["module"]}.{export}']
    assert calls and all(not event['pending'] for event in calls)
    assert all(event['error'] is None for event in calls[:-1])
    assert calls[-1]['error'] == execution['error'] == case['error']
    assert all(event['result'] is None for event in calls) or export == 'IsDebuggerPresent'
    if case['error']:
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        assert not execution['artifacts']
    else:
        assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    if export == BSTR_EXPORT:
        verify_bstr(case, calls, events)
    elif export in MEMORY_EXPORTS:
        event, = calls
        assert event['arguments'] == case['arguments'] and event['last_error'] == POISON
        if not case['error']:
            artifact, = execution['artifacts']
            assert artifact['sha256'] == case['sha256'] and artifact['size'] == SIZE
            assert any(row['kind'] == 'guest_file' and row['guest_path'].lower() == MEMORY_PATH.lower()
                       for row in artifact['observations'])
    elif export == 'SetLastError':
        values = [0xffffffff, 0, 0x12345678]
        assert [event['arguments'] for event in calls] == [[value] for value in values]
        assert [event['last_error'] for event in calls] == values
        errors = [event for event in events if event['api'] == 'kernel32.GetLastError']
        assert [event['result'] for event in errors] == [0, *values]
    else:
        assert export == 'IsDebuggerPresent' and len(calls) == 2
        for event in calls:
            assert event['arguments'] == [] and event['result'] == 0 and event['last_error'] == POISON
            assert event['effect'] == 'virtual_debugger_check' and event['process_id'] == 1024
    return dict(case=directory.name, identity=list(identity(case)), calls=[
        {key: event[key] for key in ('arguments', 'result', 'last_error', 'effect', 'error')} for event in calls
    ])


def verify_bstr(case, calls, events):
    label = case['label']
    assert all(event['last_error'] == POISON for event in calls)
    if label == 'null':
        assert [event['arguments'] for event in calls] == [[0], [0]]
    elif label.startswith('bad-'):
        assert [event['arguments'] for event in calls] == [[1 if label == 'bad-underflow' else 4]]
    else:
        allocate, = [event for event in events if event['api'] == 'oleaut32.SysAllocStringLen']
        pointer = allocate['result']
        assert pointer > 4 and allocate['arguments'][1] == 2
        assert [event['arguments'] for event in calls] == [[pointer]] * (2 if label == 'double-free' else 1)
        probes = [event for event in events if event['api'] == 'kernel32.IsBadReadPtr']
        assert [event['arguments'] for event in probes] == [[pointer, 6]] * 2
        assert [event['result'] for event in probes] == [0, 1]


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


def extract(raw, source, names, namespace):
    tree = ast.parse(raw)
    nodes = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name in names]
    assert len(nodes) == len(names) and {node.name for node in nodes} == set(names)
    for node in nodes:
        assert names[node.name] in (None, node.lineno)
        node.decorator_list.clear()
        for argument in node.args.args:
            argument.annotation = None
    exec(compile(ast.Module(body=nodes, type_ignores=[]), source, 'exec'), namespace)
    return {name: namespace[name] for name in names}


def frozen_observations():
    from native_pe_semantic_oleaut32 import FrozenMemory, frozen_callbacks

    inventory = load(INVENTORY)
    callbacks = {}
    for module, source in FROZEN.items():
        raw = (ROOT / source).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == inventory['sources'][source]
        names = ('SysFreeString',) if module == 'oleaut32' else ('RtlMoveMemory', 'RtlZeroMemory')
        if module == 'kernel32':
            names = (*names, 'SetLastError')
        declarations = {row['export']: row['line'] for row in inventory['entries']
                        if row['source'] == source and row['module'] == module and row['export'] in names}
        assert set(declarations) == set(names)
        callbacks[module] = extract(raw, source, declarations, {})
    wrapper = (ROOT / WRAPPER).read_bytes()
    assert hashlib.sha256(wrapper).hexdigest() == inventory['sources'][WRAPPER]
    hooks = extract(wrapper, WRAPPER, {'_bulk_memory_api': None, '_is_debugger_present': None},
                    {'MAX_ARTIFACT': 32 * 1024 * 1024})
    observed = []
    for module in BOTH:
        for export in MEMORY_EXPORTS:
            for label in ('normal', 'empty'):
                args, _, expected = memory_case(export, label)
                memory = bytearray(SEED.ljust(SIZE, b'\0'))

                def read(address, size):
                    offset = address - BASE
                    assert 0 <= offset <= len(memory) - size
                    return bytes(memory[offset:offset + size])

                def write(address, data):
                    offset = address - BASE
                    assert 0 <= offset <= len(memory) - len(data)
                    memory[offset:offset + len(data)] = data

                env = SimpleNamespace(mem_read=read, mem_write=write, get_current_process=lambda: None)
                original = callbacks[module].get(export)
                call = (lambda values: original(env, env, values)) if original is not None else None
                result = hooks['_bulk_memory_api'](env, env, f'{module}.{export}', call, args)
                digest = hashlib.sha256(memory).hexdigest()
                assert result is None and digest == expected
                observed.append(dict(module=module, export=export, label=label, result=None, sha256=digest))
    env = SimpleNamespace(error=0)
    env.set_last_error = lambda value: setattr(env, 'error', value)
    for value in (0xffffffff, 0, 0x12345678):
        assert callbacks['kernel32']['SetLastError'](env, env, [value]) is None and env.error == value
    observed.append(dict(module='kernel32', export='SetLastError', return_type='void', values=[0xffffffff, 0, 0x12345678]))
    env = SimpleNamespace(events=[], get_current_process=lambda: SimpleNamespace(pid=1024))
    assert hooks['_is_debugger_present'](env, env, 'kernel32.IsDebuggerPresent', None, []) == 0
    assert env.events == [dict(event='virtual_debugger_check', api='kernel32.IsDebuggerPresent',
                               pid=1024, debugger_present=False, success=True)]
    observed.extend(env.events)
    read_string = frozen_callbacks()['read_mem_string']
    for width in (4, 8):
        memory = FrozenMemory(width, b'o\x00k\x00\0\0')
        memory.read_wide_string = lambda address: read_string(memory, address, 2)
        args = [BASE]
        assert callbacks['oleaut32']['SysFreeString'](memory, memory, args) is None
        assert args == ['ok'] and memory.input == bytearray(b'o\x00k\x00\0\0')
        observed.append(dict(module='oleaut32', export='SysFreeString', width=width, final_read=args[0]))
    return observed


def proof_path(root):
    return root / f'qualified-semantic-user-memory-voids-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    from native_pe_semantic_oleaut32 import READER

    build_gate(root, index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    observed = [observe(root, output / name, case, headers[case['width']])
                for name, case in cases.items()]
    paths = {ROOT / READER, ROOT / WRAPPER, INVENTORY, REVIEW, DECISION, *template_paths(root).values()}
    paths.update(ROOT / source for source in FROZEN.values())
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    identities = sorted(set(map(identity, cases.values())))
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in identities], controls=observed,
                    frozen=frozen_observations(), artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    path = proof_path(root)
    if check:
        assert document == load(path), 'User memory and void ABI semantic proof differs'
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
    selected = {}
    for name, case in controls().items():
        selected.setdefault(identity(case), {})[name] = case
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in selected:
            continue
        cases = selected[key]
        case = next(iter(cases.values()))
        export = case['export']
        if export == 'RtlCopyMemory':
            sources = {WRAPPER}
        elif export in (*MEMORY_EXPORTS, 'IsDebuggerPresent'):
            sources = {FROZEN[row['module']], WRAPPER}
        else:
            sources = {FROZEN[row['module']]}
        assert {ref['source'] for ref in row['reference_sources']} == sources
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == 'stdcall'
        change = None
        if export == 'IsDebuggerPresent':
            assert dispatch['argc'] == 0 and dispatch['return_type'] == 'u32'
            negative = ['Repeated false observations preserve the poisoned last error']
        else:
            assert dispatch['return_type'] == 'void'
            if export in MEMORY_EXPORTS:
                assert dispatch['argc'] == len(case['arguments'])
                change = 'Refuse a destination that does not grant guest write access.'
                negative = [name for name, vector in cases.items() if vector['label'] != 'normal']
            elif export == BSTR_EXPORT:
                assert dispatch['argc'] == 1
                change = 'Retire the guest heap allocation and refuse malformed or retired pointers.'
                negative = [name for name, vector in cases.items() if vector['label'] != 'valid']
            else:
                assert export == 'SetLastError' and dispatch['argc'] == 1
                negative = ['A zero write replaces a prior nonzero error', 'Void return register preservation']
        baseline = WRAPPER if WRAPPER in sources else next(iter(sources))
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_intentional_change' if change else 'verified_model',
                     submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'frozen-user-memory-void-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Pinned effective callbacks, register sentinels, guest arena and explicit refusal controls',
                         baseline=record(ROOT / baseline),
                         limits=dict(arena_bytes=SIZE, max_instructions=BUDGET, pointer_bytes=case['width']),
                         tests=list(cases), negative_controls=negative,
                         artifacts=[record(path) for path in (proof_path(root), REVIEW, DECISION,
                                                              *(ROOT / source for source in sorted(sources)))],
                     )])
        if change:
            entry['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                               policy=record(DECISION), change=change)
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(selected) == 20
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
