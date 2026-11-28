"""Qualify the frozen Shell32 administrator query and verify its token context."""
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
SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/shell32.py'
REVIEW = ROOT / 'docs/native-pe/persona-administrator-contracts.md'
PROFILE = 'emumee.native-semantic.persona-administrator.v1'
OUTPUT = 'semantic-persona-administrator'

HELPERS = ('SetLastError', 'GetLastError', 'LoadLibraryA', 'GetProcAddress', 'CloseHandle')


def dynamic_call(probe, address, args):
    probe.call(0, args)
    assert probe.code[-6:-4] == b'\xff\x15'
    operand = address - probe.base - (0x1000 + len(probe.code)) if probe.wide else address
    probe.code[-4:] = packed(operand, 4)


def read_dword(probe, address, value):
    probe.code += b'\xa1' + packed(address, probe.width)
    probe.expect(value)


def program(width, route, admin, header):
    probe = Probe(dict(module='shell32', export='IsUserAnAdmin', width=width), header, helpers=HELPERS)
    if route == 'ordinal':
        slot = probe.slots[len(HELPERS)]
        value = packed((1 << (width * 8 - 1)) | 680, width)
        for table in (0x2080, 0x2180):
            probe.write(table + slot * width, value)
    probe.call(0, [POISON])
    probe.call(len(HELPERS), [])
    probe.expect(int(admin))
    probe.call(1, [])
    probe.expect(POISON)

    module, token, opened, info, membership, needed = (
        probe.base + rva for rva in (0x3400, 0x3410, 0x3420, 0x3430, 0x3440, 0x3450)
    )
    output = probe.base + 0x3600
    dll = probe.blob(b'advapi32.dll\0')
    probe.call(2, [dll])
    probe.save(module)
    for name, slot in (('OpenProcessToken', opened), ('GetTokenInformation', info),
                       ('CheckTokenMembership', membership)):
        address = probe.blob(name.encode('ascii') + b'\0')
        probe.call(3, [(module,), address])
        probe.save(slot)
    dynamic_call(probe, opened, [-1, 8, token])
    probe.expect(1)
    for klass, value in ((20, int(admin)), (2, 5 if admin else 4), (3, 23 if admin else 5)):
        dynamic_call(probe, info, [(token,), klass, output, 512, needed])
        probe.expect(1)
        read_dword(probe, output, value)
        if klass == 20:
            read_dword(probe, needed, 4)
    sid = probe.blob(bytes.fromhex('01020000000000052000000020020000'))
    dynamic_call(probe, membership, [(token,), sid, output])
    probe.expect(1)
    read_dword(probe, output, int(admin))
    probe.call(4, [(token,)])
    probe.expect(1)
    dynamic_call(probe, info, [(token,), 20, output, 512, needed])
    probe.expect(0)
    probe.call(1, [])
    probe.expect(6)
    return probe.finish()



def frozen_control():
    inventory = load(INVENTORY)
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    row, = [entry for entry in inventory['entries']
            if entry['module'] == 'shell32' and entry['export'] == 'IsUserAnAdmin']
    assert (row['argc'], row['ordinal'], row['convention']) == (0, 680, 'stdcall')
    callback, = [node for node in ast.walk(ast.parse(raw)) if isinstance(node, ast.FunctionDef)
                 and node.name == row['export'] and node.lineno == row['line']]
    callback.decorator_list.clear()
    for argument in callback.args.args:
        argument.annotation = None
    namespace = {}
    exec(compile(ast.Module(body=[callback], type_ignores=[]), SOURCE, 'exec'), namespace)
    result = []
    for administrator in (False, True):
        env = SimpleNamespace(config=SimpleNamespace(user=SimpleNamespace(is_admin=administrator)))
        value = namespace[row['export']](None, env, [])
        assert value is administrator
        result.append(dict(administrator=administrator, result=int(value)))
    return result


def controls():
    cases = {}
    for width, architecture in ((4, 'x86'), (8, 'x64')):
        for route in ('name', 'ordinal'):
            for label, admin in (('default', None), ('ordinary', False), ('administrator', True)):
                name = f'{architecture}-{route}-{label}'
                cases[name] = dict(architecture=architecture, width=width, route=route, administrator=admin)
    return cases


def identity(case):
    export = '#680' if case['route'] == 'ordinal' else 'IsUserAnAdmin'
    return 'shell32', export, 'function', case['architecture']


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    admin = case['administrator']
    assert sample.read_bytes() == program(case['width'], case['route'], bool(admin), header)
    manifest = load(directory / 'run' / 'manifest.json')
    request = manifest['result']['input_receipt']
    supplied = directory / 'input-persona.json'
    if admin is None:
        assert request['persona_sha256'] is None and not supplied.exists()
    else:
        raw = supplied.read_bytes()
        assert json.loads(raw) == {'user_is_admin': admin}
        assert raw == (directory / 'run' / 'persona.json').read_bytes()
        assert request['persona_sha256'] == hashlib.sha256(raw).hexdigest()
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    calls = execution['api_events']
    event, = [item for item in calls if item['api'] == 'shell32.IsUserAnAdmin']
    assert event['arguments'] == [] and event['result'] == int(bool(admin))
    assert event['error'] is None and not event['pending'] and event['last_error'] == POISON
    token_info = [item for item in calls if item['api'] == 'advapi32.GetTokenInformation']
    assert [item['arguments'][1] for item in token_info] == [20, 2, 3, 20]
    handle = token_info[0]['arguments'][0]
    assert handle and all(item['arguments'][0] == handle for item in token_info)
    assert [item['result'] for item in token_info] == [1, 1, 1, 0]
    assert [item['last_error'] for item in token_info] == [0, 0, 0, 6]
    close, = [item for item in calls if item['api'] == 'kernel32.CloseHandle']
    assert close['arguments'] == [handle] and close['result'] == 1
    assert token_info[-1]['instruction_ordinal'] > close['instruction_ordinal']
    security = execution['security']
    assert security['omitted_events'] == 0
    assert security['events'] == [dict(api='CheckTokenMembership', detail='BUILTIN\\Administrators',
                                       granted=bool(admin))]
    return dict(case=directory.name, identity=list(identity(case)), administrator=admin, result=event['result'],
                caller_last_error=POISON, retirement_error=token_info[-1]['last_error'])


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in controls().items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        admin = case['administrator']
        sample.write_bytes(program(case['width'], case['route'], bool(admin), header))
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        command = [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
                   '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)]
        if admin is not None:
            persona = directory / 'input-persona.json'
            atomic_write(persona, json.dumps(dict(user_is_admin=admin)) + '\n')
            command.extend(['--persona', str(persona)])
        process = subprocess.run(command, capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(process.stdout)
        (directory / 'stderr').write_bytes(process.stderr)
        assert process.returncode == 0, (name, process.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-persona-administrator-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    observed = [observe(root, output / name, case, headers[case['width']])
                for name, case in cases.items()]
    paths = {ROOT / SOURCE, INVENTORY, REVIEW, *template_paths(root).values()}
    for directory in (root / 'bundle', output):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    identities = sorted(set(map(identity, cases.values())))
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in identities], controls=observed,
                    frozen=frozen_control(), artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    path = proof_path(root)
    if check:
        assert document == load(path), 'Persona administrator semantic proof differs'
    else:
        assert not path.exists(), 'Preserve sealed evidence'
        atomic_write(path, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(observed), fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    selected = {}
    for name, case in controls().items():
        selected.setdefault(identity(case), {})[name] = case
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in selected:
            continue
        assert {ref['source'] for ref in row['reference_sources']} == {SOURCE}
        assert {ref['ordinal'] for ref in row['reference_sources']} == {680}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['argc'], dispatch['convention'], dispatch['return_type']) == (0, 'stdcall', 'u32')
        related = selected[key]
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_model', submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'frozen-shell-admin-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Frozen configured-user callback and persona-bound submitted guest controls',
                         baseline=record(ROOT / SOURCE), limits=dict(max_instructions=BUDGET),
                         tests=list(related),
                         negative_controls=[name for name, case in related.items() if not case['administrator']],
                         artifacts=[record(path) for path in (proof_path(root), REVIEW, ROOT / SOURCE)],
                     )])
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(selected) == 4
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
