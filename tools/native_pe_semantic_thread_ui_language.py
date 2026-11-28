"""Qualify frozen thread UI-language state across real guest thread switches."""
import argparse
import ast
import hashlib
import json
import locale
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, POISON, check_submitted
from native_pe_semantic_persona_administrator import dynamic_call, read_dword
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe, packed
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = next(path for path in Path(__file__).resolve().parents if (path / 'Cargo.toml').is_file())
INVENTORY = ROOT / 'rust/api-parity/legacy-inventory.json'
SOURCE = 'src/emumee/ui_language.py'
KERNEL_SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
REVIEW = ROOT / 'docs/native-pe/thread-ui-language-contracts.md'
PROFILE = 'emumee.native-semantic.thread-ui-language.v1'
OUTPUT = 'semantic-thread-ui-language'

SET = 'SetThreadUILanguage'
GET = 'GetThreadUILanguage'
PREFERRED = 'SetThreadPreferredUILanguages'
STUB = 'SetThreadUILanguageStub'
LOCALIZATION = 'api-ms-win-core-localization-l1-2-0'
EXTENSION = 'ext-ms-win-fsutilext-ulib-l1-1-0'
EXPORTS = {
    'kernel32': (SET, GET, PREFERRED),
    LOCALIZATION: (SET, GET, PREFERRED),
    EXTENSION: (STUB,),
}
HELPERS = ('SetLastError','GetLastError','GetModuleHandleA','GetProcAddress',
           'CreateThread','WaitForSingleObject','GetExitCodeThread','CloseHandle')
CHILD_CODE = 0x1800


def return_from_guest(probe, value, *, thread=False):
    probe.code += b'\xb8' + packed(value, 4)
    if probe.wide:
        probe.code += bytes.fromhex('4883c478c3')
    elif thread:
        probe.code += bytes.fromhex('c20400')
    else:
        probe.code += b'\xc3'


def thread_body(probe):
    padding = CHILD_CODE - 0x1000 - len(probe.code)
    assert padding >= 0, 'Parent overlaps thread entry point'
    probe.code += b'\x90' * padding
    if probe.wide:
        probe.code += bytes.fromhex('4883ec78')


def make_thread(probe, handle, status):
    probe.call(4,[0,0,probe.base+CHILD_CODE,0,0,0])
    probe.save(handle)
    probe.call(5,[(handle,),0xffffffff])
    probe.expect(0)
    probe.call(6,[(handle,),status])
    probe.expect(1)
    read_dword(probe,status,17)
    probe.call(7,[(handle,)])
    probe.expect(1)


def setup(probe, selected):
    module_pointer = probe.base + 0x3400
    module_name = probe.blob(b'kernel32.dll\0')
    probe.call(2,[module_name])
    probe.save(module_pointer)
    targets = {}
    for index, export in enumerate((SET, GET, PREFERRED)):
        if export == selected:
            continue
        address = probe.base + 0x3410 + index * 16
        name = probe.blob(export.encode('ascii') + b'\0')
        probe.call(3,[(module_pointer,),name])
        probe.save(address)
        targets[export] = address
    return targets


def package_probe(case, header):
    probe = Probe(case,header,helpers=HELPERS)
    selected = SET if case['export'] == STUB else case['export']
    targets = setup(probe, selected)

    def call(export,args,expected,expected_error=None):
        if expected_error is not None:
            probe.call(0,[POISON])
        if export == selected:
            probe.call(len(HELPERS),args)
        else:
            dynamic_call(probe,targets[export],args)
        probe.expect(expected)
        if expected_error is not None:
            probe.call(1,[])
            probe.expect(expected_error)

    default = case['langid']
    parent = 0x0407 if default != 0x0407 else 0x0411
    handle, status = (probe.base+rva for rva in (0x3440,0x3450))
    call(GET,[],default)
    call(SET,[parent],parent,POISON)
    call(SET,[0xffff],parent,87)
    call(PREFERRED,[0x100,0,0],1,0)
    call(PREFERRED,[0x100,probe.base+0x3600,0],0,87)
    make_thread(probe,handle,status)
    call(GET,[],parent)
    call(SET,[0],default,POISON)
    call(GET,[],default)
    return_from_guest(probe,1)
    thread_body(probe)
    call(GET,[],default)
    call(SET,[0x040c],0x040c)
    call(GET,[],0x040c)
    return_from_guest(probe,17,thread=True)
    return probe.finish()



def frozen_factory():
    inventory = load(INVENTORY)
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    tree = ast.parse(raw)
    definition, = [node for node in tree.body if isinstance(node, ast.ClassDef)
                   and node.name == 'ThreadUILanguage']
    methods = {'__init__', '_set', '_get', '_set_preferred'}
    definition.body = [node for node in definition.body
                       if isinstance(node, ast.FunctionDef) and node.name in methods]
    assert len(definition.body) == len(methods)
    tables = [node for node in tree.body if isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id in ('_LANGIDS', '_KNOWN_LANGIDS')]
    assert len(tables) == 2
    namespace = {'locale': locale}
    exec(compile(ast.Module(body=[*tables, definition], type_ignores=[]), SOURCE, 'exec'), namespace)
    return namespace['ThreadUILanguage']


def frozen_schedule(case, factory):
    subject = factory({'locale': case['tag']})
    assert subject.default == case['langid']
    threads = (object(), object())
    active = 1
    error = 0
    env = SimpleNamespace(get_current_thread=lambda: threads[active - 1])
    observed = []

    def set_last_error(value):
        nonlocal error
        error = value

    env.set_last_error = set_last_error
    callbacks = {SET: subject._set, GET: subject._get, PREFERRED: subject._set_preferred}
    selected = SET if case['export'] == STUB else case['export']

    def call(role, args, poison=False):
        if poison:
            set_last_error(POISON)
        selected_export = case['export'] if role == selected else role
        module = case['module'] if role == selected else 'kernel32'
        api = f'{module}.{selected_export}'
        previous = len(subject.unsupported)
        value = callbacks[role](env, api, None, args)
        diagnostic = len(subject.unsupported) > previous
        effect = ('unsupported_thread_ui_language' if role == SET else 'unsupported_thread_ui_preference')             if diagnostic else None
        observed.append(dict(api=api, args=args, result=value, error=error, effect=effect, thread=active))

    parent = 0x0407 if subject.default != 0x0407 else 0x0411
    base = 0x140000000 if case['width'] == 8 else 0x400000
    call(GET, [])
    call(SET, [parent], True)
    call(SET, [0xffff], True)
    call(PREFERRED, [0x100, 0, 0], True)
    call(PREFERRED, [0x100, base + 0x3600, 0], True)
    assert id(threads[0]) in subject._console_filter_threads
    active = 2
    set_last_error(0)
    call(GET, [])
    call(SET, [0x040c])
    call(GET, [])
    active = 1
    set_last_error(0)
    call(GET, [])
    call(SET, [0], True)
    call(GET, [])
    assert len(subject.unsupported) == 2 and observed[-1]['result'] == subject.default
    return observed


def controls():
    result = {}
    for width, architecture in ((4, 'x86'), (8, 'x64')):
        for module, exports in EXPORTS.items():
            for export in exports:
                for tag, langid in (('ja-JP', 0x0411), ('de-DE', 0x0407)):
                    name = f'{architecture}-{module}-{export}-{tag}'
                    result[name] = dict(module=module, export=export, width=width, architecture=architecture,
                                        tag=tag, langid=langid)
    return result


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def observe(root, directory, case, header, factory):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == package_probe(case, header)
    persona = directory / 'input-persona.json'
    raw = persona.read_bytes()
    assert json.loads(raw) == {'locale': case['tag']}
    assert raw == (directory / 'run' / 'persona.json').read_bytes()
    manifest = load(directory / 'run' / 'manifest.json')
    assert manifest['result']['input_receipt']['persona_sha256'] == hashlib.sha256(raw).hexdigest()
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    names = {SET, GET, PREFERRED, STUB}
    events = [event for event in execution['api_events'] if event['api'].split('.')[-1] in names]
    expected = frozen_schedule(case, factory)
    for event, row in zip(events, expected, strict=True):
        assert event['api'] == row['api'] and event['arguments'] == row['args'] and event['result'] == row['result']
        assert event['thread_id'] == row['thread'] and event['effect'] == row['effect']
        assert event['process_id'] == 1024 and event['error'] is None and not event['pending']
        # The parent wait and CloseHandle calls may set last error after the
        # switch. Every language mutator is checked before that scheduler step
        # or immediately after the explicit poison.
        if row['api'].split('.')[-1] in (SET, STUB, PREFERRED):
            assert event['last_error'] == row['error']
    return dict(case=directory.name, identity=list(identity(case)), calls=expected)


def run(root):
    output = root / OUTPUT
    output.mkdir()
    headers = templates(root)
    factory = frozen_factory()
    for name, case in controls().items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(package_probe(case, header))
        persona = directory / 'input-persona.json'
        atomic_write(persona, json.dumps(dict(locale=case['tag'])) + '\n')
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        process = subprocess.run(
            [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
             '--persona', str(persona), '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120,
        )
        (directory / 'stdout').write_bytes(process.stdout)
        (directory / 'stderr').write_bytes(process.stderr)
        assert process.returncode == 0, (name, process.stderr)
        observe(root, directory, case, header, factory)
        print(f'{name} verified', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-thread-ui-language-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    factory = frozen_factory()
    observed = [observe(root, output / name, case, headers[case['width']], factory)
                for name, case in cases.items()]
    paths = {ROOT / SOURCE, ROOT / KERNEL_SOURCE, INVENTORY, REVIEW, *template_paths(root).values()}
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
        assert document == load(path), 'Thread UI language semantic proof differs'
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
        selected.setdefault(identity(case), []).append(name)
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in selected:
            continue
        sources = {SOURCE, KERNEL_SOURCE} if row['export'] == GET and row['module'] == 'kernel32' else {SOURCE}
        assert {ref['source'] for ref in row['reference_sources']} == sources
        dispatch = row['rust_dispatch']
        count = {SET: 1, STUB: 1, GET: 0, PREFERRED: 3}[row['export']]
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert (dispatch['argc'], dispatch['convention'], dispatch['return_type']) == (count, 'stdcall', 'u32')
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_model', submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'frozen-thread-ui-{row["module"]}-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Frozen effective UI-language callbacks and scheduled thread observations',
                         baseline=record(ROOT / SOURCE), limits=dict(max_instructions=BUDGET, observed_threads=2),
                         tests=selected[key], negative_controls=[
                             'Invalid LANGID retains the active thread setting',
                             'Unsupported non-null preferred language list',
                             'The second thread starts with the persona default',
                         ], artifacts=[record(path) for path in (proof_path(root), REVIEW, ROOT / SOURCE)],
                     )])
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(selected) == 14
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
