"""Probe persona locale and code-page behavior through the public worker."""
import argparse
import ast
import hashlib
import locale
import re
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
MAPPING = ROOT / 'rust/emumee-core/src/frozen_windows_languages.rs'
REVIEW = ROOT / 'docs/native-pe/locale-codepage-contracts.md'
SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
UI_SOURCE = 'src/emumee/ui_language.py'
PROFILE = 'emumee.native-semantic.locale-codepages.v1'
OUTPUT = 'semantic-locale-codepages'
MODULE = 'api-ms-win-core-localization-l1-2-0'
LANGUAGES = {'en-US': 0x0409, 'en-GB': 0x0809, 'de-DE': 0x0407, 'fr-FR': 0x040c,
             'ja-JP': 0x0411, 'pt-BR': 0x0416, 'zz-XX': 0x0409}
QUERIES = ('GetSystemDefaultLCID', 'GetUserDefaultLCID', 'GetSystemDefaultLangID', 'GetUserDefaultLangID',
           'GetSystemDefaultUILanguage', 'GetUserDefaultUILanguage')
PAGES = (0, 1, 437, 850, 1252, 65001)
WRONG_PAGES = (3, 932, 1200, 0xffffffff)
HELPERS = ('VirtualAlloc', 'WriteProcessMemory', 'SetLastError', 'GetLastError',
           'CreateFileA', 'WriteFile', 'CloseHandle')
MEMORY_PATH = r'C:\Users\Alex\Downloads\locale-codepage-control.bin'
CANARY = bytes(range(0xa0, 0xc0))


def profiles(width):
    for tag, lang in LANGUAGES.items():
        for export in QUERIES:
            yield dict(module='kernel32', export=export, width=width, tag=tag,
                       vectors=[([], lang, POISON)])
        yield dict(module=MODULE, export='GetUserDefaultUILanguage', width=width,
                   tag=tag, vectors=[([], lang, POISON)])
        other = 0x0809 if lang == 0x0409 else 0x0409
        valid = [([lang, flag], 1, POISON) for flag in (1, 2, 3)]
        valid += [([0x7f, 2], 1, POISON), ([other, 1], 0, POISON),
                  ([lang, 0], 0, 1004), ([lang, 4], 0, 1004)]
        yield dict(module='kernel32', export='IsValidLocale', width=width, tag=tag, vectors=valid)
        for export, page in (('GetACP', 1252), ('GetOEMCP', 437)):
            if tag in ('en-US', 'de-DE'):
                yield dict(module='kernel32', export=export, width=width, tag=tag,
                           vectors=[([], page, POISON)])
    yield dict(module='kernel32', export='IsValidCodePage', width=width, tag='en-US',
               vectors=[([page], int(page in PAGES), POISON) for page in (*PAGES, *WRONG_PAGES)])
    cpinfo = [(page, 1, POISON) for page in (0, 1, 850, 65001)] + [(932, 0, 87)]
    memory = bytearray(SIZE)
    vectors = []
    for index, (page, expected, error) in enumerate(cpinfo):
        offset = 0x100 + index * 32
        memory[offset:offset+32] = CANARY
        arguments = [page, BASE+offset+4]
        if expected:
            units = (4 if page==65001 else 1).to_bytes(4, 'little') + b'?'
            memory[offset+4:offset+24] = units.ljust(20, b'\0')
        vectors.append((arguments, expected, error))
    vectors.append(([1252,0],0,87))
    yield dict(module='kernel32', export='GetCPInfo', width=width, tag='en-US',
               vectors=vectors, sha256=hashlib.sha256(memory).hexdigest())


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    memory = case['export'] == 'GetCPInfo'
    probe.call(0,[BASE,SIZE,0x3000,4])
    probe.expect(BASE,pointer=True)
    if memory:
        seed=probe.blob(CANARY)
        for arguments, _, _ in case['vectors']:
            if arguments[1]:
                probe.call(1,[-1,arguments[1]-4,seed,len(CANARY),0])
                probe.expect(1)
    for arguments, result, error in case['vectors']:
        probe.call(2,[POISON])
        probe.call(len(HELPERS),arguments)
        probe.expect(result)
        probe.call(3,[])
        probe.expect(error)
    handle, written = (probe.base+rva for rva in (0x3410,0x3420))
    path=probe.blob(MEMORY_PATH.encode('ascii')+b'\0')
    probe.call(4,[path,0x40000000,0,0,2,0x80,0])
    probe.save(handle)
    probe.call(5,[(handle,),BASE,SIZE,written,0])
    probe.expect(1)
    probe.call(6,[(handle,)])
    probe.expect(1)
    return probe.finish()



def controls():
    result = {}
    for width in (4, 8):
        arch = 'x86' if width == 4 else 'x64'
        for case in profiles(width):
            name = f'{arch}-{case["module"]}-{case["export"]}-{case["tag"]}'
            result[name] = dict(case, architecture=arch,
                                vectors=[list(vector) for vector in case['vectors']])
    return result


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == program(case, header)
    persona = directory / 'input-persona.json'
    assert load(persona) == dict(locale=case['tag'])
    submitted_persona = directory / 'run' / 'persona.json'
    manifest = load(directory / 'run' / 'manifest.json')
    assert persona.read_bytes() == submitted_persona.read_bytes()
    request = manifest['result']['input_receipt']
    assert request['persona_sha256'] == hashlib.sha256(persona.read_bytes()).hexdigest()
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None
    calls = [event for event in execution['api_events'] if event['api'] == f'{case["module"]}.{case["export"]}']
    for event, (arguments, expected, error) in zip(calls, case['vectors'], strict=True):
        assert event['arguments'] == arguments and event['result'] == expected and event['last_error'] == error
        assert event['error'] is None and not event['pending']
    artifact, = execution['artifacts']
    digest = case.get('sha256', hashlib.sha256(bytes(SIZE)).hexdigest())
    assert artifact['size'] == SIZE and artifact['sha256'] == digest
    assert any(entry['kind'] == 'guest_file' and entry['guest_path'].lower() == MEMORY_PATH.lower()
               for entry in artifact['observations'])
    return dict(case=directory.name, identity=list(identity(case)), locale=case['tag'],
                results=[event['result'] for event in calls], arena_sha256=digest)


def run(root):
    output = root / OUTPUT
    output.mkdir()
    headers = templates(root)
    for name, case in controls().items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header))
        persona = directory / 'input-persona.json'
        atomic_write(persona, json.dumps(dict(locale=case['tag']))+'\n')
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2)+'\n')
        process = subprocess.run(
            [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
             '--persona', str(persona), '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120,
        )
        (directory / 'stdout').write_bytes(process.stdout)
        (directory / 'stderr').write_bytes(process.stderr)
        assert process.returncode == 0, (name, process.stderr)
        observe(root, directory, case, header)
        print(f'{name} verified', flush=True)


def frozen_callbacks():
    inventory = load(INVENTORY)
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    exports = {*QUERIES, 'GetACP', 'GetOEMCP', 'IsValidLocale', 'GetCPInfo', 'IsValidCodePage'}
    lines = {row['export']: row['line'] for row in inventory['entries']
             if row['module'] == 'kernel32' and row['source'] == SOURCE and row['export'] in exports}
    assert set(lines) == exports
    tree = ast.parse(raw)
    constants = {}
    allowed = ('LOCALE_USER_DEFAULT', 'LOCALE_SYSTEM_DEFAULT', 'LANG_EN_US')
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and target.id in allowed:
                constants[target.id] = ast.literal_eval(node.value)
    assert set(constants) == set(allowed)
    functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
                 and node.name in lines and node.lineno == lines[node.name]]
    assert len(functions) == len(exports)
    for node in functions:
        node.decorator_list.clear()
        for argument in node.args.args:
            argument.annotation = None
    exec(compile(ast.Module(body=functions, type_ignores=[]), SOURCE, 'exec'), constants)
    return constants


def frozen_ui():
    inventory = load(INVENTORY)
    raw = (ROOT / UI_SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][UI_SOURCE]
    tree = ast.parse(raw)
    class_definition, = [node for node in tree.body if isinstance(node, ast.ClassDef)
                         and node.name == 'ThreadUILanguage']
    class_definition.body = [node for node in class_definition.body
                             if isinstance(node, ast.FunctionDef) and node.name in ('__init__', '_user')]
    table, = [node for node in tree.body if isinstance(node, ast.Assign)
              and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
              and node.targets[0].id == '_LANGIDS']
    namespace = {'locale': locale}
    nodes = ast.Module(body=[table, class_definition], type_ignores=[])
    exec(compile(nodes, UI_SOURCE, 'exec'), namespace)
    pairs = re.findall(r'\("([^"]+)", 0x([0-9a-f]{4})\)', MAPPING.read_text(encoding='utf-8'))
    assert [(tag, int(value, 16)) for tag, value in pairs] == sorted(namespace['_LANGIDS'].items())
    return namespace['ThreadUILanguage']


def frozen_observations():
    callbacks = frozen_callbacks()
    ui = frozen_ui()
    result = []
    for case in controls().values():
        if case['architecture'] != 'x86':
            continue
        for arguments, expected, error in case['vectors']:
            writes = []
            export = case['export']
            env = SimpleNamespace(mem_write=lambda address, data: writes.append([address, data.hex()]))
            if export == 'GetUserDefaultUILanguage':
                persona = ui({'locale':case['tag']})
                output = persona._user(env, case['module'], None, arguments)
                assert output == expected
                diagnostics = persona.unsupported
            else:
                output = int(callbacks[export](env, env, arguments.copy()))
                diagnostics = []
                if export == 'GetACP':
                    assert output == expected
            result.append(dict(module=case['module'], export=export, tag=case['tag'],
                               arguments=arguments, result=output, writes=writes, diagnostics=diagnostics))
    return result


def proof_path(root):
    return root / f'qualified-semantic-locale-codepages-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    observed = [observe(root, output / name, case, headers[case['width']])
                for name, case in cases.items()]
    paths = {ROOT / SOURCE, ROOT / UI_SOURCE, MAPPING, INVENTORY, REVIEW, DECISION, *template_paths(root).values()}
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
        assert document == load(path), 'Locale and code-page semantic proof differs'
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
        'GetOEMCP': 'Report the modeled OEM page 437, consistent with CP_OEMCP resolution.',
        'IsValidCodePage': 'Report the supported code-page set and reject unsupported identifiers.',
        'GetCPInfo': 'Write the complete CPINFO layout for supported pages and reject invalid inputs.',
        'IsValidLocale': 'Report the persona and invariant locales with explicit supported flags.',
        'GetSystemDefaultLCID': 'Return the configured locale LCID instead of the system-default sentinel.',
        'GetUserDefaultLCID': 'Return the configured locale LCID instead of the user-default sentinel.',
        'GetSystemDefaultLangID': 'Return the configured persona language ID.',
        'GetUserDefaultLangID': 'Return the configured persona language ID instead of fixed en-US.',
        'GetSystemDefaultUILanguage': 'Return the configured persona UI language ID instead of fixed en-US.',
    }
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in cases_by_identity:
            continue
        cases = cases_by_identity[key]
        export = row['export']
        sources = {SOURCE}
        if export == 'GetUserDefaultUILanguage':
            sources = {SOURCE, UI_SOURCE} if row['module'] == 'kernel32' else {UI_SOURCE}
        assert {ref['source'] for ref in row['reference_sources']} == sources
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == 'stdcall' and dispatch['return_type'] == 'u32'
        assert {len(args) for case in cases.values() for args, _, _ in case['vectors']} == {dispatch['argc']}
        if export in ('GetCPInfo', 'IsValidLocale', 'IsValidCodePage'):
            negatives = [name for name, case in cases.items() if any(result == 0 for _, result, _ in case['vectors'])]
        elif export in ('GetACP', 'GetOEMCP'):
            negatives = ['A German persona does not alter the fixed code page']
        else:
            negatives = [name for name, case in cases.items() if case['tag'] == 'zz-XX']
        change = changes.get(export)
        baseline = ROOT / (UI_SOURCE if export == 'GetUserDefaultUILanguage' else SOURCE)
        entry = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        entry.update(semantic_status='verified_intentional_change' if change else 'verified_model',
                     submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'frozen-locale-codepage-{row["module"]}-{export}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Pinned locale callbacks, effective UI-language hook and persona-bound public replays',
                         baseline=record(baseline),
                         limits=dict(arena_bytes=SIZE, max_instructions=BUDGET),
                         tests=list(cases), negative_controls=negatives,
                         artifacts=[record(path) for path in (proof_path(root), REVIEW, MAPPING, DECISION, baseline)],
                     )])
        if change:
            entry['accepted_deviation'] = dict(decision=policy['decision'], date=policy['date'],
                                               policy=record(DECISION), change=change)
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims) == len(cases_by_identity) == 24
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
