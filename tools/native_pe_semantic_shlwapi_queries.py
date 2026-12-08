"""Compare the frozen SHLWAPI queries with submitted A/W probes."""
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
SOURCE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/shlwapi.py'
READER = '.venv/Lib/site-packages/speakeasy/binemu.py'
READER_SHA256 = '82839652a20f204a7c5a602f17374748e10136ab2c6cc1fe84bc2288565fbb89'
REVIEW = ROOT / 'docs/native-pe/shlwapi-query-contracts.md'
PROFILE = 'emumee.native-semantic.shlwapi-queries.v1'
OUTPUT = 'semantic-shlwapi-queries'
HELPERS = ('VirtualAlloc', 'WriteProcessMemory', 'SetLastError',
           'CreateFileA', 'WriteFile', 'CloseHandle')
MEMORY_PATH = r'C:\Users\Alex\Downloads\shlwapi-query-control.bin'
RIGHT = BASE + 128
RETURNS = {'PathFindExtension': 'pointer', 'PathFindFileName': 'pointer',
           'PathIsRelative': 'u32', 'StrCmpI': 'u32', 'StrStr': 'pointer'}
CHANGES = {
    'PathFindExtension': 'Find the extension in the final component and return a guest code-unit pointer.',
    'PathFindFileName': 'Return the start of the leaf in guest code units, including bare and drive-relative leaves.',
    'PathIsRelative': 'Classify paths by rooted and drive prefixes instead of searching for two dots.',
    'StrCmpI': 'Return the sign of the case-insensitive ordering, with defined last-error results.',
    'StrStr': 'Search raw guest units and return their byte address, with an explicit invalid-input result.',
}


def vectors(export, width):
    marker = '💡' if width == 2 else 'é'
    if export == 'PathFindExtension':
        return (
            ('extension', r'folder\leaf.tar.gz', None, 'folder\\leaf.tar', POISON),
            ('forward-slash', 'a.dot/leaf', None, 'a.dot/leaf', POISON),
            ('empty', '', None, '', POISON),
            ('unit-offset', marker + '.dat', None, marker, POISON),
            ('unmapped', None, None, None, POISON),
        )
    if export == 'PathFindFileName':
        return (
            ('leaf', 'leaf.bin', None, '', POISON),
            ('separator', r'C:\leaf.bin', None, 'C:\\', POISON),
            ('drive-relative', 'C:leaf.bin', None, 'C:', POISON),
            ('forward-slash', 'dir/leaf.bin', None, 'dir/', POISON),
            ('unit-offset', marker + '/leaf', None, marker + '/', POISON),
            ('unmapped', None, None, None, POISON),
        )
    if export == 'PathIsRelative':
        return (
            ('bare-relative', 'leaf.bin', None, 1, POISON),
            ('parent-relative', r'..\leaf', None, 1, POISON),
            ('rooted-two-dots', r'C:\folder\..\leaf', None, 0, POISON),
            ('network-root', r'\\server\share', None, 0, POISON),
            ('empty', '', None, 1, POISON),
            ('unmapped', None, None, None, POISON),
        )
    if export == 'StrCmpI':
        return (
            ('equal-folded', 'AlpHa', 'alpha', 0, 0),
            ('equal-accented', 'Élan', 'élan', 0, 0),
            ('less', 'Alpha', 'BrAvO', 0xffffffff, 0),
            ('greater', 'BrAvO', 'Alpha', 1, 0),
            # Windows orders a null StrCmpIA string first; StrCmpIW returns -2.
            ('unmapped', None, 'text', 0xffffffff if width == 1 else 0xfffffffe, 87),
        )
    assert export == 'StrStr'
    return (
        ('found-first', 'xabcabc', 'abc', 'x', POISON),
        ('unit-offset', marker + '-def', 'def', marker + '-', POISON),
        ('no-case-fold', 'alpha', 'AL', None, POISON),
        ('empty-needle', 'alpha', '', '', POISON),
        ('unmapped', None, 'alpha', None, 87),
    )


def frozen_callbacks():
    inventory = load(INVENTORY)
    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][SOURCE]
    declarations = {row['export']: row['line'] for row in inventory['entries']
                    if row['module'] == 'shlwapi' and row['export'] in RETURNS}
    assert declarations.keys() == RETURNS.keys()
    selected = []
    for node in ast.walk(ast.parse(raw)):
        if isinstance(node, ast.FunctionDef) and node.name in declarations:
            assert node.lineno == declarations[node.name]
            node.decorator_list.clear()
            for argument in node.args.args:
                argument.annotation = None
            selected.append(node)
    reader = (ROOT / READER).read_bytes()
    assert hashlib.sha256(reader).hexdigest() == READER_SHA256
    read_string, = [node for node in ast.walk(ast.parse(reader))
                    if isinstance(node, ast.FunctionDef) and node.name == 'read_mem_string']
    namespace = {}
    exec(compile(ast.Module(body=[*selected, read_string], type_ignores=[]), SOURCE, 'exec'), namespace)
    return namespace


def encode(text, width):
    return text.encode('utf-16le' if width == 2 else 'cp1252')


def frozen_result(callbacks, export, width, arguments, seed):
    def read(address, size):
        offset = address - BASE
        if not 0 <= offset <= len(seed) - size:
            raise MemoryError('Unmapped guest input')
        return seed[offset:offset + size]

    env = SimpleNamespace(get_char_width=lambda context: width, mem_read=read)
    env.read_mem_string = lambda *args: callbacks['read_mem_string'](env, *args)
    try:
        return dict(result=int(callbacks[export](env, env, arguments.copy())))
    except (MemoryError, TypeError, UnboundLocalError) as exc:
        assert arguments[0] == 0
        return dict(error=type(exc).__name__)


def controls():
    result = {}
    callbacks = frozen_callbacks()
    for arch, pointer_width in (('x86', 4), ('x64', 8)):
        for suffix, width in (('A', 1), ('W', 2)):
            for export, return_type in RETURNS.items():
                for label, left, right, value, last_error in vectors(export, width):
                    seed = bytearray(SIZE)
                    arguments = [BASE if left is not None else 0]
                    if left is not None:
                        data = encode(left, width)
                        seed[:len(data)] = data
                    if right is not None:
                        arguments.append(RIGHT)
                        data = encode(right, width)
                        seed[RIGHT-BASE:RIGHT-BASE+len(data)] = data
                    stop = left is None and export.startswith('Path')
                    expected = BASE + len(encode(value, width)) if isinstance(value, str) else value or 0
                    name = f'{arch}-{export}{suffix}-{label}'
                    result[name] = dict(
                        module='shlwapi', export=f'{export}{suffix}', frozen_export=export,
                        architecture=arch, width=pointer_width, text_width=width, return_type=return_type,
                        arguments=arguments, seed=bytes(seed[:256]).hex(), result=None if stop else expected,
                        last_error=last_error,
                        error=f'API guest range0x0+0x{width:x} lacks permission1' if stop else None,
                        legacy=frozen_result(callbacks, export, width, arguments, bytes(seed)),
                        label=label,
                    )
    return result


def identity(case):
    return 'shlwapi', case['export'], 'function', case['architecture']


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    probe.call(0, [BASE, SIZE, 0x3000, 4])
    probe.expect(BASE, pointer=True)
    raw = bytes.fromhex(case['seed'])
    for offset in (0, 128):
        data = raw[offset:offset + 128]
        if any(data):
            source = probe.blob(data)
            probe.call(1, [-1, BASE + offset, source, len(data), 0])
            probe.expect(1)
    probe.call(2, [POISON])
    probe.call(len(HELPERS), case['arguments'])
    if case['error']:
        return probe.finish()
    probe.expect(case['result'], pointer=case['return_type'] == 'pointer')
    handle, written = (probe.base + rva for rva in (0x3410, 0x3420))
    path = probe.blob(MEMORY_PATH.encode('ascii') + b'\0')
    probe.call(3, [path, 0x40000000, 0, 0, 2, 0x80, 0])
    probe.save(handle)
    probe.call(4, [(handle,), BASE, SIZE, written, 0])
    probe.expect(1)
    probe.call(5, [(handle,)])
    probe.expect(1)
    return probe.finish()


def observe(root, directory, case, header):
    assert load(directory / 'specification.json') == case
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == program(case, header)
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    event, = [entry for entry in execution['api_events'] if entry['api'] == f'shlwapi.{case["export"]}']
    assert not event['pending'] and event['last_error'] == case['last_error']
    assert event['arguments'] == case['arguments'] and event['result'] == case['result']
    assert event['error'] == execution['error'] == case['error'], (event['error'], case['error'])
    if case['error']:
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        assert not execution['artifacts']
        return dict(case=directory.name, identity=list(identity(case)), error=event['error'])
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    artifact, = execution['artifacts']
    digest = hashlib.sha256(bytes.fromhex(case['seed']).ljust(SIZE, b'\0')).hexdigest()
    assert artifact['sha256'] == digest and artifact['size'] == SIZE
    assert any(entry['kind'] == 'guest_file' and entry['guest_path'].lower() == MEMORY_PATH.lower()
               for entry in artifact['observations'])
    return dict(case=directory.name, identity=list(identity(case)), result=case['result'], arena_sha256=digest)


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
    return root / f'qualified-semantic-shlwapi-queries-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = controls()
    headers = templates(root)
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    observed = [observe(root, output / name, case, headers[case['width']])
                for name, case in cases.items()]
    paths = {ROOT / SOURCE, ROOT / READER, INVENTORY, REVIEW, DECISION, *template_paths(root).values()}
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
        assert document == load(path), 'SHLWAPI query semantic proof differs'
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
    by_identity = {}
    for name, case in controls().items():
        by_identity.setdefault(identity(case), {})[name] = case
    claims = []
    for row in ledger['entries']:
        key = contract_key(row)
        if key not in by_identity:
            continue
        cases = by_identity[key]
        case = next(iter(cases.values()))
        assert {(ref['source'], ref['export']) for ref in row['reference_sources']} == {(SOURCE, case['frozen_export'])}
        dispatch = row['rust_dispatch']
        assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
        assert dispatch['convention'] == 'stdcall'
        assert dispatch['return_type'] == case['return_type']
        assert {len(vector['arguments']) for vector in cases.values()} == {dispatch['argc']}
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified',
                     accepted_deviation=dict(decision=policy['decision'], date=policy['date'],
                                             policy=record(DECISION), change=CHANGES[case['frozen_export']]),
                     behavioral_evidence=[dict(
                         id=f'frozen-shlwapi-query-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Pinned frozen handlers and string reader with explicit byte-offset and result expectations',
                         baseline=record(ROOT / SOURCE),
                         limits=dict(text_unit_bytes=case['text_width'], arena_bytes=SIZE, max_instructions=BUDGET),
                         tests=list(cases),
                         negative_controls=[name for name, vector in cases.items()
                                            if vector['label'] in ('unmapped', 'empty', 'no-case-fold')],
                         artifacts=[record(path) for path in (proof_path(root), ROOT / SOURCE, ROOT / READER,
                                                              REVIEW, DECISION)],
                     )])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(by_identity) == 20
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
