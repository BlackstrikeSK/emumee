"""Prove the doubled PSAPI width spellings in the frozen inventory are uncallable."""
import argparse
import ast
import gzip
import hashlib
from itertools import product
import json
from pathlib import Path
import subprocess

from native_pe_legacy_literals import NORMALIZER
from native_pe_m6 import build_gate
from native_pe_registration import collect
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = next(path for path in Path(__file__).resolve().parents if (path/'Cargo.toml').exists())
OUTPUT = 'semantic-psapi-misses'
PROFILE = 'emumee.native-semantic.psapi-misses.v1'
REVIEW = ROOT / 'docs/native-pe/psapi-width-misses.md'
POLICY = ROOT / 'docs/native-pe/registration-policy.json'
PSAPI = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/psapi.py'
SPEAKEASY = '.venv/Lib/site-packages/speakeasy'
PERSONA = 'src/emumee/persona.py'
PINNED = {
    PERSONA: '4693e7525225b16ef9663ed77844ca2c03f034e83e8fda5b1a504ecadd3c52ae',
    f'{SPEAKEASY}/winenv/api/sigdb.py': '90c9775ff421e5bf9eb4f12399b02ee639455e61e4c525eeefd054a4ab3bfe58',
    f'{SPEAKEASY}/resources/win32/signatures.json.gz': 'a4e0e79dbf66355225381a4edca7c1cf06e9c7b4e2473007d653b842773aa692',
    f'{SPEAKEASY}/resources/win32/phnt_signatures.json.gz': '495d2dc929a6c81d307e48e23ad59f630b72edf6bfc47c568198b38a9a3582b7',
}
BASE_NAMES = ('GetModuleBaseName', 'GetModuleFileNameEx')


def controls():
    return {
        f'{arch}-{base}{first}{second}': dict(module='psapi', export=base+first+second,
                                             architecture=arch, width=width)
        for arch, width in (('x86', 4), ('x64', 8))
        for base in BASE_NAMES
        for first, second in product('AW', repeat=2)
    }


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def reference():
    signatures = []
    for path, digest in PINNED.items():
        raw = (ROOT/path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest, f'Frozen proof input changed: {path}'
        if path.endswith('.gz'):
            signatures.append(json.loads(gzip.decompress(raw)))
    persona = ast.parse((ROOT/PERSONA).read_bytes())
    assign = [node for node in ast.walk(persona) if isinstance(node, ast.Assign) and
              any(ast.unparse(target) == "cfg['modules']['functions_always_exist']" for target in node.targets)]
    setting, = assign
    assert ast.literal_eval(setting.value) is False

    reviewed = collect(ROOT)
    contracts = {contract_key(row): row for row in reviewed['payload']['contracts']}
    for case in controls().values():
        row = contracts[identity(case)]
        assert row['disposition'] == 'no_registered_handler_or_hook'
        assert row['resolution'] == 'no_baseline_handler' and not row['hooks']
        for table in signatures:
            assert table['format'] == 2
            canonical = table.get('dll_aliases', {}).get('psapi', 'psapi')
            prefixes = table.get('name_prefixes', {}).get(canonical, [])
            names = [case['export'], *(prefix + case['export'] for prefix in prefixes)]
            assert not any(name in table['functions'] for name in names), 'A fallback signature exists'
    return reviewed['review_fingerprint']


def program(case, header):
    guest = Probe(case, header, helpers=('SetLastError',))
    guest.call(0, [POISON])
    guest.call(1, [0, 0, 0, 0])
    return guest.finish()


def check_case(root, name, case, header):
    directory = root/OUTPUT/name
    sample = directory/'sample.exe'
    assert sample.read_bytes() == program(case, header)
    assert load(directory/'specification.json') == case
    receipt = load(root/'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
    assert execution['artifacts'] == []
    setup, event = execution['api_events']
    assert setup['api'] == 'kernel32.SetLastError' and setup['arguments'] == [POISON]
    api = f'psapi.{case["export"]}'
    assert event['api'] == api and event['last_error'] == POISON and not event['pending']
    assert execution['error'] == event['error'] == f'Unsupported Windows API: {api}'
    assert event['result'] is None and event['arguments'] == []
    return dict(case=name, identity=list(identity(case)), error=event['error'])


def run(root,index):
    build_gate(root,index)
    reference()
    headers = templates(root)
    output = root/OUTPUT
    output.mkdir()
    for name,case in controls().items():
        directory = output/name
        directory.mkdir()
        sample = directory/'sample.exe'
        sample.write_bytes(program(case,headers[case['width']]))
        atomic_write(directory/'specification.json',json.dumps(case,indent=2)+'\n')
        completed = subprocess.run(
            [str(root/'bundle/emumee-rs.exe'),'run',str(sample),'--output',str(directory/'run'),
             '--max-instructions',str(BUDGET),'--timeout-us',str(TIMEOUT_US)],
            capture_output=True,timeout=120,
        )
        (directory/'stdout').write_bytes(completed.stdout)
        (directory/'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 1
        check_case(root,name,case,headers[case['width']])
        print(f'{name} verified',flush=True)


def proof_path(root):
    return root/f'qualified-semantic-psapi-misses-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root,index,*,check=False):
    build_gate(root,index)
    reviewed = reference()
    cases = controls()
    headers = templates(root)
    assert {path.name for path in (root/OUTPUT).iterdir() if path.is_dir()} == set(cases)
    observed = [check_case(root,name,case,headers[case['width']]) for name,case in cases.items()]
    paths = {POLICY, REVIEW, ROOT/NORMALIZER, ROOT/PSAPI, *template_paths(root).values()}
    paths.update(ROOT/path for path in PINNED)
    for directory in (root/'bundle',root/OUTPUT):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root/'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in sorted(map(identity,cases.values()))],
                    controls=observed, registration_fingerprint=reviewed,
                    artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    path = proof_path(root)
    if check:
        assert load(path) == document, 'PSAPI refusal proof differs'
    else:
        assert not path.exists(), 'Preserve sealed evidence'
        atomic_write(path,json.dumps(document,indent=2)+'\n')
    print(json.dumps(dict(contracts=len(cases), controls=len(observed), fingerprint=document['fingerprint'])))


def publish_evidence(root,index,ledger_path,*,collect_only=False):
    assert collect_only, 'Use atomic family publication'
    seal(root,index,check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    cases = {identity(case): name for name,case in controls().items()}
    claims = []
    for row in ledger['entries']:
        name = cases.get(contract_key(row))
        if name is None:
            continue
        assert row['status'] == 'missing_binding' and row['rust_dispatch']['dispatch'] == 'unmodeled'
        claim = {field:row[field] for field in ('module','export','kind','architecture','source_fingerprint')}
        claim.update(semantic_status='not_applicable_with_proof', submitted_route='verified',
                     behavioral_evidence=[dict(
                         id=f'frozen-unregistered-{name}-v1',
                         architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                         oracle='Frozen registration, one-suffix normalization and signature tables prove no handler or fallback',
                         baseline=record(POLICY), limits=dict(max_instructions=BUDGET),
                         tests=[name], negative_controls=[name],
                         artifacts=[record(path) for path in (proof_path(root), POLICY, REVIEW)],
                     )])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(cases) == 16
    return claims


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--source-index', required=True, type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--seal', action='store_true')
    modes.add_argument('--check', action='store_true')
    args = parser.parse_args()
    root,index = args.root.resolve(),args.source_index.resolve()
    if args.seal or args.check:
        seal(root,index,check=args.check)
    else:
        run(root,index)
