"""Qualify bounded User32 case, cursor and OEM text callbacks."""

import argparse
import json
from pathlib import Path

from native_pe_crt_string_reference import INVENTORY, ROOT
from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_user32_text_controls import cases
from native_pe_user32_text_reference import USER32, handler_name, observations
from native_pe_user32_text_submission import observe, run
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence


PROFILE = 'emumee.native-semantic.user32-text.v1'
OUTPUT = 'semantic-user32-text'
REVIEW = ROOT / 'docs/native-pe/user32-text-contracts.md'


def key(case):
    return case['module'], case['export'], 'function', case['architecture']


def changes(export):
    if 'Buff' in export:
        return 'Map the exact counted units, preserve following bytes, and reject inaccessible or over-bound ranges.'
    if export.startswith('CharNext'):
        return 'Stop on null, the string terminator, or an inaccessible unit.'
    if export.startswith('CharPrev'):
        return 'Clamp to the start and return the previous complete fixed-width unit.'
    if export == 'OemToCharA':
        return 'Convert CP437 to CP1252 with substitution, and reject inaccessible buffers.'
    return 'Use width-preserving case mappings and preserve scalar and buffer width.'


def proof_path(root):
    return root / f'qualified-semantic-user32-text-{fingerprint(runtime_snapshot(ROOT))}.json'


def frozen_controls(root, selected):
    reports = {report['case']: report for report in observations(root)}
    assert reports.keys() == selected.keys()
    changed = set()
    for name, report in reports.items():
        for observed, expected in zip(report['observed'], report['expected'], strict=True):
            if (observed['failure'] or observed['result'] != expected['result']
                    or observed['memory'] != expected['memory']):
                changed.add(key(selected[name]))
    assert changed == {key(case) for case in selected.values()}
    return reports


def seal(root, index, *, check=False):
    build_gate(root, index)
    directory = root / OUTPUT
    selected = dict(cases())
    assert {path.name for path in directory.iterdir()} == selected.keys()
    bundle = root / 'bundle'
    receipt = load(bundle / 'rust-worker-build.json')
    headers = templates(root)
    controls = [observe(directory / name, case, headers[case['width']], receipt)
                for name, case in selected.items()]
    frozen = frozen_controls(root, selected)
    tools = tuple(ROOT / 'tools' / f'native_pe_user32_text_{name}.py'
                  for name in ('controls', 'reference', 'submission'))
    paths = {INVENTORY, REVIEW, ROOT / USER32, Path(__file__).resolve(),
             *template_paths(root).values(), *tools}
    for source in (bundle, directory):
        paths.update(path for path in source.rglob('*') if path.is_file())
    identities = {key(case) for case in selected.values()}
    assert len(identities) == 24 and len(controls) == 48
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=receipt['source_tree_sha256'],
                    contract_identities=[list(item) for item in sorted(identities)],
                    controls=controls, frozen=frozen, artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    proof = proof_path(root)
    if check:
        assert load(proof) == json.loads(json.dumps(document)), 'User32 text seal differs'
    else:
        assert not proof.exists(), 'Preserve sealed evidence'
        atomic_write(proof, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(identities), controls=len(controls), fingerprint=document['fingerprint'])))


def require_dispatch(row):
    export = row['export']
    argc = 2 if 'Buff' in export or export.startswith('CharPrev') or export == 'OemToCharA' else 1
    returned = 'u32' if 'Buff' in export or export == 'OemToCharA' else 'pointer'
    dispatch = row['rust_dispatch']
    assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True
    assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == ('stdcall', argc, returned)
    assert any(ref['source'] == USER32 and ref['module'] == 'user32'
               and ref['export'] == handler_name(export) and ref['argc'] == argc
               and (ref['convention'] or 'stdcall') == 'stdcall' for ref in row['reference_sources'])


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Publish through the atomic family publisher'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    groups = {}
    for name, case in cases():
        groups.setdefault(key(case), {})[name] = case
    artifacts = [record(path) for path in (proof_path(root), ROOT / USER32, REVIEW)]
    claims = []
    for row in ledger['entries']:
        identity = contract_key(row)
        if identity not in groups:
            continue
        group = groups[identity]
        case = next(iter(group.values()))
        require_dispatch(row)
        negative = [name for name, item in group.items() if item['profile'] == 'boundary']
        assert len(negative) == 1
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='verified_intentional_change', submitted_route='verified',
                     behavioral_evidence=[dict(
            id=f'frozen-user32-text-{case["export"]}-{case["architecture"]}-v1',
            architecture=case['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle='Pinned effective User32 callback and contained returns, bytes, last error, and diagnostics',
            baseline=record(ROOT / USER32),
            limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US, pointer_bytes=case['width']),
            tests=list(group), negative_controls=negative, artifacts=artifacts,
        )])
        claim['accepted_deviation'] = dict(decision='Bounded User32 text behavior',
                                           policy=record(REVIEW), change=changes(case['export']))
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(groups) == 24
    assert {contract_key(claim) for claim in claims} == groups.keys()
    return claims


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--source-index', type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ('run', 'seal', 'check'):
        modes.add_argument(f'--{mode}', action='store_true')
    args = parser.parse_args()
    root, index = args.root.resolve(), args.source_index.resolve()
    if args.run:
        build_gate(root, index)
        run(root / OUTPUT, root, root / 'bundle')
    else:
        seal(root, index, check=args.check)
