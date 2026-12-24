"""Qualify script-guest families against the installed Windows, the contained runner and the frozen runtime.

A family supplies one case per contract and architecture and a builder that turns a case into a
self-checking script guest (see native_pe_script_guest). The installed Windows is the reference: every
expected result and last error in a guest is what the installed libraries do, and the guest's native twin
must exit 1 on this host. The contained release must return 1 from the same guest bytes with exactly the
scripted API sequence. The frozen legacy runtime (pinned speakeasy plus the emumee extensions, replayed in
process by native_pe_frozen_legacy.py) only classifies a contract: if the frozen run passes the same guest,
the contract is a verified model; if it fails, the contract is an accepted intentional change toward the
installed Windows behavior.
"""
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys

from native_pe_crt_string_reference import INVENTORY, ROOT
import native_pe_frozen_cache as frozen_cache
from native_pe_m6 import build_gate
from native_pe_parallel import exclusive, ordered_map
from native_pe_script_guest import native_exit, twin
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

FROZEN = Path(__file__).resolve().with_name('native_pe_frozen_legacy.py')
FROZEN_PYTHON = ROOT / '.venv/Scripts/python.exe'
SHARED = ('native_pe_script_family', 'native_pe_script_guest', 'native_pe_winstrings_guest', 'native_pe_heap_scripts',
          'native_pe_probe_scripts', 'native_pe_frozen_cache')


def short(module):
    return module.replace('api-ms-win-', 'apims-')


class ScriptFamily:
    """`exports` maps an export to dict(argc=, returns='u32'|'pointer', modules=(...), convention='stdcall').

    `architectures` limits an export that only one of them has; `label` names cases whose export is no file name.
    """

    def __init__(self, *, slug, module_file, scripts, review, changes, models, decision, oracle, negative,
                 artifacts_allowed=False):
        self.slug = slug
        self.profile = f'emumee.native-semantic.{slug}.v1'
        self.output = f'semantic-{slug}'
        self.module_file = Path(module_file).resolve()
        self.scripts = scripts
        self.review = ROOT / review
        self.changes = changes
        self.models = frozenset(models)
        self.decision = decision
        self.oracle = oracle
        self.negative = negative
        self.artifacts_allowed = artifacts_allowed
        exports = scripts.EXPORTS
        # A family may give its native twin its own entry; the contained sample is unchanged.
        self.twin = getattr(scripts, 'twin', twin)
        assert set(changes) | self.models == set(exports) and not set(changes) & self.models

    # Cases ---------------------------------------------------------------------------------------------

    def cases(self):
        selected = {}
        for export, spec in self.scripts.EXPORTS.items():
            for module in spec.get('modules', ('kernel32',)):
                for architecture, width in (('x86', 4), ('x64', 8)):
                    if architecture not in spec.get('architectures', ('x86', 'x64')):
                        continue
                    for part in range(1, spec.get('parts', 1) + 1):
                        prefix = '' if module == 'kernel32' else short(module) + '-'
                        suffix = '' if spec.get('parts', 1) == 1 else f'-{part}'
                        selected[f'{architecture}-{prefix}{spec.get("label", export)}{suffix}'] = dict(
                            module=module, export=export, architecture=architecture, width=width, part=part)
        return selected

    @staticmethod
    def identity(case):
        return case['module'], case['export'], 'function', case['architecture']

    def count(self):
        return len(self.cases())

    # Observations --------------------------------------------------------------------------------------

    def expected_apis(self, case, script):
        names = []
        for call in script.calls:
            module = case['module'] if call['api'] in {case['export'], *script.companions} else 'kernel32'
            names.extend(['kernel32.SetLastError', f'{module}.{call["api"]}', 'kernel32.GetLastError'])
        return names

    @staticmethod
    def label(script, code):
        return script.checks[code - 2] if isinstance(code, int) and 2 <= code < len(script.checks) + 2 else None

    def frozen(self, sample):
        return frozen_cache.frozen_result(sample, self.run_frozen)

    @staticmethod
    def run_frozen(sample):
        # A frozen legacy run touches about 8 GB, so only one runs at a time on the host.
        with exclusive('emumee-frozen-legacy'):
            completed = subprocess.run([str(FROZEN_PYTHON), str(FROZEN), str(sample)], capture_output=True,
                                       timeout=300, cwd=ROOT)
        assert completed.returncode == 0, completed.stderr.decode('utf-8', 'replace')[-2000:]
        return json.loads(completed.stdout)

    def verify_case(self, root, name, case, header):
        directory = root / self.output / name
        script = self.scripts.build(case, header)
        image = script.finish()
        sample = directory / 'sample.exe'
        assert sample.read_bytes() == image, name
        assert load(directory / 'specification.json') == case
        assert (directory / 'native.exe').read_bytes() == self.twin(image, case['width'])
        native = native_exit(directory / 'native.exe')
        assert native == 1, (name, 'native', native, self.label(script, native))
        receipt = load(root / 'bundle/rust-worker-build.json')
        execution = check_submitted(directory, sample, case['architecture'], receipt, None)
        entry = execution['guest_entry_return']
        assert execution['completion_reason'] == 'entry_return' and entry == 1, (
            name, 'contained', entry, self.label(script, entry), execution['error'])
        assert execution['error'] is None
        assert self.artifacts_allowed or not execution['artifacts'], (name, 'artifacts')
        apis = [event['api'] for event in execution['api_events']]
        assert apis == self.expected_apis(case, script), (name, apis)
        frozen = self.frozen(sample)
        frozen_return = frozen['guest_entry_return']
        frozen['passes'] = frozen['completion_reason'] == 'entry_return' and frozen_return == 1
        frozen['first_failure'] = self.label(script, frozen_return)
        return dict(case=name, identity=list(self.identity(case)), native_exit=native, contained_return=entry,
                    calls=len(script.calls), checks=len(script.checks), frozen=frozen)

    # Phases --------------------------------------------------------------------------------------------

    def run(self, root, index):
        build_gate(root, index)
        headers = templates(root)
        output = root / self.output
        output.mkdir()

        # Each case owns its directory, so independent cases run concurrently.
        def capture(item):
            name, case = item
            directory = output / name
            directory.mkdir()
            image = self.scripts.build(case, headers[case['width']]).finish()
            sample = directory / 'sample.exe'
            sample.write_bytes(image)
            (directory / 'native.exe').write_bytes(self.twin(image, case['width']))
            atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
            completed = subprocess.run(
                [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
                 '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
                capture_output=True, timeout=120)
            (directory / 'stdout').write_bytes(completed.stdout)
            (directory / 'stderr').write_bytes(completed.stderr)
            assert completed.returncode == 0, (name, completed.returncode)
            self.verify_case(root, name, case, headers[case['width']])
            print(f'{name} verified', flush=True)

        ordered_map(capture, self.cases().items())
        print(f'All {self.count()} {self.slug} controls passed', flush=True)

    def proof_path(self, root):
        return root / f'qualified-semantic-{self.slug}-{fingerprint(runtime_snapshot(ROOT))}.json'

    def reference_sources(self):
        inventory = load(INVENTORY)
        sources = set()
        for case in self.cases().values():
            export = case['export']
            stems = {export, export[:-1]} if export[-1:] in 'AW' else {export}
            rows = [row for row in inventory['entries'] if row['module'] == case['module'] and row['export'] in stems]
            for row in rows:
                path = row['source']
                assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == inventory['sources'][path], path
                sources.add(path)
        return sorted(sources)

    def statuses(self, controls):
        """A contract is a model only if the frozen run passes its guest on both architectures."""
        passing = {}
        for control in controls:
            export = control['identity'][1]
            passing[export] = passing.get(export, True) and control['frozen']['passes']
        return passing

    def seal(self, root, index, *, check=False):
        build_gate(root, index)
        selected = self.cases()
        headers = templates(root)
        assert {path.name for path in (root / self.output).iterdir() if path.is_dir()} == selected.keys()
        controls = ordered_map(lambda item: self.verify_case(root, item[0], item[1], headers[item[1]['width']]),
                               selected.items())
        passing = self.statuses(controls)
        models = {export for export, passes in passing.items() if passes}
        assert models == self.models, ('frozen classification changed', sorted(models ^ self.models))
        paths = {INVENTORY, self.review, self.module_file, Path(self.scripts.__file__).resolve(),
                 FROZEN, *(Path(importlib.import_module(name).__file__).resolve() for name in SHARED),
                 *(ROOT / path for path in self.reference_sources()),
                 *template_paths(root).values()}
        for location in (root / 'bundle', root / self.output):
            paths.update(path for path in location.rglob('*') if path.is_file())
        document = dict(schema=1, profile=self.profile, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                        frozen_runtime_fingerprint=frozen_cache.runtime_fingerprint(),
                        source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                        contract_identities=[list(key) for key in sorted(set(map(self.identity, selected.values())))],
                        controls=controls, artifacts=[record(path) for path in sorted(paths)])
        document['fingerprint'] = fingerprint(document)
        proof = self.proof_path(root)
        if check:
            assert load(proof) == json.loads(json.dumps(document)), f'{self.slug} seal differs'
        else:
            assert not proof.exists(), 'Preserve sealed evidence'
            atomic_write(proof, json.dumps(document, indent=2) + '\n')
        print(json.dumps(dict(contracts=len(document['contract_identities']), controls=len(controls),
                              models=sorted(models), frozen=dict(frozen_cache.counts),
                              fingerprint=document['fingerprint'])))

    def publish_evidence(self, root, index, ledger_path, *, collect_only=False):
        assert collect_only, 'Publish through the atomic family publisher'
        self.seal(root, index, check=True)
        ledger = load(ledger_path)
        assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
        selected = {}
        for name, case in self.cases().items():
            selected.setdefault(self.identity(case), []).append(name)
        sources = self.reference_sources()
        artifacts = [record(path) for path in (self.proof_path(root), self.review, *(ROOT / s for s in sources))]
        claims = []
        for row in ledger['entries']:
            names = selected.get(contract_key(row))
            if names is None:
                continue
            export = row['export']
            spec = self.scripts.EXPORTS[export]
            dispatch = row['rust_dispatch']
            assert dispatch['dispatch'] == 'model' and dispatch['callable'] is True, (export, dispatch)
            argc = spec['argc'][row['architecture']] if isinstance(spec['argc'], dict) else spec['argc']
            assert (dispatch['convention'], dispatch['argc'], dispatch['return_type']) == (
                spec.get('convention', 'stdcall'), argc, spec.get('returns', 'u32')), (export, dispatch)
            assert {ref['source'] for ref in row['reference_sources']} <= set(sources), export
            claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
            model = export in self.models
            claim.update(
                semantic_status='verified_model' if model else 'verified_intentional_change',
                submitted_route='verified', behavioral_evidence=[dict(
                    id=f'native-{self.slug}-{row["architecture"]}-{short(row["module"])}-{export}-v1',
                    architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
                    oracle=f'{self.oracle} The same guest exits 1 natively on the installed {row["architecture"]} '
                           'libraries and returns 1 in the contained release; the frozen legacy runtime replays it.',
                    baseline=record(ROOT / sorted({ref['source'] for ref in row['reference_sources']})[0]),
                    limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US,
                                pointer_bytes=4 if row['architecture'] == 'x86' else 8),
                    tests=names, negative_controls=[f'{name}: {self.negative}' for name in names],
                    artifacts=artifacts)])
            if not model:
                claim['accepted_deviation'] = dict(decision=self.decision, policy=record(self.review),
                                                   change=self.changes[export])
            validate_evidence(claim)
            claims.append(claim)
        assert len(claims) == len(selected), (len(claims), len(selected))
        assert {contract_key(claim) for claim in claims} == selected.keys()
        return claims

    # Command line --------------------------------------------------------------------------------------

    def main(self):
        parser = argparse.ArgumentParser(description=sys.modules['__main__'].__doc__)
        parser.add_argument('--root', type=Path, required=True)
        parser.add_argument('--source-index', type=Path, required=True)
        modes = parser.add_mutually_exclusive_group(required=True)
        for mode in ('run', 'seal', 'check'):
            modes.add_argument(f'--{mode}', action='store_true')
        args = parser.parse_args()
        root, index = args.root.resolve(), args.source_index.resolve()
        if args.run:
            self.run(root, index)
        else:
            self.seal(root, index, check=args.check)
