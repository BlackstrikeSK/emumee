"""Qualify one batch of native contracts end to end and commit it locally.

Everything runs in this checkout, on the working tree as it is: finish the code, the reviews and the
documentation first, then describe the batch in <root>/batch.json:

  parent       the commit the batch builds on
  counts       the ledger's semantic counts after publication
  closed       closed contracts after publication
  message      the commit message
  files        every changed path to commit, besides docs/native-pe/evidence.json

Phases, in order: build, matrix, semantic, publish, audit, replay, commit. Each skips what already passed,
so running the driver again resumes it. The audited commit stays local; pushing is a separate step.

The whole run takes over an hour, so launch it detached:

  python tools/qualify_native_batch.py output/<batch>

The driver writes <root>/qualification.log and one log per command.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / 'tools'))
CONTRACTS = 2590
EVIDENCE = 'docs/native-pe/evidence.json'
PHASES = ('build', 'matrix', 'semantic', 'publish', 'audit', 'replay', 'commit')
# These qualifiers capture without a mode; crt_float has no raw capture of its own.
MODELESS = {'allocation_queries', 'crt_data', 'heap_checks', 'interlocked', 'literals', 'locals', 'ordinals',
            'psapi_misses', 'strlen', 'voids', 'wide', 'winstrings'}
# Longest families first, so the long tail starts early.
HEAVY = ('winstrings', 'buffer_printf', 'process_queries', 'nls', 'module_loader', 'wide', 'literals', 'interlocked',
         'export_misses', 'virtual_memory', 'global_local', 'shlwapi_queries', 'locale_codepages', 'handles',
         'lstrcmp', 'resources', 'waitable_timers')
# An older native twin can exit 0 when a loader worker thread outlives its main thread. Only that is retried.
FLAKE = re.compile(r"AssertionError: \('positive-[\w.-]+', '0x0'\)\s*$")
FAMILY_WORKERS = int(os.environ.get('EMUMEE_FAMILY_WORKERS', '4'))


def git(*arguments):
    result = subprocess.run(['git', *arguments], cwd=REPO, capture_output=True, text=True, encoding='utf-8',
                            stdin=subprocess.DEVNULL)
    if result.returncode:
        raise SystemExit(f'git {" ".join(arguments)} failed: {result.stderr}')
    return result.stdout


class Driver:
    def __init__(self, root):
        self.root = root
        self.relative = root.relative_to(REPO).as_posix()
        self.batch = json.loads((root / 'batch.json').read_bytes())
        self.bundle = root / 'bundle'
        self.initial = root / 'source-validation/index.json'
        self.final = root / 'source-validation-final/index.json'
        self.log = open(root / 'qualification.log', 'a', encoding='utf-8', buffering=1)

    def say(self, text):
        self.log.write(f'{datetime.datetime.now().isoformat(timespec="seconds")} {text}\n')

    # Commands ------------------------------------------------------------------------------------------

    def command(self, name, *arguments, workers=4):
        """Run one command with its own log; retry only the known twin flake."""
        path = self.root / f'{name}.log'
        for attempt in range(1, 9):
            self.say(f'start {name}')
            with path.open('wb') as output:
                code = subprocess.run([*map(str, arguments)], cwd=REPO, stdout=output, stderr=subprocess.STDOUT,
                                      stdin=subprocess.DEVNULL,
                                      env=dict(os.environ, EMUMEE_QUALIFY_WORKERS=str(workers))).returncode
            if not code:
                self.say(f'passed {name}')
                return
            tail = path.read_text(encoding='utf-8', errors='replace')[-300:]
            if not FLAKE.search(tail):
                raise SystemExit(f'{name} failed with {code}; see {path}')
            self.archive(path)
            if name == 'semantic-export_misses-raw':
                self.archive(self.root / 'semantic-export-misses')
            self.say(f'retrying {name} after a native twin exited 0 (attempt {attempt})')
        raise SystemExit(f'{name}: eight native twin flakes')

    def archive(self, path):
        """Move an incomplete result aside instead of deleting it."""
        if path.exists():
            target = self.root / 'incomplete' / f'{path.name}-{time.time_ns()}'
            target.parent.mkdir(exist_ok=True)
            shutil.move(path, target)

    def python(self, name, script, *arguments, workers=4):
        self.command(name, sys.executable, f'tools/{script}', *arguments, workers=workers)

    def powershell(self, name, script, *arguments):
        self.command(name, 'pwsh', '-NoProfile', '-File', f'tools/{script}', *arguments)

    def validate(self, index, prefix):
        if not index.exists():
            self.archive(index.parent)
            self.python(prefix, 'native_pe_validation.py', 'run', '--full', '--output', index.parent,
                        '--timeout', 7200)
        self.python(f'{prefix}-check', 'native_pe_validation.py', 'check', '--index', index)

    def families(self, function):
        """Run one job per family; each writes its own root and log."""
        from native_pe_semantic_evidence import FAMILIES
        ordered = sorted(FAMILIES, key=lambda family: HEAVY.index(family) if family in HEAVY else len(HEAVY))
        with ThreadPoolExecutor(max_workers=FAMILY_WORKERS) as executor:
            list(executor.map(function, ordered))

    # Phases --------------------------------------------------------------------------------------------

    def build(self):
        if not self.bundle.exists():
            self.powershell('release-build', 'build_rust.ps1', '-Release', '-Jobs', 4)
            self.powershell('package', 'package_rust.ps1', '-Destination', f'{self.relative}/bundle')
        self.validate(self.initial, 'source-validation')

    def matrix(self):
        from native_pe_m10 import stages
        if not (self.root / 'qualification/verification.json').exists():
            self.powershell('smoke-replay', 'verify_rust_user_pe.ps1', '-Bundle', f'{self.relative}/bundle',
                            '-Fixtures', f'{self.relative}/fixtures-final',
                            '-OutputRoot', f'{self.relative}/qualification', '-Layout', '-Imports', '-Abi')
        for position, (name, filename, steps, seal, check) in enumerate(stages(self.root, self.initial)):
            if position < 4 and (self.root / filename).exists():
                check()
                continue
            location = {'smoke': 'staging', 'm2': 'binding', 'bootstrap': 'bootstrap', 'm3': 'lifecycle'}.get(name, name)
            if not (self.root / location / 'verification.json').exists():
                self.say(f'stage {name}')
                for run in steps:
                    run()
            if position < 4:
                seal()

    def semantic(self):
        def capture(family):
            passed = self.root / f'semantic-{family}-raw.passed'
            if family == 'crt_float' or passed.exists():
                return
            qualifier = importlib.import_module(f'native_pe_semantic_{family}')
            self.archive(self.root / qualifier.OUTPUT)
            self.python(f'semantic-{family}-raw', f'native_pe_semantic_{family}.py', '--root', self.root,
                        '--source-index', self.initial, *([] if family in MODELESS else ['--run']))
            passed.touch()

        self.families(capture)

    def seal_family(self, family):
        qualifier = importlib.import_module(f'native_pe_semantic_{family}')
        mode = 'check' if qualifier.proof_path(self.root).exists() else 'seal'
        self.python(f'semantic-{family}-{mode}', f'native_pe_semantic_{family}.py', '--root', self.root,
                    '--source-index', self.initial, f'--{mode}')

    def ledger(self):
        from native_pe_m11 import build_ledger
        path = build_ledger(self.root, self.bundle)
        return path, json.loads(path.read_bytes())

    def publish(self):
        from native_pe_semantic_evidence import publish
        expected = self.batch['counts']
        assert sum(expected.values()) == CONTRACTS
        assert self.batch['closed'] == CONTRACTS - expected['unreviewed']
        path, current = self.ledger()
        if current['semantic_counts'] != expected:
            assert set(current['semantic_counts']) == {'unreviewed', 'stale'}, current['semantic_counts']
            self.validate(self.initial, 'source-validation')
            self.families(self.seal_family)
            self.say('publish')
            assert publish(self.root, self.initial, path) == self.batch['closed']
        self.refresh_registration(current)
        _, current = self.ledger()
        assert current['semantic_counts'] == expected, current['semantic_counts']
        assert current['required_gates']['effective_registration_review']['status'] == 'verified'

    def refresh_registration(self, current):
        from native_pe_worklist import atomic_write
        registration = self.root / 'effective-registration-review.json'
        if not registration.exists():
            self.python('registration-audit', 'native_pe_registration.py', 'audit', '--output', registration)
        self.python('registration-check', 'native_pe_registration.py', 'check', '--report', registration)
        report = json.loads(registration.read_bytes())
        assert report['payload']['runtime_source_hashes'] == current['runtime_source_hashes']
        assert report['payload']['inventory_fingerprint'] == current['inventory_fingerprint']
        path = REPO / EVIDENCE
        evidence = json.loads(path.read_bytes())
        gate = evidence['required_gates']['effective_registration_review']
        if gate['scope_fingerprint'] == current['scope_fingerprint']:
            return
        gate['history'] = [*gate.get('history', []), {key: value for key, value in gate.items() if key != 'history'}]
        gate['scope_fingerprint'] = current['scope_fingerprint']
        gate['evidence'][0]['review_fingerprint'] = report['review_fingerprint']
        assert gate['status'] == 'verified' and gate['evidence'][0]['contracts'] == len(current['entries'])
        atomic_write(path, json.dumps(evidence, indent=2) + '\n')

    def audit(self):
        from native_pe_m10 import stages
        self.validate(self.final, 'source-validation-final')
        for name, filename, _, seal, check in stages(self.root, self.final):
            self.say(f'stage seal {name}')
            check() if (self.root / filename).exists() else seal()
        matrix, closure = self.root / 'qualified-m10.json', self.root / 'qualified-m11.json'
        if not matrix.exists():
            self.python('release-matrix-seal', 'native_pe_m10.py', '--root', self.root, '--source-index', self.final,
                        '--seal')
        m11 = ('native_pe_m11.py', '--root', self.root, '--bundle', self.bundle, '--matrix', matrix,
               '--source-index', self.final)
        if not closure.exists():
            self.python('closure-audit-seal', *m11, '--seal', workers=2)
        self.python('closure-audit-check', *m11, '--check', workers=2)
        self.audited()

    def audited(self):
        """Check the closure receipt against the batch, and against the check that just re-derived it."""
        receipt = json.loads((self.root / 'qualified-m11.json').read_bytes())
        denominator = receipt['denominator']
        assert int(denominator['contracts']) == CONTRACTS
        assert denominator['closed_contracts'] == self.batch['closed']
        assert denominator['open_contracts'] == CONTRACTS - self.batch['closed']
        assert denominator['stale_evidence'] == denominator['falsely_closed'] == 0
        assert receipt['required_gates']['effective_registration_review'] == 'verified'
        text = (self.root / 'closure-audit-check.log').read_text(encoding='utf-8')
        marker = '{\n  "complete":'
        assert text.count(marker) == 1, 'The closure check summary is absent or ambiguous'
        check = json.loads(text[text.index(marker):])
        assert check['fingerprint'] == receipt['fingerprint'] and check['gates'] == receipt['required_gates']
        source = json.loads(self.final.read_bytes())
        assert source['status'] == 'passed' and source['full_baseline']

    def replay(self):
        location = self.root / 'operational-replay'
        if not (location / 'replay-report.json').exists():
            self.archive(location)
            self.python('packaged-replay', 'native_pe_packaged_replay.py', location, self.root)

    def commit(self):
        self.audited()
        assert (self.root / 'operational-replay/replay-report.json').exists()
        files = sorted({*self.batch['files'], EVIDENCE})
        assert git('rev-parse', 'HEAD').strip() == self.batch['parent']
        assert not git('diff', '--cached', '--name-only').strip(), 'The index already holds changes'
        changed = {line[3:] for line in git('status', '--porcelain=v1', '-uall').splitlines()}
        assert changed == set(files), sorted(changed ^ set(files))
        git('add', '--', *files)
        git('diff', '--cached', '--check')
        message = self.root / 'commit-message.txt'
        message.write_text(self.batch['message'].rstrip() + '\n', encoding='utf-8', newline='\n')
        git('commit', '-F', str(message))
        assert not git('status', '--porcelain=v1', '-uall'), 'The audited commit is not clean'
        self.say(f'committed {git("rev-parse", "HEAD").strip()}; push it separately')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('root', type=Path)
    parser.add_argument('--from', dest='first', choices=PHASES, default=PHASES[0])
    parser.add_argument('--to', dest='last', choices=PHASES, default=PHASES[-1])
    arguments = parser.parse_args()
    os.chdir(REPO)
    driver = Driver(arguments.root.resolve())
    os.environ['PSModulePath'] = r'C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
    os.environ['EMUMEE_USER_TEST_FIXTURES'] = str(driver.root / 'fixtures-final')
    os.environ['PYTHONUNBUFFERED'] = '1'
    os.environ['EMUMEE_QUALIFY_WORKERS'] = '2'  # For the checks that run inside this process.
    os.environ.setdefault('EMUMEE_FROZEN_REUSE', 'on')
    sys.stdout = sys.stderr = driver.log
    try:
        for phase in PHASES[PHASES.index(arguments.first):PHASES.index(arguments.last) + 1]:
            driver.say(f'PHASE {phase}')
            getattr(driver, phase)()
        driver.say('DRIVER DONE')
    except BaseException as error:
        driver.say(f'DRIVER FAILED: {error!r}')
        raise


if __name__ == '__main__':
    main()
