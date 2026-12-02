"""Measure fixed-request packaged replays with Python absent from the child PATH."""

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(root, qualification, fixture_root, *, isolated=False, legacy_request_clock=False):
    root.mkdir()
    bundle = qualification / 'bundle'
    seal = qualification / 'qualified-m11.json'
    receipt = load(bundle / 'rust-worker-build.json')
    if not isolated:
        assert load(seal)['release_matrix']['source_tree_sha256'] == receipt['source_tree_sha256']
    names = {bundle / name: field for name, field in (
        ('emumee-rs.exe', 'controller_sha256'), ('emumee-worker.exe', 'worker_sha256'),
        ('unicorn.dll', 'unicorn_sha256'),
    )}
    assert all(sha(path) == receipt[field] for path, field in names.items())

    restricted_search = root / 'empty-executable-path'
    restricted_search.mkdir()
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('PYTHON')}
    env['PATH'] = str(restricted_search)
    env['NoDefaultCurrentDirectoryInExePath'] = '1'
    assert all(shutil.which(name, path=env['PATH']) is None for name in ('python.exe', 'python3.exe', 'py.exe'))
    persona = root / 'persona.json'
    clock = '2025-03-04T05:06:07Z'
    persona.write_text(json.dumps({'clock_utc': clock, 'uptime_ms': 4294967344}) + '\n', encoding='utf-8')
    epoch = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
    ticks = (dt.datetime.fromisoformat(clock) - epoch) // dt.timedelta(microseconds=1) * 10
    proofs = []
    for arch in ('x86', 'x64'):
        name = f'{arch.upper()}-m9-operational-Integrity'
        source = fixture_root / 'fixtures-final' / name / 'sample.exe'
        if not source.is_file():
            raise FileNotFoundError(source)
        previous = None
        for repetition in range(3):
            directory = root / f'{arch}-{repetition}'
            directory.mkdir()
            command = [str(bundle / 'emumee-rs.exe'), 'run', str(source), '--output', str(directory / 'run'),
                       '--persona', str(persona), '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)]
            start = time.perf_counter_ns()
            completed = subprocess.run(command, cwd=directory, env=env, capture_output=True, timeout=120)
            elapsed = time.perf_counter_ns() - start
            (directory / 'stdout').write_bytes(completed.stdout)
            (directory / 'stderr').write_bytes(completed.stderr)
            assert completed.returncode == 0, completed.stderr
            execution = check_submitted(directory, source, arch, receipt, None)
            assert execution['guest_entry_return'] == 1 and execution['error'] is None
            assert execution['completion_reason'] == 'entry_return'
            assert not execution['artifacts']
            assert execution['configuration']['clock_seed'] == dict(source='persona_literal',
                source_id='persona.clock_utc', utc_filetime=ticks)
            stable = {key: execution[key] for key in (
                'architecture', 'guest_entry_return', 'instruction_count', 'completion_reason', 'api_events', 'artifacts',
            )}
            assert previous is None or previous == stable, 'Deterministic replay projection differs'
            previous = stable
            job = load(directory / 'run/general-job-profile.json')
            request = directory / 'run/request.json'
            projected_request = load(request)
            del projected_request['run_id']
            submitted_clock = projected_request['clock_utc_filetime']
            if legacy_request_clock:
                del projected_request['clock_utc_filetime']
            else:
                assert submitted_clock == ticks, 'Request carries an unused fallback clock instead of the resolved clock'
            request_hash = hashlib.sha256(json.dumps(projected_request, sort_keys=True).encode()).hexdigest()
            proofs.append(dict(architecture=arch, repetition=repetition, sample_sha256=sha(source),
                request_sha256=sha(request), persona_sha256=sha(persona), elapsed_ns=elapsed,
                peak_worker_bytes=job['peak_process_memory_bytes'], instruction_count=stable['instruction_count'],
                submitted_clock_utc_filetime=submitted_clock, request_projection_sha256=request_hash,
                projection_sha256=hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()))
    for arch in ('x86', 'x64'):
        replays = [item for item in proofs if item['architecture'] == arch]
        assert len({item['request_projection_sha256'] for item in replays}) == 1
        assert len({item['projection_sha256'] for item in replays}) == 1
    report = dict(release_m11_sha256=None if isolated else sha(seal),
                  bundle_receipt_sha256=sha(bundle / 'rust-worker-build.json'),
                  child_path=env['PATH'], effective_clock_utc_filetime=ticks,
                  excluded_request_fields=['run_id', 'clock_utc_filetime'] if legacy_request_clock else ['run_id'],
                  runs=proofs)
    (root / 'replay-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('qualification', type=Path)
    parser.add_argument('--fixtures', type=Path)
    parser.add_argument('--isolated', action='store_true')
    parser.add_argument('--legacy-request-clock', action='store_true')
    args = parser.parse_args()
    run(args.output.resolve(), args.qualification.resolve(), (args.fixtures or args.qualification).resolve(),
        isolated=args.isolated, legacy_request_clock=args.legacy_request_clock)
