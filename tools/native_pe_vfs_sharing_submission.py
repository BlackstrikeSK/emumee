"""Verify shared storage, private working directories and process-owned handles."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US
from native_pe_semantic_winstrings import templates
from native_pe_staging_seal import binding
from native_pe_vfs_sharing_controls import CHILD_PATH, CHILD_BYTES, CREATED, NEW_BYTES, SHARED, cases, fixtures


def read_json(path):
    return json.loads(path.read_bytes())


def observe(root, directory, case, header):
    parent, child = fixtures(case, header)
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == parent and (directory / 'child.bin').read_bytes() == child
    run = directory / 'run'
    manifest = binding(run, sample)
    receipt = read_json(root / 'bundle/rust-worker-build.json')
    assert manifest['bundle_receipt'] == receipt and manifest['source_tree_sha256'] == receipt['source_tree_sha256']
    request = manifest['result']['input_receipt']
    assert request['staged'] == [dict(guest_path=CHILD_PATH, kind='file', size=len(child),
                                      sha256=hashlib.sha256(child).hexdigest())]
    assert (run / 'inputs/0000.bin').read_bytes() == child and not request['arguments']
    assert request['max_instructions'] == BUDGET and request['timeout_us'] == TIMEOUT_US
    job = read_json(run / 'general-job-profile.json')
    assert job['profile'] == 'submitted_user_1024_v1' and job['cleanup'] == 'restored'
    assert job['active_process_limit'] == 1 and job['network_capabilities'] == 0
    stop = read_json(run / 'worker-stop.json')
    assert stop['cleanup'] == 'restored' and stop['worker']['reason'] == 'exited' and stop['worker']['exit_code'] == 0
    execution = manifest['result']['execution']
    assert execution['architecture'] == case['architecture'] and execution['api_events_omitted'] == 0
    assert execution['configuration']['initialized'] and not execution['configuration']['generated_only']
    assert execution['error'] is None and execution['completion_reason'] == 'entry_return'
    assert execution['guest_entry_return'] == 1 and execution['file_storage']['open_handles'] == 0
    root_process, child_process = execution['user_processes']
    assert root_process['id'] == 1024 and child_process['id'] == 1025
    assert child_process['parent'] == 1024 and child_process['exit_code'] == 1
    assert child_process['backing_released'] and child_process['failure'] is None
    events = execution['api_events']
    denied = [(event['api'], event['result'], event['last_error']) for event in events
              if event['process_id'] == 1025 and event['last_error'] in (6, 32)
              and event['api'] in ('kernel32.CloseHandle', 'kernel32.CreateFile' + case['form'])]
    assert denied == [('kernel32.CloseHandle', 0, 6),
                      ('kernel32.CreateFile' + case['form'], (1 << (case['width'] * 8)) - 1, 32)]
    for path, contents in ((SHARED, CHILD_BYTES), (CREATED, NEW_BYTES)):
        artifact, = [item for item in execution['artifacts'] if item['sha256'] == hashlib.sha256(contents).hexdigest()]
        assert any(item['kind'] == 'guest_file' and item['guest_path'].casefold() == path.casefold()
                   and item['source'] == 'virtual_child_file_at_stop' for item in artifact['observations'])
        payload, = (run / 'worker').rglob(artifact['filename'])
        assert payload.read_bytes() == contents
    return dict(architecture=case['architecture'], form=case['form'], denied=denied)


def run(root, prior, output):
    output.mkdir()
    headers = templates(prior)
    for name, case in cases():
        directory = output / name
        directory.mkdir()
        parent, child = fixtures(case, headers[case['width']])
        sample = directory / 'sample.exe'
        sample.write_bytes(parent)
        (directory / 'child.bin').write_bytes(child)
        (directory / 'specification.json').write_text(json.dumps(case, indent=2) + '\n', encoding='utf-8')
        inputs = directory / 'inputs.json'
        inputs.write_text(json.dumps(dict(schema=1,
            files=[dict(guest_path=CHILD_PATH, kind='file', source='child.bin')],
            invocation=dict(all_exports=False, environment=[], force_quotes=[]),
        )), encoding='utf-8')
        completed = subprocess.run([str(root / 'bundle/emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--inputs', str(inputs),
            '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US),
        ], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (name, completed.stderr)
        observe(root, directory, case, headers[case['width']])
        print(f'{name} verified', flush=True)


if __name__ == '__main__':
    run(*(Path(value).resolve() for value in sys.argv[1:]))
