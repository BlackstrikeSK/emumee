"""Prove that open contracts naming exports Windows lacks are not applicable."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import subprocess

from native_pe_m6 import build_gate
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

ROOT = next(path for path in Path(__file__).resolve().parents if (path / 'Cargo.toml').exists())
OUTPUT = 'semantic-export-misses'
PROFILE = 'emumee.native-semantic.export-misses.v1'
REVIEW = ROOT / 'docs/native-pe/export-misses.md'
COUNT = 161
NOT_FOUND = 0xC0000139  # STATUS_ENTRYPOINT_NOT_FOUND
# Each module's present spelling shows the same guest loads natively once the name exists.
POSITIVES = {
    'advapi32': 'OpenSCManagerA', 'api-ms-win-core-memory-l1-1-0': 'CreateFileMappingW',
    'kernel32': 'GetVersionExA', 'mpr': 'WNetOpenEnumA', 'msvcrt': 'malloc', 'psapi': 'GetModuleBaseNameA',
    'shell32': 'ExtractIconA', 'user32': 'LoadIconA', 'wininet': 'InternetSetOptionA', 'ws2_32': 'WSASocketA',
}
# Routes "unmodeled" and "explicit": the Rust runtime has no model and stops at the call, with the
# generic unsupported-API error or with an explicit refusal naming what is not modeled.
# route "bound": the Rust runtime keeps the frozen compatibility binding; the guest only imports it.
ROWS = (
    ('advapi32', 'ChangeServiceConfig2', 'x64', 'bound'),
    ('advapi32', 'ChangeServiceConfig2', 'x86', 'bound'),
    ('advapi32', 'EnumServicesStatus', 'x64', 'bound'),
    ('advapi32', 'EnumServicesStatus', 'x86', 'bound'),
    ('advapi32', 'OpenSCManager', 'x64', 'bound'),
    ('advapi32', 'OpenSCManager', 'x86', 'bound'),
    ('advapi32', 'QueryServiceConfig', 'x64', 'bound'),
    ('advapi32', 'QueryServiceConfig', 'x86', 'bound'),
    ('advapi32', 'RegisterServiceCtrlHandler', 'x64', 'bound'),
    ('advapi32', 'RegisterServiceCtrlHandler', 'x86', 'bound'),
    ('advapi32', 'RegisterServiceCtrlHandlerEx', 'x64', 'bound'),
    ('advapi32', 'RegisterServiceCtrlHandlerEx', 'x86', 'bound'),
    ('advapi32', 'StartService', 'x64', 'bound'),
    ('advapi32', 'StartService', 'x86', 'bound'),
    ('api-ms-win-core-memory-l1-1-0', 'CreateFileMappingA', 'x64', 'explicit'),
    ('api-ms-win-core-memory-l1-1-0', 'CreateFileMappingA', 'x86', 'explicit'),
    ('api-ms-win-core-memory-l1-1-0', 'OpenFileMappingA', 'x64', 'explicit'),
    ('api-ms-win-core-memory-l1-1-0', 'OpenFileMappingA', 'x86', 'explicit'),
    ('kernel32', 'CreateProcessInternal', 'x64', 'unmodeled'),
    ('kernel32', 'CreateProcessInternal', 'x86', 'unmodeled'),
    ('kernel32', 'EnumProcesses', 'x64', 'unmodeled'),
    ('kernel32', 'EnumProcesses', 'x86', 'unmodeled'),
    ('kernel32', 'FindFirstFileEx', 'x64', 'bound'),
    ('kernel32', 'FindFirstFileEx', 'x86', 'bound'),
    ('kernel32', 'GetModuleFileNameExAA', 'x64', 'unmodeled'),
    ('kernel32', 'GetModuleFileNameExAA', 'x86', 'unmodeled'),
    ('kernel32', 'GetModuleFileNameExAW', 'x64', 'unmodeled'),
    ('kernel32', 'GetModuleFileNameExAW', 'x86', 'unmodeled'),
    ('kernel32', 'GetModuleHandleEx', 'x64', 'unmodeled'),
    ('kernel32', 'GetModuleHandleEx', 'x86', 'unmodeled'),
    ('kernel32', 'GetProfileInt', 'x64', 'unmodeled'),
    ('kernel32', 'GetProfileInt', 'x86', 'unmodeled'),
    ('kernel32', 'GetStringTypeWA', 'x64', 'bound'),
    ('kernel32', 'GetStringTypeWA', 'x86', 'bound'),
    ('kernel32', 'GetStringTypeWW', 'x64', 'bound'),
    ('kernel32', 'GetStringTypeWW', 'x86', 'bound'),
    ('kernel32', 'GetVersionEx', 'x64', 'bound'),
    ('kernel32', 'GetVersionEx', 'x86', 'bound'),
    ('kernel32', 'K32GetModuleBaseName', 'x64', 'unmodeled'),
    ('kernel32', 'K32GetModuleBaseName', 'x86', 'unmodeled'),
    ('kernel32', 'K32GetModuleFileNameEx', 'x64', 'unmodeled'),
    ('kernel32', 'K32GetModuleFileNameEx', 'x86', 'unmodeled'),
    ('kernel32', 'Module32FirstA', 'x64', 'unmodeled'),
    ('kernel32', 'Module32FirstA', 'x86', 'unmodeled'),
    ('kernel32', 'Module32NextA', 'x64', 'unmodeled'),
    ('kernel32', 'Module32NextA', 'x86', 'unmodeled'),
    ('kernel32', 'Process32FirstA', 'x64', 'unmodeled'),
    ('kernel32', 'Process32FirstA', 'x86', 'unmodeled'),
    ('kernel32', 'Process32NextA', 'x64', 'unmodeled'),
    ('kernel32', 'Process32NextA', 'x86', 'unmodeled'),
    ('kernel32', 'RtlLookupFunctionEntry', 'x86', 'bound'),
    ('kernel32', 'VerifyVersionInfo', 'x64', 'bound'),
    ('kernel32', 'VerifyVersionInfo', 'x86', 'bound'),
    ('kernel32', '_lopenA', 'x64', 'bound'),
    ('kernel32', '_lopenA', 'x86', 'bound'),
    ('kernel32', '_lopenW', 'x64', 'bound'),
    ('kernel32', '_lopenW', 'x86', 'bound'),
    ('mpr', 'WNetAddConnection2', 'x64', 'bound'),
    ('mpr', 'WNetAddConnection2', 'x86', 'bound'),
    ('mpr', 'WNetEnumResource', 'x64', 'bound'),
    ('mpr', 'WNetEnumResource', 'x86', 'bound'),
    ('mpr', 'WNetOpenEnum', 'x64', 'bound'),
    ('mpr', 'WNetOpenEnum', 'x86', 'bound'),
    ('msvcrt', '??2@YAPAXI@Z', 'x64', 'bound'),
    ('msvcrt', '??3@YAXPAX@Z', 'x64', 'bound'),
    ('msvcrt', '??3@YAXPEAX@Z', 'x86', 'bound'),
    ('msvcrt', '_EH_prolog', 'x64', 'explicit'),
    ('msvcrt', '__acrt_iob_func', 'x64', 'bound'),
    ('msvcrt', '__acrt_iob_func', 'x86', 'bound'),
    ('msvcrt', '__current_exception', 'x64', 'bound'),
    ('msvcrt', '__current_exception', 'x86', 'bound'),
    ('msvcrt', '__current_exception_context', 'x64', 'bound'),
    ('msvcrt', '__current_exception_context', 'x86', 'bound'),
    ('msvcrt', '__p___argc', 'x64', 'bound'),
    ('msvcrt', '__p___argv', 'x64', 'bound'),
    ('msvcrt', '__p___initenv', 'x64', 'bound'),
    ('msvcrt', '__p___wargv', 'x64', 'bound'),
    ('msvcrt', '__p__commode', 'x64', 'bound'),
    ('msvcrt', '__p__fmode', 'x64', 'bound'),
    ('msvcrt', '__stdio_common_vfprintf', 'x64', 'bound'),
    ('msvcrt', '__stdio_common_vfprintf', 'x86', 'bound'),
    ('msvcrt', '__stdio_common_vsprintf', 'x64', 'bound'),
    ('msvcrt', '__stdio_common_vsprintf', 'x86', 'bound'),
    ('msvcrt', '_adjust_fdiv', 'x64', 'bound'),
    ('msvcrt', '_configthreadlocale', 'x64', 'bound'),
    ('msvcrt', '_configthreadlocale', 'x86', 'bound'),
    ('msvcrt', '_configure_narrow_argv', 'x64', 'bound'),
    ('msvcrt', '_configure_narrow_argv', 'x86', 'bound'),
    ('msvcrt', '_crt_atexit', 'x64', 'bound'),
    ('msvcrt', '_crt_atexit', 'x86', 'bound'),
    ('msvcrt', '_except_handler3', 'x64', 'bound'),
    ('msvcrt', '_except_handler4_common', 'x64', 'explicit'),
    ('msvcrt', '_ftol', 'x64', 'explicit'),
    ('msvcrt', '_get_initial_narrow_environment', 'x64', 'bound'),
    ('msvcrt', '_get_initial_narrow_environment', 'x86', 'bound'),
    ('msvcrt', '_get_initial_wide_environment', 'x64', 'bound'),
    ('msvcrt', '_get_initial_wide_environment', 'x86', 'bound'),
    ('msvcrt', '_initialize_narrow_environment', 'x64', 'bound'),
    ('msvcrt', '_initialize_narrow_environment', 'x86', 'bound'),
    ('msvcrt', '_initialize_onexit_table', 'x64', 'bound'),
    ('msvcrt', '_initialize_onexit_table', 'x86', 'bound'),
    ('msvcrt', '_register_onexit_function', 'x64', 'bound'),
    ('msvcrt', '_register_onexit_function', 'x86', 'bound'),
    ('msvcrt', '_register_thread_local_exe_atexit_callback', 'x64', 'bound'),
    ('msvcrt', '_register_thread_local_exe_atexit_callback', 'x86', 'bound'),
    ('msvcrt', '_seh_filter_dll', 'x64', 'bound'),
    ('msvcrt', '_seh_filter_dll', 'x86', 'bound'),
    ('msvcrt', '_seh_filter_exe', 'x64', 'bound'),
    ('msvcrt', '_seh_filter_exe', 'x86', 'bound'),
    ('msvcrt', '_set_app_type', 'x64', 'bound'),
    ('msvcrt', '_set_app_type', 'x86', 'bound'),
    ('msvcrt', '_set_invalid_parameter_handler', 'x64', 'bound'),
    ('msvcrt', '_set_invalid_parameter_handler', 'x86', 'bound'),
    ('msvcrt', '_set_new_mode', 'x64', 'bound'),
    ('msvcrt', '_set_new_mode', 'x86', 'bound'),
    ('msvcrt', '_setusermatherr', 'x64', 'bound'),
    ('msvcrt', '_setusermatherr', 'x86', 'bound'),
    ('msvcrt', 'terminate', 'x64', 'bound'),
    ('msvcrt', 'terminate', 'x86', 'bound'),
    ('psapi', 'GetModuleBaseName', 'x64', 'unmodeled'),
    ('psapi', 'GetModuleBaseName', 'x86', 'unmodeled'),
    ('psapi', 'GetModuleFileNameEx', 'x64', 'unmodeled'),
    ('psapi', 'GetModuleFileNameEx', 'x86', 'unmodeled'),
    ('shell32', 'ExtractIcon', 'x64', 'bound'),
    ('shell32', 'ExtractIcon', 'x86', 'bound'),
    ('user32', 'CreateDialogIndirectParam', 'x64', 'unmodeled'),
    ('user32', 'CreateDialogIndirectParam', 'x86', 'unmodeled'),
    ('user32', 'CreateWindowStation', 'x64', 'unmodeled'),
    ('user32', 'CreateWindowStation', 'x86', 'unmodeled'),
    ('user32', 'DispatchMessage', 'x64', 'unmodeled'),
    ('user32', 'DispatchMessage', 'x86', 'unmodeled'),
    ('user32', 'GetMessage', 'x64', 'unmodeled'),
    ('user32', 'GetMessage', 'x86', 'unmodeled'),
    ('user32', 'GetMonitorInfo', 'x64', 'unmodeled'),
    ('user32', 'GetMonitorInfo', 'x86', 'unmodeled'),
    ('user32', 'GetUserObjectInformation', 'x64', 'unmodeled'),
    ('user32', 'GetUserObjectInformation', 'x86', 'unmodeled'),
    ('user32', 'LoadAccelerators', 'x64', 'unmodeled'),
    ('user32', 'LoadAccelerators', 'x86', 'unmodeled'),
    ('user32', 'LoadBitmap', 'x64', 'unmodeled'),
    ('user32', 'LoadBitmap', 'x86', 'unmodeled'),
    ('user32', 'LoadCursor', 'x64', 'unmodeled'),
    ('user32', 'LoadCursor', 'x86', 'unmodeled'),
    ('user32', 'LoadIcon', 'x64', 'unmodeled'),
    ('user32', 'LoadIcon', 'x86', 'unmodeled'),
    ('user32', 'MessageBoxEx', 'x64', 'unmodeled'),
    ('user32', 'MessageBoxEx', 'x86', 'unmodeled'),
    ('user32', 'SendMessage', 'x64', 'unmodeled'),
    ('user32', 'SendMessage', 'x86', 'unmodeled'),
    ('user32', 'SetWindowLong', 'x64', 'unmodeled'),
    ('user32', 'SetWindowLong', 'x86', 'unmodeled'),
    ('user32', 'SetWindowsHookEx', 'x64', 'unmodeled'),
    ('user32', 'SetWindowsHookEx', 'x86', 'unmodeled'),
    ('wininet', 'HttpSendRequest', 'x64', 'bound'),
    ('wininet', 'HttpSendRequest', 'x86', 'bound'),
    ('wininet', 'InternetQueryOption', 'x64', 'bound'),
    ('wininet', 'InternetQueryOption', 'x86', 'bound'),
    ('wininet', 'InternetSetOption', 'x64', 'bound'),
    ('wininet', 'InternetSetOption', 'x86', 'bound'),
    ('ws2_32', 'WSASocket', 'x64', 'bound'),
    ('ws2_32', 'WSASocket', 'x86', 'bound'),
)


def safe(name):
    return ''.join(c if c.isalnum() or c == '_' else f'~{ord(c):02x}' for c in name)


def cases():
    result = {}
    for module, export, architecture, route in ROWS:
        result[f'{architecture}-{module}-{safe(export)}'] = dict(
            module=module, export=export, architecture=architecture, route=route,
            width=4 if architecture == 'x86' else 8)
    return result


def positives():
    return {f'positive-{architecture}-{module}': dict(module=module, export=export, architecture=architecture,
                                                      width=4 if architecture == 'x86' else 8)
            for module, export in POSITIVES.items() for architecture in ('x86', 'x64')}


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def program(case, header):
    guest = Probe(case, header, helpers=('SetLastError',))
    guest.call(0, [POISON])
    if case.get('route') in ('unmodeled', 'explicit'):
        guest.call(1, [])
    return guest.finish()


def twin(sample, width):
    """The same image with the OS, subsystem, stack and heap fields the Windows loader requires."""
    data = bytearray(sample)
    optional = struct.unpack_from('<I', data, 0x3c)[0] + 24
    struct.pack_into('<HH', data, optional + 0x28, 6, 0)
    struct.pack_into('<HH', data, optional + 0x30, 6, 0)
    struct.pack_into('<IIII' if width == 4 else '<QQQQ', data, optional + 0x48, 0x100000, 0x1000, 0x100000, 0x1000)
    return bytes(data)


def native_exit(path):
    ctypes.windll.kernel32.SetErrorMode(0x8003)  # No loader dialogs; children inherit the mode.
    completed = subprocess.run([str(path)], capture_output=True, timeout=60, cwd=path.parent)
    assert completed.stdout == completed.stderr == b''
    return completed.returncode & 0xFFFFFFFF


def check_native(directory, case, header, expected):
    sample = program(case, header)
    native = directory / 'native.exe'
    assert native.read_bytes() == twin(sample, case['width'])
    code = native_exit(native)
    assert code == expected, (directory.name, hex(code))
    return dict(case=directory.name, identity=list(identity(case)), native_exit=code)


def check_case(root, name, case, header):
    directory = root / OUTPUT / name
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == program(case, header)
    assert load(directory / 'specification.json') == case
    observed = check_native(directory, case, header, NOT_FOUND)
    receipt = load(root / 'bundle/rust-worker-build.json')
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['artifacts'] == []
    events = execution['api_events']
    assert events[0]['api'] == 'kernel32.SetLastError' and events[0]['arguments'] == [POISON]
    if case['route'] in ('unmodeled', 'explicit'):
        api = f'{case["module"]}.{case["export"]}'
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        _, event = events
        assert event['api'] == api and event['last_error'] == POISON and not event['pending']
        # Unmodeled names report an unsupported API; explicitly refused ones name the missing model.
        assert isinstance(event['error'], str) and event['error'] and execution['error'] == event['error']
        if case['route'] == 'unmodeled':
            assert event['error'] == f'Unsupported Windows API: {api}'
        assert event['result'] is None
        observed['emumee'] = event['error']
    else:
        assert len(events) == 1 and execution['error'] is None
        assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
        observed['emumee'] = 'loaded and returned 1 without calling the binding'
    return observed


def check_positive(root, name, case, header):
    return check_native(root / OUTPUT / name, case, header, 1)


def run(root, index):
    build_gate(root, index)
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in positives().items():
        directory = output / name
        directory.mkdir()
        (directory / 'native.exe').write_bytes(twin(program(case, headers[case['width']]), case['width']))
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        check_positive(root, name, case, headers[case['width']])
        print(f'{name} loads natively', flush=True)
    for name, case in cases().items():
        directory = output / name
        directory.mkdir()
        sample = directory / 'sample.exe'
        sample.write_bytes(program(case, headers[case['width']]))
        (directory / 'native.exe').write_bytes(twin(sample.read_bytes(), case['width']))
        atomic_write(directory / 'specification.json', json.dumps(case, indent=2) + '\n')
        completed = subprocess.run(
            [str(root / 'bundle/emumee-rs.exe'), 'run', str(sample), '--output', str(directory / 'run'),
             '--max-instructions', str(BUDGET), '--timeout-us', str(TIMEOUT_US)],
            capture_output=True, timeout=120,
        )
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == (0 if case['route'] == 'bound' else 1), (name, completed.returncode)
        check_case(root, name, case, headers[case['width']])
        print(f'{name} verified', flush=True)
    print(f'All {COUNT} export-miss controls passed', flush=True)


def proof_path(root):
    return root / f'qualified-semantic-export-misses-{fingerprint(runtime_snapshot(ROOT))}.json'


def seal(root, index, *, check=False):
    build_gate(root, index)
    selected, controls = cases(), positives()
    headers = templates(root)
    assert {path.name for path in (root / OUTPUT).iterdir() if path.is_dir()} == selected.keys() | controls.keys()
    observed = [check_case(root, name, case, headers[case['width']]) for name, case in selected.items()]
    loaded = [check_positive(root, name, case, headers[case['width']]) for name, case in controls.items()]
    paths = {REVIEW, Path(__file__).resolve(), *template_paths(root).values()}
    for directory in (root / 'bundle', root / OUTPUT):
        paths.update(path for path in directory.rglob('*') if path.is_file())
    assert len(set(map(identity, selected.values()))) == len(observed) == COUNT
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / 'bundle/rust-worker-build.json')['source_tree_sha256'],
                    contract_identities=[list(key) for key in sorted(map(identity, selected.values()))],
                    controls=observed, positive_controls=loaded,
                    artifacts=[record(path) for path in sorted(paths)])
    document['fingerprint'] = fingerprint(document)
    path = proof_path(root)
    if check:
        assert load(path) == document, 'Export miss proof differs'
    else:
        assert not path.exists(), 'Preserve sealed evidence'
        atomic_write(path, json.dumps(document, indent=2) + '\n')
    print(json.dumps(dict(contracts=COUNT, controls=len(observed), positives=len(loaded),
                          fingerprint=document['fingerprint'])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, 'Use atomic family publication'
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger['runtime_source_hashes'] == runtime_snapshot(ROOT)
    selected = {identity(case): (name, case) for name, case in cases().items()}
    claims = []
    for row in ledger['entries']:
        item = selected.get(contract_key(row))
        if item is None:
            continue
        name, case = item
        dispatch = row['rust_dispatch']
        if case['route'] != 'bound':
            assert row['status'] == 'missing_binding'
            assert dispatch['dispatch'] == {'unmodeled': 'unmodeled', 'explicit': 'explicit_unsupported'}[case['route']]
            emumee = 'emumee stops at the call with an unsupported-API error'
        else:
            assert row['status'] == 'unverified_binding' and dispatch['dispatch'] == 'model'
            assert not dispatch['legacy_placeholder']
            emumee = 'emumee keeps the frozen compatibility binding, which has no Windows counterpart to verify'
        assert row['reference_sources'], 'Every row names a frozen handler'
        claim = {field: row[field] for field in ('module', 'export', 'kind', 'architecture', 'source_fingerprint')}
        claim.update(semantic_status='not_applicable_with_proof', submitted_route='verified', behavioral_evidence=[dict(
            id=f'native-export-miss-{name}-v1',
            architecture=row['architecture'], source_fingerprint=row['source_fingerprint'],
            oracle=f'The installed {row["architecture"]} Windows loader refuses the guest\'s twin with '
                   f'STATUS_ENTRYPOINT_NOT_FOUND because {row["module"]} exports no such name; {emumee}',
            baseline=record(REVIEW), limits=dict(max_instructions=BUDGET, timeout_us=TIMEOUT_US),
            tests=[name], negative_controls=[f'positive-{row["architecture"]}-{row["module"]}'],
            artifacts=[record(path) for path in (proof_path(root), REVIEW)],
        )])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == COUNT
    return claims


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--source-index', required=True, type=Path)
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ('run', 'seal', 'check'):
        modes.add_argument(f'--{mode}', action='store_true')
    args = parser.parse_args()
    root, index = args.root.resolve(), args.source_index.resolve()
    if args.run:
        run(root, index)
    else:
        seal(root, index, check=args.check)
