"""Verify that guest registry value deletion respects names, defaults, and access."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import functions
from native_pe_registry_key_reference import ADVAPI, HKCU, INVENTORY, ROOT
from native_pe_registry_value_controls import KEY as LEGACY_KEY
from native_pe_registry_value_reference import ValueGuest
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import dynamic_call
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


KEY = 'Software\\EmumeeRegistryDeleteValue'
NAMED = bytes.fromhex('e8fe21a5')
DEFAULT = bytes.fromhex('cab0374c')
HELPERS = ('SetLastError', 'GetLastError', 'LoadLibraryA', 'GetProcAddress')
STATUSES = (6, 5, 2, 0, 2, 0, 2)


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for suffix in ('A', 'W'):
            export = 'RegDeleteValue' + suffix
            yield f'{architecture}-{export}', dict(module='advapi32', export=export, architecture=architecture,
                                                  width=pointer_width, wide=suffix == 'W')


def program(case, header):
    p = Probe(case, header, helpers=HELPERS)
    root = 0xffffffff80000001 if p.wide else HKCU
    library, key, read_only = (p.base + offset for offset in (0x3500, 0x3600, 0x3610))
    path = p.blob(KEY.encode('ascii') + b'\0')
    name = p.blob('Café\0'.encode('cp1252'))
    encoding = 'utf-16le' if case['wide'] else 'cp1252'
    casefolded = p.blob('CAFÉ\0'.encode(encoding))
    missing = p.blob('Missing\0'.encode(encoding))
    named_data, default_data = p.blob(NAMED), p.blob(DEFAULT)
    slots = {}

    p.call(2, [p.blob(b'advapi32.dll\0')])
    p.save(library)

    def support(export, args, expected):
        if export not in slots:
            address = p.base + 0x3510 + len(slots) * 16
            p.call(3, [(library,), p.blob(export.encode('ascii') + b'\0')])
            p.save(address)
            slots[export] = address
        dynamic_call(p, slots[export], args)
        p.expect(expected)

    def query(handle, value, status):
        support('RegQueryValueExA', [handle, value, 0, 0, 0, 0], status)

    def target(handle, value, expected):
        p.call(0, [POISON])
        p.call(len(HELPERS), [handle, value])
        p.expect(expected)
        p.call(1, [])
        p.expect(POISON)

    support('RegCreateKeyA', [root, path, key], 0)
    support('RegSetValueExA', [(key,), name, 0, 3, named_data, len(NAMED)], 0)
    support('RegSetValueExA', [(key,), 0, 0, 3, default_data, len(DEFAULT)], 0)
    support('RegOpenKeyExA', [root, path, 0, 1, read_only], 0)
    target(1, casefolded, 6)
    target((read_only,), casefolded, 5)
    query((read_only,), name, 0)
    target((key,), missing, 2)
    target((key,), casefolded, 0)
    query((key,), name, 2)
    target((key,), casefolded, 2)
    query((key,), 0, 0)
    target((key,), 0, 0)
    query((key,), 0, 2)
    target((key,), 0, 2)
    return p.finish()


def frozen_controls():
    raw = (ROOT / ADVAPI).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(INVENTORY.read_bytes())['sources'][ADVAPI]
    errors = SimpleNamespace(ERROR_INVALID_HANDLE=6, ERROR_FILE_NOT_FOUND=2, ERROR_SUCCESS=0)
    callback = functions(ADVAPI, raw, {'RegDeleteValue'}, {'windefs': errors})['RegDeleteValue']
    for label, case in cases():
        guest = ValueGuest(case['width'])
        suffix = 'W' if case['wide'] else 'A'
        handle = guest.add_key()
        named = guest.name('Café', suffix)
        assert guest.set(handle, named, 3, NAMED, suffix=suffix) == 0
        assert guest.set(handle, 0, 3, DEFAULT, suffix=suffix) == 0
        key = guest.reg_get_key(handle)
        assert {value.get_name() for value in key.get_values()} == {'Café', ''}
        out = guest.allocate(bytes(case['width']))
        assert guest.invoke('advapi32', 'RegOpenKeyExA', [HKCU, guest.name(LEGACY_KEY, 'A'), 0, 1, out]) == 0
        read_only = guest.read_integer(out, case['width'])
        assert read_only != handle
        context = {'name': f"advapi32.{case['export']}"}
        folded = guest.name('CAFÉ', suffix)
        vectors = ((1, folded), (read_only, folded), (handle, guest.name('Missing', suffix)),
                   (handle, folded), (handle, folded), (handle, 0), (handle, 0))
        statuses = [callback(guest, guest, list(args), context) for args in vectors]
        assert statuses == [6, 0, 2, 2, 2, 2, 2], (label, statuses)
        assert [value.get_name() for value in key.get_values()] == ['']
        assert guest.error == POISON
        yield dict(case=label, statuses=statuses)


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == program(case, header)
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None
    events = [event for event in execution['api_events'] if event['api'] == f"advapi32.{case['export']}"]
    assert [event['result'] for event in events] == list(STATUSES)
    assert all(len(event['arguments']) == 2 and event['last_error'] == POISON
               and not event['pending'] and event['error'] is None for event in events)
    assert len(execution['artifacts']) == 2
    for artifact in execution['artifacts']:
        origin, = artifact['observations']
        assert origin['kind'] == 'registry_value'
        assert origin['guest_path'].startswith(f'HKEY_CURRENT_USER\\{KEY}\\')
    assert {artifact['sha256'] for artifact in execution['artifacts']} == {
        hashlib.sha256(blob).hexdigest() for blob in (NAMED, DEFAULT)}
    return dict(case=directory.name, events=events)


def run(output, fixtures, bundle):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for label, case in cases():
        directory = output / label
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header))
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--max-instructions', str(BUDGET),
            '--timeout-us', str(TIMEOUT_US)], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        assert completed.returncode == 0, (label, completed.stderr)
        verify_case(directory, case, header, receipt)
        print(f'{label} verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    args = parser.parse_args()
    if args.output is None:
        print(json.dumps(list(frozen_controls()), indent=2))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve())
