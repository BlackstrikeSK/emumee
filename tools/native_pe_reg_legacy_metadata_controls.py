"""Verify exact unsuffixed guest registry key enumeration and metadata."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from types import MethodType, SimpleNamespace

from native_pe_crt_string_reference import functions
from native_pe_registry_key_reference import ADVAPI, HKCU, INVENTORY, ROOT, ROOTS
from native_pe_registry_value_reference import ValueGuest
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import dynamic_call, read_dword
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe


EXPORTS = ('RegEnumKey', 'RegQueryInfoKey')
KEY = 'Software\\EmumeeRegistryLegacyMetadata'
CHILD = 'Café'
STATUS = {'RegEnumKey': (234, 0, 259, 6, 87), 'RegQueryInfoKey': (6, 87, 0, 0, 998)}
HELPERS = ('SetLastError', 'GetLastError', 'LoadLibraryA', 'GetProcAddress')


def cases():
    for architecture, pointer_width in (('x86', 4), ('x64', 8)):
        for export in EXPORTS:
            yield f'{architecture}-{export}', dict(module='advapi32', export=export, architecture=architecture,
                                                  width=pointer_width)


def program(case, header):
    p = Probe(case, header, helpers=HELPERS)
    root = 0xffffffff80000001 if p.wide else HKCU
    library, create_key, parent, child = (p.base + offset for offset in (0x3500, 0x3510, 0x3520, 0x3530))
    path = p.blob(KEY.encode('ascii') + b'\0')
    name = p.blob(CHILD.encode('cp1252') + b'\0')
    p.call(2, [p.blob(b'advapi32.dll\0')])
    p.save(library)
    p.call(3, [(library,), p.blob(b'RegCreateKeyA\0')])
    p.save(create_key)
    for handle, subkey, destination in ((root, path, parent), ((parent,), name, child)):
        dynamic_call(p, create_key, [handle, subkey, destination])
        p.expect(0)

    def target(args, expected):
        p.call(0, [POISON])
        p.call(len(HELPERS), args)
        p.expect(expected)
        p.call(1, [])
        p.expect(POISON)

    def check(address, raw):
        for offset in range(0, len(raw), 4):
            read_dword(p, address + offset, int.from_bytes(raw[offset:offset+4], 'little'))

    if case['export'] == 'RegEnumKey':
        name_buffer = p.blob(b'\xa5' * 16)
        target([(parent,), 0, name_buffer, len(CHILD)], 234)
        check(name_buffer, b'\xa5' * 16)
        target([(parent,), 0, name_buffer, len(CHILD) + 1], 0)
        expected = (CHILD + '\0').encode('cp1252').ljust(16, b'\xa5')
        check(name_buffer, expected)
        target([(parent,), 1, name_buffer, 16], 259)
        target([1, 0, name_buffer, 16], 6)
        target([(parent,), 0, 0, 16], 87)
        check(name_buffer, expected)
    else:
        # cSubKeys, cchMaxSubKey, cchMaxClass, cValues, cchMaxValueName,
        # cbMaxValueData, cbSecurityDescriptor.
        outputs = p.blob(b'\xa5' * 28)
        absent = [0] * 11
        columns = [outputs + i * 4 for i in range(7)]
        target([1, *absent], 6)
        target([(parent,), 0, 0, 1, *columns, 0], 87)
        check(outputs, b'\xa5' * 28)
        target([(parent,), *absent], 0)
        target([(parent,), 0, 0, 0, *columns, 0], 0)
        check(outputs, b''.join(value.to_bytes(4, 'little') for value in (1, len(CHILD), 0, 0, 0, 0, 0)))
        target([(parent,), 0, 0, 0, outputs, 1, *columns[2:], 0], 998)
        check(outputs, b''.join(value.to_bytes(4, 'little') for value in (1, len(CHILD), 0, 0, 0, 0, 0)))
    return p.finish()


def frozen_controls():
    raw = (ROOT / ADVAPI).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads(INVENTORY.read_bytes())['sources'][ADVAPI]
    errors = SimpleNamespace(ERROR_INVALID_HANDLE=6, ERROR_NO_MORE_ITEMS=259, ERROR_SUCCESS=0)
    callbacks = functions(ADVAPI, raw, {*EXPORTS, 'RegEnumKeyEx'},
                          {'windefs': errors, 'REG_LIST': 'list',
                           'regdefs': SimpleNamespace(get_hkey_type=ROOTS.get)})
    for label, case in cases():
        guest = ValueGuest(case['width'])
        parent = guest.add_key()
        out = guest.allocate(bytes(case['width']))
        assert guest.invoke('advapi32', 'RegCreateKeyA', [parent, guest.name(CHILD, 'A'), out]) == 0
        child = guest.reg_get_key(guest.read_integer(out, case['width']))
        guest.RegEnumKeyEx = MethodType(callbacks['RegEnumKeyEx'], guest)
        guest.reg_get_subkeys = guest.regman.get_subkeys
        callback = callbacks[case['export']]
        context = {'name': f"advapi32.{case['export']}"}
        buffer = guest.allocate(b'\xa5' * 128)
        if case['export'] == 'RegEnumKey':
            assert child.get_path().endswith('\\' + CHILD)
            assert guest.reg_get_subkeys(guest.reg_get_key(parent)) == [CHILD]
            try:
                callback(guest, guest, [parent, 0, buffer, 1], context)
            except AttributeError as error:
                assert error.name == 'get_path' and error.obj == CHILD
                status = 'string_has_no_get_path'
            else:
                raise AssertionError('Expected the frozen enumeration callback to reject its string entry')
        else:
            status = callback(guest, guest, [parent, 0, 0, 0, *[buffer+i*4 for i in range(7)], 0], context)
            assert status == 0
        assert guest.error == POISON and guest.mem_read(buffer, 128) == b'\xa5' * 128
        yield dict(case=label, status=status, memory=guest.mem_read(buffer, 128).hex())


def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    assert sample.read_bytes() == program(case, header)
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    events = [event for event in execution['api_events'] if event['api'] == f"advapi32.{case['export']}"]
    assert [event['result'] for event in events] == list(STATUS[case['export']])
    argc = 4 if case['export'] == 'RegEnumKey' else 12
    assert all(len(event['arguments']) == argc and event['last_error'] == POISON
               and not event['pending'] and event['error'] is None for event in events)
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
