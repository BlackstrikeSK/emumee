"""Verify ADVAPI32 LookupPrivilegeValue, LookupPrivilegeName and LookupPrivilegeDisplayName in guests."""

import argparse
import ast
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from types import SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load
from native_pe_semantic_winstrings import templates
from native_pe_winstrings_guest import Probe, packed


TOKENS = 'src/emumee/tokens.py'
BASELINE = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/advapi32.py'
COMMON = '.venv/Lib/site-packages/speakeasy/common.py'
# Export -> (operation, argc, frozen hook)
EXPORTS = {
    'LookupPrivilegeValueW': ('value', 3, '_lookup_privilege_value'),
    'LookupPrivilegeValueA': ('value', 3, '_lookup_privilege_value'),
    'LookupPrivilegeNameW': ('name', 4, '_lookup_privilege_name'),
    'LookupPrivilegeNameA': ('name', 4, '_lookup_privilege_name'),
    'LookupPrivilegeDisplayNameW': ('display', 5, '_lookup_privilege_display_name'),
    'LookupPrivilegeDisplayNameA': ('display', 5, '_lookup_privilege_display_name'),
}
HELPERS = ('SetLastError', 'GetLastError', 'GetThreadUILanguage')
# The persona's computer name stands where the measurements used this host's (COMP).
PERSONA_HOST = 'DESKTOP-7F4M2Q9'
CC = 0xCC
HIGH = 0x3400
B = chr(92)
CHUNK = 12

# Measured on the installed x86 and x64 advapi32 (identical); see measured.json and native.json.
# System names: None is NULL, COMP the computer's own name. 'ui' is the calling thread's UI language.
# LookupPrivilegeValue: (system, name, result, last error, LUID written or None for untouched)
VALUE = [
    (None, 'SeDebugPrivilege', 1, 0, (20, 0)),
    (None, 'sedebugprivilege', 1, 0, (20, 0)),
    (None, 'SESHUTDOWNPRIVILEGE', 1, 0, (19, 0)),
    (None, 'SeCreateTokenPrivilege', 1, 0, (2, 0)),
    (None, 'SeDelegateSessionUserImpersonatePrivilege', 1, 0, (36, 0)),
    (None, 'SeDebugPrivilegeX', 0, 1313, (0, 0)),
    (None, '', 0, 1313, (0, 0)),
    (None, ' SeDebugPrivilege', 0, 1313, (0, 0)),
    (None, None, 0, 1313, (0, 0)),
    (None, 'SeUnsolicitedInputPrivilege', 0, 1313, (0, 0)),
    (None, 'SeTcbPrivilege', 1, 0, (7, 0)),
    ('', 'SeDebugPrivilege', 1, 0, (20, 0)),
    ('.', 'SeDebugPrivilege', 1, 997, (20, 0)),
    ('localhost', 'SeDebugPrivilege', 1, 997, (20, 0)),
    ('127.0.0.1', 'SeDebugPrivilege', 1, 997, (20, 0)),
    (f'{B}{B}.', 'SeDebugPrivilege', 1, 997, (20, 0)),
    (f'{B}{B}LocalHost', 'SeDebugPrivilege', 1, 997, (20, 0)),
    ('COMP', 'SeDebugPrivilege', 1, 0, (20, 0)),
    (f'{B}{B}COMP', 'SeDebugPrivilege', 1, 0, (20, 0)),
    ('comp.', 'SeDebugPrivilege', 1, 0, (20, 0)),
    (f'{B}{B}', 'SeDebugPrivilege', 0, 1210, None),
    ('zzqqnohost', 'SeDebugPrivilege', 0, 1722, None),
    (' ', 'SeDebugPrivilege', 0, 1722, None),
    ('zzqqnohost', 'SeFoo', 0, 1722, None),
    ('.', 'SeFoo', 0, 1313, (0, 0)),
    ('COMP', 'SeFoo', 0, 1313, (0, 0)),
    (f'{B}{B}', 'SeFoo', 0, 1210, None),
]
# LookupPrivilegeName: (system, low, high, capacity, null LUID, null buffer, null count,
#                       result, last error, count afterwards, text written or None)
NAME = [
    (None, 20, 0, 64, 0, 0, 0, 1, 0, 16, 'SeDebugPrivilege'),
    (None, 20, 0, 17, 0, 0, 0, 1, 0, 16, 'SeDebugPrivilege'),
    (None, 20, 0, 16, 0, 0, 0, 0, 122, 17, None),
    (None, 20, 0, 0, 0, 0, 0, 0, 122, 17, None),
    (None, 20, 0, 0, 0, 1, 0, 0, 122, 17, None),
    (None, 2, 0, 64, 0, 0, 0, 1, 0, 22, 'SeCreateTokenPrivilege'),
    (None, 36, 0, 64, 0, 0, 0, 1, 0, 41, 'SeDelegateSessionUserImpersonatePrivilege'),
    (None, 36, 0, 42, 0, 0, 0, 1, 0, 41, 'SeDelegateSessionUserImpersonatePrivilege'),
    (None, 36, 0, 41, 0, 0, 0, 0, 122, 42, None),
    (None, 0, 0, 64, 0, 0, 0, 0, 1313, 64, None),
    (None, 1, 0, 64, 0, 0, 0, 0, 1313, 64, None),
    (None, 37, 0, 64, 0, 0, 0, 0, 1313, 64, None),
    (None, 20, 1, 64, 0, 0, 0, 0, 1313, 64, None),
    (None, 20, 4294967295, 64, 0, 0, 0, 0, 1313, 64, None),
    (None, 99, 0, 0, 0, 0, 0, 0, 1313, 0, None),
    (None, 20, 0, 64, 1, 0, 0, 0, 1780, 64, None),
    (None, 20, 0, 64, 1, 1, 1, 0, 1780, 64, None),
    (None, 99, 0, 64, 1, 0, 0, 0, 1780, 64, None),
    ('', 20, 0, 64, 0, 0, 0, 1, 0, 16, 'SeDebugPrivilege'),
    ('.', 20, 0, 64, 0, 0, 0, 1, 997, 16, 'SeDebugPrivilege'),
    ('COMP', 20, 0, 64, 0, 0, 0, 1, 0, 16, 'SeDebugPrivilege'),
    (f'{B}{B}', 20, 0, 64, 0, 0, 0, 0, 1210, 64, None),
    ('zzqqnohost', 20, 0, 64, 0, 0, 0, 0, 1722, 64, None),
    ('localhost', 20, 0, 3, 0, 0, 0, 0, 122, 17, None),
    ('zzqqnohost', 20, 0, 64, 1, 0, 0, 0, 1722, 64, None),
]
# LookupPrivilegeDisplayName: (system, name, capacity, null buffer, null count, null language,
#                              result, last error, count afterwards, language or None, text or None)
DISPLAY = [
    (None, 'SeDebugPrivilege', 64, 0, 0, 0, 1, 0, 14, 'ui', 'Debug programs'),
    (None, 'sedebugprivilege', 64, 0, 0, 0, 1, 0, 14, 'ui', 'Debug programs'),
    (None, 'SeDebugPrivilege', 15, 0, 0, 0, 1, 0, 14, 'ui', 'Debug programs'),
    (None, 'SeDebugPrivilege', 14, 0, 0, 0, 0, 122, 15, 'ui', None),
    (None, 'SeDebugPrivilege', 0, 0, 0, 0, 0, 122, 15, 'ui', None),
    (None, 'SeDebugPrivilege', 0, 1, 0, 0, 0, 122, 15, 'ui', None),
    (None, 'SeDelegateSessionUserImpersonatePrivilege', 80, 0, 0, 0, 1, 0, 66, 'ui',
     'Obtain an impersonation token for another user in the same session'),
    (None, 'SeTcbPrivilege', 36, 0, 0, 0, 1, 0, 35, 'ui', 'Act as part of the operating system'),
    (None, 'SeTcbPrivilege', 35, 0, 0, 0, 0, 122, 36, 'ui', None),
    (None, 'SeFoo', 64, 0, 0, 0, 0, 1313, 64, None, None),
    (None, '', 64, 0, 0, 0, 0, 1313, 64, None, None),
    (None, None, 64, 0, 0, 0, 0, 1313, 64, None, None),
    (None, 'SeFoo', 64, 0, 0, 1, 0, 1313, 64, None, None),
    (None, 'SeFoo', 64, 1, 1, 1, 0, 1313, 64, None, None),
    ('', 'SeDebugPrivilege', 64, 0, 0, 0, 1, 0, 14, 'ui', 'Debug programs'),
    ('.', 'SeDebugPrivilege', 64, 0, 0, 0, 1, 997, 14, 'ui', 'Debug programs'),
    ('COMP', 'SeDebugPrivilege', 64, 0, 0, 0, 1, 0, 14, 'ui', 'Debug programs'),
    (f'{B}{B}', 'SeDebugPrivilege', 64, 0, 0, 0, 0, 1210, 64, None, None),
    ('zzqqnohost', 'SeDebugPrivilege', 64, 0, 0, 0, 0, 1722, 64, None, None),
    ('localhost', 'SeDebugPrivilege', 3, 0, 0, 0, 0, 122, 15, 'ui', None),
    ('zzqqnohost', 'SeDebugPrivilege', 64, 0, 0, 1, 0, 1722, 64, None, None),
]
# Every LUID low part from 0 to 39 (high part 0) answers its name or ERROR_NO_SUCH_PRIVILEGE, and every
# name answers its English display text (this host has no resource for its UI language, 0x41b).
PRIVILEGES = [
    (2, 'SeCreateTokenPrivilege', 'Create a token object'),
    (3, 'SeAssignPrimaryTokenPrivilege', 'Replace a process level token'),
    (4, 'SeLockMemoryPrivilege', 'Lock pages in memory'),
    (5, 'SeIncreaseQuotaPrivilege', 'Adjust memory quotas for a process'),
    (6, 'SeMachineAccountPrivilege', 'Add workstations to domain'),
    (7, 'SeTcbPrivilege', 'Act as part of the operating system'),
    (8, 'SeSecurityPrivilege', 'Manage auditing and security log'),
    (9, 'SeTakeOwnershipPrivilege', 'Take ownership of files or other objects'),
    (10, 'SeLoadDriverPrivilege', 'Load and unload device drivers'),
    (11, 'SeSystemProfilePrivilege', 'Profile system performance'),
    (12, 'SeSystemtimePrivilege', 'Change the system time'),
    (13, 'SeProfileSingleProcessPrivilege', 'Profile single process'),
    (14, 'SeIncreaseBasePriorityPrivilege', 'Increase scheduling priority'),
    (15, 'SeCreatePagefilePrivilege', 'Create a pagefile'),
    (16, 'SeCreatePermanentPrivilege', 'Create permanent shared objects'),
    (17, 'SeBackupPrivilege', 'Back up files and directories'),
    (18, 'SeRestorePrivilege', 'Restore files and directories'),
    (19, 'SeShutdownPrivilege', 'Shut down the system'),
    (20, 'SeDebugPrivilege', 'Debug programs'),
    (21, 'SeAuditPrivilege', 'Generate security audits'),
    (22, 'SeSystemEnvironmentPrivilege', 'Modify firmware environment values'),
    (23, 'SeChangeNotifyPrivilege', 'Bypass traverse checking'),
    (24, 'SeRemoteShutdownPrivilege', 'Force shutdown from a remote system'),
    (25, 'SeUndockPrivilege', 'Remove computer from docking station'),
    (26, 'SeSyncAgentPrivilege', 'Synchronize directory service data'),
    (27, 'SeEnableDelegationPrivilege', 'Enable computer and user accounts to be trusted for delegation'),
    (28, 'SeManageVolumePrivilege', 'Perform volume maintenance tasks'),
    (29, 'SeImpersonatePrivilege', 'Impersonate a client after authentication'),
    (30, 'SeCreateGlobalPrivilege', 'Create global objects'),
    (31, 'SeTrustedCredManAccessPrivilege', 'Access Credential Manager as a trusted caller'),
    (32, 'SeRelabelPrivilege', 'Modify an object label'),
    (33, 'SeIncreaseWorkingSetPrivilege', 'Increase a process working set'),
    (34, 'SeTimeZonePrivilege', 'Change the time zone'),
    (35, 'SeCreateSymbolicLinkPrivilege', 'Create symbolic links'),
    (36, 'SeDelegateSessionUserImpersonatePrivilege',
     'Obtain an impersonation token for another user in the same session'),
]
UNKNOWN_LUIDS = (0, 1, 37, 38, 39)

# Samples that end in a native access violation. Each is (system, operands) for one call; the ANSI
# Name and DisplayName forms read the count before anything else.
FAULTS = {
    'LookupPrivilegeValueW': {'null-luid': ('value', None, 'SeDebugPrivilege', 'null')},
    'LookupPrivilegeValueA': {'null-luid': ('value', None, 'SeDebugPrivilege', 'null')},
    'LookupPrivilegeNameW': {'null-count': ('name', None, 20, 64, 'count'),
                             'null-buffer': ('name', None, 20, 64, 'buffer')},
    'LookupPrivilegeNameA': {'null-count-first': ('name', None, 20, 64, 'luid+count'),
                             'null-buffer': ('name', None, 20, 64, 'buffer')},
    'LookupPrivilegeDisplayNameW': {'null-language': ('display', None, 'SeDebugPrivilege', 0, 'language'),
                                    'null-count': ('display', None, 'SeDebugPrivilege', 64, 'count'),
                                    'null-buffer': ('display', None, 'SeDebugPrivilege', 64, 'buffer')},
    'LookupPrivilegeDisplayNameA': {'null-count-first': ('display', 'zzqqnohost', 'SeFoo', 64, 'count'),
                                    'null-language': ('display', None, 'SeDebugPrivilege', 0, 'language'),
                                    'null-buffer': ('display', None, 'SeDebugPrivilege', 64, 'buffer')},
}


def wide_of(export):
    return export.endswith('W')


def vectors(export):
    """The non-fault vectors for one export. The ANSI forms fault where W passes a null count."""
    operation = EXPORTS[export][0]
    wide = wide_of(export)
    if operation == 'value':
        rows = [('value',) + row for row in VALUE]
        rows += [('value', None, name, 1, 0, (luid, 0)) for luid, name, _ in PRIVILEGES]
    elif operation == 'name':
        rows = [('name',) + row for row in NAME if wide or not row[6]]
        rows += [('name', None, luid, 0, 64, 0, 0, 0, 1, 0, len(name), name) for luid, name, _ in PRIVILEGES]
        rows += [('name', None, luid, 0, 64, 0, 0, 0, 0, 1313, 64, None) for luid in UNKNOWN_LUIDS]
    else:
        rows = [('display',) + row for row in DISPLAY if wide or not row[4]]
        rows += [('display', None, name, 80, 0, 0, 0, 1, 0, len(text), 'ui', text) for _, name, text in PRIVILEGES]
    return rows


def suites(export):
    count = (len(vectors(export)) + CHUNK - 1) // CHUNK
    return [f'lookup-{index}' for index in range(count)] + [f'fault-{label}' for label in FAULTS[export]]


def cases():
    for architecture, width in (('x86', 4), ('x64', 8)):
        for export in EXPORTS:
            for suite in suites(export):
                yield f'{architecture}-{export}-{suite}', dict(
                    module='advapi32', export=export, suite=suite, architecture=architecture, width=width)


def identity(case):
    return case['module'], case['export'], 'function', case['architecture']


def system_text(system):
    if system is None:
        return None
    return system.replace('COMP', PERSONA_HOST).replace('comp', PERSONA_HOST.lower())


def encode(text, wide):
    return (text + '\0').encode('utf-16le' if wide else 'cp1252')


def image(text, wide):
    """The text and its terminator, then 0xCC to the next dword and one more 0xCC dword."""
    raw = b'' if text is None else encode(text, wide)
    return raw + bytes([CC]) * (-len(raw) % 4 + 4)


class Builder:
    def __init__(self, case, header):
        self.case = case
        self.width = case['width']
        self.wide = wide_of(case['export'])
        self.x64 = self.width == 8
        self.p = Probe(case, header, helpers=HELPERS)
        self.target = len(HELPERS)
        self.mask = (1 << (8 * self.width)) - 1
        self.calls = []
        self.high = HIGH
        self.ui = self.place(bytes(8))
        self.p.call(2, [])
        self.p.code += bytes.fromhex('0fb7c0')  # movzx eax, ax
        self.p.code += (b'\x48' if self.x64 else b'') + b'\xa3' + packed(self.ui, self.width)

    def place(self, raw):
        size = (len(raw) + 15) & ~15
        address = self.p.base + self.high
        self.p.write(self.high, raw.ljust(size, bytes([CC])))
        self.high += size
        assert self.high <= 0x7000
        return address

    def text(self, value):
        return 0 if value is None else self.place(encode(system_text(value), self.wide))

    def check(self, address, raw):
        if len(raw) <= 16:
            for offset in range(0, len(raw), 4):
                self.p.code += b'\xa1' + packed(address + offset, self.width)
                self.p.expect(int.from_bytes(raw[offset:offset + 4], 'little'))
            return
        expected = self.place(raw)
        self.p.code += bytes.fromhex('5657')
        self.p.code += bytes.fromhex('48be' if self.x64 else 'be') + packed(address, self.width)
        self.p.code += bytes.fromhex('48bf' if self.x64 else 'bf') + packed(expected, self.width)
        self.p.code += bytes.fromhex('b9') + packed(len(raw), 4)
        self.p.code += bytes.fromhex('fcf3a65f5e7401cc')

    def check_ui(self, address):
        """The stored language equals the thread's UI language."""
        self.p.code += b'\xa1' + packed(address, self.width)
        if self.x64:
            self.p.code += bytes.fromhex('48ba') + packed(self.ui, 8) + bytes.fromhex('3b02')
        else:
            self.p.code += bytes.fromhex('3b05') + packed(self.ui, 4)
        self.p.code += bytes.fromhex('7401cc')

    def invoke(self, arguments):
        self.p.call(0, [POISON])
        self.p.call(self.target, arguments)

    def finish_call(self, arguments, result, error, memory, extra=None):
        self.p.expect(result)
        self.p.call(1, [])
        self.p.expect(error)
        for address, raw in memory:
            if raw == 'ui':
                self.check_ui(address)
            else:
                self.check(address, raw)
        call = dict(arguments=[value & self.mask for value in arguments], result=result, last_error=error,
                    memory=[[address, raw if raw == 'ui' else raw.hex()] for address, raw in memory])
        call.update(extra or {})
        self.calls.append(call)

    def value(self, system, name, result, error, luid):
        slot = self.place(bytes([CC]) * 8)
        arguments = [self.text(system), self.text(name), slot]
        self.invoke(arguments)
        written = bytes([CC]) * 8 if luid is None else struct.pack('<II', *luid)
        self.finish_call(arguments, result, error, [(slot, written)])

    def name(self, system, low, high, capacity, nullluid, nullbuffer, nullcount, result, error, after, text):
        luid = 0 if nullluid else self.place(struct.pack('<II', low, high))
        buffer = 0 if nullbuffer else self.place(bytes([CC]) * 96)
        count = 0 if nullcount else self.place(struct.pack('<I', capacity))
        arguments = [self.text(system), luid, buffer, count]
        self.invoke(arguments)
        memory = [] if nullcount else [(count, struct.pack('<I', after))]
        if not nullbuffer:
            memory.append((buffer, image(text, self.wide)))
        self.finish_call(arguments, result, error, memory)

    def display(self, system, name, capacity, nullbuffer, nullcount, nulllanguage, result, error, after, language,
                text):
        buffer = 0 if nullbuffer else self.place(bytes([CC]) * 160)
        count = 0 if nullcount else self.place(struct.pack('<I', capacity))
        slot = 0 if nulllanguage else self.place(bytes([CC]) * 4)
        arguments = [self.text(system), self.text(name), buffer, count, slot]
        self.invoke(arguments)
        memory = [] if nullcount else [(count, struct.pack('<I', after))]
        if not nulllanguage:
            memory.append((slot, 'ui' if language == 'ui' else bytes([CC]) * 4))
        if not nullbuffer:
            memory.append((buffer, image(text, self.wide)))
        self.finish_call(arguments, result, error, memory)

    def fault(self, spec):
        operation, system, operand, capacity_or_null, *rest = spec
        if operation == 'value':
            arguments = [self.text(system), self.text(operand), 0]
            size = 8
        elif operation == 'name':
            null = rest[0]
            luid = 0 if 'luid' in null else self.place(struct.pack('<II', operand, 0))
            buffer = 0 if null == 'buffer' else self.place(bytes([CC]) * 96)
            count = 0 if 'count' in null else self.place(struct.pack('<I', capacity_or_null))
            arguments = [self.text(system), luid, buffer, count]
            text = next(name for luid_, name, _ in PRIVILEGES if luid_ == operand)
            # A null buffer faults on the copy of the name and its terminator; otherwise on the count.
            size = len(encode(text, self.wide)) if null == 'buffer' else 4
        else:
            null = rest[0]
            buffer = 0 if null == 'buffer' else self.place(bytes([CC]) * 160)
            count = 0 if null == 'count' else self.place(struct.pack('<I', capacity_or_null))
            slot = 0 if null == 'language' else self.place(bytes([CC]) * 4)
            arguments = [self.text(system), self.text(operand), buffer, count, slot]
            text = next((t for _, n, t in PRIVILEGES if n == operand), None)
            size = len(encode(text, self.wide)) if null == 'buffer' else 4
        self.invoke(arguments)
        self.calls.append(dict(arguments=[value & self.mask for value in arguments], fault=True, size=size))


def program(case, header):
    b = Builder(case, header)
    suite = case['suite']
    if suite.startswith('lookup-'):
        index = int(suite.split('-')[1])
        for row in vectors(case['export'])[index * CHUNK:(index + 1) * CHUNK]:
            getattr(b, row[0])(*row[1:])
    else:
        b.fault(FAULTS[case['export']][suite.removeprefix('fault-')])
    return b.p.finish(), b.calls


# Frozen reference ---------------------------------------------------------------------------------

def frozen_hooks():
    """The pinned emumee token hooks that registered these exports, with their constants."""
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / TOKENS).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][TOKENS]
    rows = {row['export']: row for row in inventory['entries'] if row['module'] == 'advapi32'
            and row['export'] in EXPORTS}
    assert rows.keys() == EXPORTS.keys()
    text = raw.decode('utf-8')
    lines = text.splitlines()
    for export, (_, argc, hook) in EXPORTS.items():
        row = rows[export]
        assert row['source'] == TOKENS and row['argc'] == argc, row
        registration = lines[row['line'] - 1] + lines[row['line']]
        assert f'self.{hook},' in registration and f'argc={argc}' in registration, registration
    constants = dict(struct=struct)
    tree = ast.parse(raw)
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name.startswith(('ERROR_', 'PRIVILEGE_')):
                constants[name] = ast.literal_eval(node.value)
    common = (ROOT / COMMON).read_text(encoding='utf-8')
    assert 'PERM_MEM_READ = 0x02' in common and 'PERM_MEM_WRITE = 0x04' in common
    constants['common'] = SimpleNamespace(PERM_MEM_READ=2, PERM_MEM_WRITE=4)
    names = {'_read_guest_string', '_write_privilege_text', '_access', *(hook for _, _, hook in EXPORTS.values())}
    return functions(TOKENS, raw, names, constants)


class FrozenGuest:
    """The sample image as the pinned hooks see it."""

    def __init__(self, case, image_bytes):
        self.base = 0x140000000 if case['width'] == 8 else 0x400000
        self.memory = bytearray(image_bytes)
        self.last_error = POISON

    def _locate(self, address, size):
        rva = address - self.base
        if 0x2000 <= rva and rva + size <= 0x7000:
            return rva - 0xe00
        raise MemoryError(f'unmapped frozen access at {address:#x}')

    def mem_read(self, address, size):
        offset = self._locate(address, size)
        return bytes(self.memory[offset:offset + size])

    def mem_write(self, address, data):
        offset = self._locate(address, len(data))
        self.memory[offset:offset + len(data)] = data

    def get_address_map(self, address):
        if 0x2000 <= address - self.base < 0x7000:
            return SimpleNamespace(base=self.base + 0x2000, size=0x5000, prot=6, free=False)
        return None

    def set_last_error(self, error):
        self.last_error = error


def frozen_controls(fixtures):
    hooks = frozen_hooks()
    headers = templates(fixtures)
    results = []
    for name, case in cases():
        image_bytes, calls = program(case, headers[case['width']])
        guest = FrozenGuest(case, image_bytes)
        tokens = SimpleNamespace(read_guard=None, write_guard=None)
        for hook_name, function in hooks.items():
            setattr(tokens, hook_name, function.__get__(tokens))
        hook = getattr(tokens, EXPORTS[case['export']][2])
        observed = []
        for call in calls:
            guest.last_error = POISON
            try:
                value, error = hook(guest, case['export'], None, list(call['arguments'])), None
            except Exception as exc:  # The pinned hooks may raise on some inputs.
                value, error = None, f'{type(exc).__name__}: {exc}'
            if call.get('fault'):
                matches = error is not None
                contents = []
            else:
                contents = [guest.mem_read(address, 4).hex() if raw == 'ui' else
                            guest.mem_read(address, len(bytes.fromhex(raw))).hex() for address, raw in call['memory']]
                expected = ['ui' if raw == 'ui' else raw for _, raw in call['memory']]
                memory_ok = all(raw == 'ui' and seen == struct.pack('<I', 0x409).hex() or raw == seen
                                for raw, seen in zip(expected, contents))
                matches = (error is None and value == call['result'] and guest.last_error == call['last_error']
                           and memory_ok)
            observed.append(dict(result=value, last_error=guest.last_error, error=error, memory=contents,
                                 matches=matches))
        results.append(dict(case=name, export=case['export'], architecture=case['architecture'],
                            observed=observed, diverges=not all(item['matches'] for item in observed)))
    return results


# Native reference ---------------------------------------------------------------------------------

def host_system(system, host):
    if system is None:
        return '-'
    return system.replace('COMP', host).replace('comp', host.lower())


def probe_line(export, row, host):
    """The probe command for one vector; the host's own name stands for COMP."""
    wide = wide_of(export)
    w = 'W' if wide else 'A'

    def hexed(text):
        if text is None:
            return '-'
        return text.encode('utf-16le' if wide else 'cp1252').hex() or '--'

    operation = row[0]
    system = hexed(None if row[1] is None else host_system(row[1], host))
    if operation == 'value':
        return f'value {w} {system} {hexed(row[2])} 0'
    if operation == 'name':
        _, _, low, high, capacity, nullluid, nullbuffer, nullcount, *_ = row
        return f'name {w} {system} {low} {high} {capacity} {nullluid} {nullbuffer} {nullcount}'
    _, _, name, capacity, nullbuffer, nullcount, nulllanguage, *_ = row
    return f'display {w} {system} {hexed(name)} {capacity} {nullbuffer} {nullcount} {nulllanguage}'


def fault_line(export, spec, host):
    wide = wide_of(export)
    w = 'W' if wide else 'A'

    def hexed(text):
        return '-' if text is None else text.encode('utf-16le' if wide else 'cp1252').hex()

    operation, system, operand, *rest = spec
    system = hexed(None if system is None else host_system(system, host))
    if operation == 'value':
        return f'value {w} {system} {hexed(operand)} 1'
    capacity, null = rest
    if operation == 'name':
        return (f'name {w} {system} {operand} 0 {capacity} {int("luid" in null)} {int(null == "buffer")} '
                f'{int("count" in null)}')
    return (f'display {w} {system} {hexed(operand)} {capacity} {int(null == "buffer")} {int(null == "count")} '
            f'{int(null == "language")}')


def measured_matches(export, row, record, language):
    wide = wide_of(export)
    operation = row[0]
    if operation == 'value':
        _, _, _, result, error, luid = row
        return (record['result'], record['last_error'], record['luid']) == (
            result, error, [0xCCCCCCCC, 0xCCCCCCCC] if luid is None else list(luid))
    buffer = bytes.fromhex(record['buffer'])
    if operation == 'name':
        *_, result, error, after, text = row
    else:
        *_, result, error, after, expected_language, text = row
        if record['language'] != (language if expected_language == 'ui' else 0xCCCCCCCC):
            return False
    written = image(text, wide)
    return ((record['result'], record['last_error'], record['count']) == (result, error, after)
            and buffer[:len(written)] == written and not buffer[len(written):].strip(bytes([CC])))


def native_controls(probes):
    """Run every vector and fault sample on the installed x86 and x64 advapi32, one process each."""
    import os
    host = os.environ['COMPUTERNAME']
    results = {}
    for executable in ('probe-x86.exe', 'probe-amd64.exe'):
        language = json.loads(subprocess.run([str(probes / executable)], input='lang\n', capture_output=True,
                                             text=True, check=True, timeout=60).stdout)['thread_ui']
        answers = {}
        for export in EXPORTS:
            rows = vectors(export)
            lines = [probe_line(export, row, host) for row in rows]
            completed = subprocess.run([str(probes / executable)], input='\n'.join(lines) + '\n',
                                       capture_output=True, text=True, check=True, timeout=600)
            records = [json.loads(line) for line in completed.stdout.splitlines()]
            assert len(records) == len(rows)
            for row, record in zip(rows, records):
                assert measured_matches(export, row, record, language), (executable, export, row, record)
            faults = {}
            for label, spec in FAULTS[export].items():
                completed = subprocess.run([str(probes / executable)], input=fault_line(export, spec, host) + '\n',
                                           capture_output=True, text=True, timeout=120)
                faults[label] = json.loads(completed.stdout)
                assert faults[label] == dict(fault=0xC0000005), (executable, export, label, faults[label])
            answers[export] = dict(vectors=len(rows), faults=faults)
        results[executable] = dict(thread_ui_language=language, exports=answers)
    return results


# Guest verification -------------------------------------------------------------------------------

def verify_case(directory, case, header, receipt):
    sample = directory / 'sample.exe'
    image_bytes, calls = program(case, header)
    assert sample.read_bytes() == image_bytes
    execution = check_submitted(directory, sample, case['architecture'], receipt, None)
    helpers = {f'kernel32.{name}' for name in ('SetLastError', 'GetLastError')}
    events = [event for event in execution['api_events'] if event['api'] not in helpers]
    language, *events = events
    assert language['api'] == 'kernel32.GetThreadUILanguage' and language['result'], language
    target = f'advapi32.{case["export"]}'
    if calls[0].get('fault'):
        event, = events
        assert execution['completion_reason'] == 'error' and execution['guest_entry_return'] is None
        assert event['api'] == target and event['arguments'] == calls[0]['arguments'], event
        assert event['result'] is None and event['error'] is not None and event['error'] == execution['error']
        assert event['error'].startswith(f'API guest range0x0+{calls[0]["size"]:#x} lacks permission'), event['error']
        return dict(case=directory.name, thread_ui_language=language['result'], error=event['error'])
    assert execution['completion_reason'] == 'entry_return' and execution['guest_entry_return'] == 1
    assert execution['error'] is None and not execution['artifacts']
    for event, call in zip(events, calls, strict=True):
        assert event['api'] == target, event
        assert event['arguments'] == call['arguments'], (event, call)
        assert event['result'] == call['result'] and event['last_error'] == call['last_error'], (event, call)
        assert not event['pending'] and event['error'] is None, event
    return dict(case=directory.name, thread_ui_language=language['result'], events=events)


def run(output, fixtures, bundle, *, record_only=False):
    headers = templates(fixtures)
    receipt = load(bundle / 'rust-worker-build.json')
    for name, case in cases():
        directory = output / name
        directory.mkdir(parents=True)
        sample = directory / 'sample.exe'
        header = headers[case['width']]
        sample.write_bytes(program(case, header)[0])
        completed = subprocess.run([str(bundle / 'emumee-rs.exe'), 'run', str(sample),
            '--output', str(directory / 'run'), '--max-instructions', str(BUDGET),
            '--timeout-us', str(TIMEOUT_US)], capture_output=True, timeout=120)
        (directory / 'stdout').write_bytes(completed.stdout)
        (directory / 'stderr').write_bytes(completed.stderr)
        # A fault control ends the run with an error, so only the others must exit cleanly.
        clean = completed.returncode == 0 or case['suite'].startswith('fault-')
        if record_only:
            # The prior model is expected to fail; record each outcome instead of stopping.
            try:
                assert clean, completed.stderr
                verify_case(directory, case, header, receipt)
                print(f'{name} passes', flush=True)
            except Exception as exc:
                print(f'{name} fails: {type(exc).__name__}: {str(exc)[:300]}', flush=True)
            continue
        assert clean, (name, completed.returncode, completed.stderr)
        verify_case(directory, case, header, receipt)
        print(f'{name} verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--native', type=Path, help='Directory holding probe-x86.exe and probe-amd64.exe')
    parser.add_argument('--record-only', action='store_true')
    args = parser.parse_args()
    if args.native:
        print(json.dumps(native_controls(args.native.resolve()), indent=1))
    elif args.output is None:
        print(json.dumps(dict(frozen=frozen_controls(args.fixtures.resolve())), indent=1))
    else:
        run(args.output.resolve(), args.fixtures.resolve(), args.bundle.resolve(), record_only=args.record_only)
