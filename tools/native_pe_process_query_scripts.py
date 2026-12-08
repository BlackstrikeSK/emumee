"""Self-checking kernel32 process and thread query guests: one script per export and architecture.

Every expected value is what the installed Windows returns; the guests' native twins exit 1 on it. Values
that differ between machines (session numbers, thread identifiers, subsystem versions) are checked against
the process's own PEB, TEB or image header instead of constants.
"""
import struct

from native_pe_probe_scripts import NONZERO, ZERO, Buffer, ProbeScript, Rel, Slot
from native_pe_script_guest import POISON
from native_pe_winstrings_guest import packed

EXPORTS = {
    'GetCurrentThread': dict(argc=0, returns='pointer'),
    'GetThreadId': dict(argc=1),
    'GetThreadPriority': dict(argc=1),
    'GetExitCodeThread': dict(argc=2),
    'GetExitCodeProcess': dict(argc=2),
    'GetProcessVersion': dict(argc=1),
    'ProcessIdToSessionId': dict(argc=2),
    'WTSGetActiveConsoleSessionId': dict(argc=0),
    'IsWow64Process': dict(argc=2),
    'IsProcessorFeaturePresent': dict(argc=1),
    'CheckRemoteDebuggerPresent': dict(argc=2),
    'SwitchToThread': dict(argc=0),
    'Sleep': dict(argc=1),
    'SleepEx': dict(argc=2),
    'GetThreadTimes': dict(argc=5),
    'SetHandleCount': dict(argc=1),
    'SetThreadLocale': dict(argc=1),
    'SetProcessPriorityBoost': dict(argc=2),
    'GetCurrentPackageId': dict(argc=2),
    'WerGetFlags': dict(argc=2),
    'IsBadStringPtrA': dict(argc=2),
    'IsBadStringPtrW': dict(argc=2),
    'InitializeSListHead': dict(argc=1, returns='void'),
    'AreFileApisANSI': dict(argc=0),
    'SetThreadDescription': dict(argc=2),
    'OutputDebugStringA': dict(argc=1, returns='void'),
    'OutputDebugStringW': dict(argc=1, returns='void'),
}
POINTER_RESULTS = {'GetCurrentThread'}
HELPERS = ('GetCurrentThreadId', 'GetCurrentProcessId')
IMPORTS = (*HELPERS, *EXPORTS)
SELF, THREAD = -1, -2
BOGUS = 0x1234
INVALID_HANDLE, ACCESS_DENIED, INVALID_PARAMETER = 6, 5, 87
STILL_ACTIVE = 259


class QueryScript(ProbeScript):
    def teb_dword(self, offset, expected):
        """Check a dword in the current TEB (fs:[offset] or gs:[offset])."""
        prefix = b'\x65' if self.wide else b'\x64'
        self.guest.code += prefix + b'\xa1' + packed(offset, 8 if self.wide else 4)
        self._check(expected, f'TEB+{offset:#x}', False)

    def _peb(self, offset):
        """eax = a dword in the PEB."""
        if self.wide:
            self.guest.code += bytes.fromhex('65488b042560000000') + bytes.fromhex('8b80') + struct.pack('<i', offset)
        else:
            self.guest.code += bytes.fromhex('64a130000000') + bytes.fromhex('8b80') + struct.pack('<i', offset)

    def peb_dword(self, offset, expected):
        """Check a dword in the PEB."""
        self._peb(offset)
        self._check(expected, f'PEB+{offset:#x}', False)

    def peb_save(self, offset, index):
        """Save a PEB dword into a slot (zero-extended on x64)."""
        self._peb(offset)
        self.guest.save(self.slot(index))

    def subsystem_version(self, index):
        """Check that a saved result equals MajorSubsystemVersion << 16 | MinorSubsystemVersion of the image."""
        base = self.guest.base
        self._load_absolute(base + 0x3c, 4)  # e_lfanew
        if self.wide:
            self.guest.code += bytes.fromhex('48ba') + packed(base, 8) + bytes.fromhex('4801d0') + bytes.fromhex('8b4048')
        else:
            self.guest.code += bytes.fromhex('8b80') + packed(base + 0x48, 4)
        self.guest.code += bytes.fromhex('c1c010')  # rol eax, 16
        self._branch(self._against(index), bytes.fromhex('74'), f'slot {index} == subsystem version')


def build(case, header):
    s = QueryScript(case, header, IMPORTS)
    export, width = case['export'], case['width']
    session = 0x1d4 if width == 4 else 0x2c0
    client_thread = 0x24 if width == 4 else 0x48

    def call(api, arguments=(), **checks):
        s.call(api, list(arguments), pointer=api in POINTER_RESULTS, **checks)

    if export == 'GetCurrentThread':
        call('GetCurrentThread', result=THREAD & ((1 << (8 * width)) - 1), error=POISON)
        call('GetThreadId', [THREAD], result=NONZERO, error=POISON, save=0)
        call('GetCurrentThreadId', result=Rel(0), error=POISON)
    elif export == 'GetThreadId':
        call('GetThreadId', [THREAD], result=NONZERO, error=POISON, save=0)
        call('GetCurrentThreadId', result=Rel(0), error=POISON)
        s.teb_dword(client_thread, Rel(0))
        call('GetThreadId', [BOGUS], result=ZERO, error=INVALID_HANDLE)
        call('GetThreadId', [SELF], result=ZERO, error=INVALID_HANDLE)
        call('GetThreadId', [0], result=ZERO, error=INVALID_HANDLE)
    elif export == 'GetThreadPriority':
        call('GetThreadPriority', [THREAD], result=0, error=POISON)
        call('GetThreadPriority', [BOGUS], result=0x7FFFFFFF, error=INVALID_HANDLE)
        call('GetThreadPriority', [SELF], result=0x7FFFFFFF, error=INVALID_HANDLE)
    elif export == 'GetExitCodeThread':
        s.fill(0, b'\xee' * 4)
        call('GetExitCodeThread', [THREAD, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, STILL_ACTIVE)
        call('GetExitCodeThread', [BOGUS, Buffer(1)], result=ZERO, error=INVALID_HANDLE)
        call('GetExitCodeThread', [SELF, Buffer(1)], result=ZERO, error=INVALID_HANDLE)
        call('GetExitCodeThread', [0, Buffer(1)], result=ZERO, error=INVALID_HANDLE)
    elif export == 'GetExitCodeProcess':
        s.fill(0, b'\xee' * 4)
        call('GetExitCodeProcess', [SELF, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, STILL_ACTIVE)
        call('GetExitCodeProcess', [BOGUS, Buffer(1)], result=ZERO, error=INVALID_HANDLE)
        call('GetExitCodeProcess', [THREAD, Buffer(1)], result=ZERO, error=INVALID_HANDLE)
        call('GetExitCodeProcess', [0, Buffer(1)], result=ZERO, error=INVALID_HANDLE)
    elif export == 'GetProcessVersion':
        call('GetProcessVersion', [0], error=POISON, save=0)
        s.subsystem_version(0)
        call('GetCurrentProcessId', result=NONZERO, error=POISON, save=1)
        call('GetProcessVersion', [Slot(1)], result=Rel(0), error=POISON)
        call('GetProcessVersion', [0x7FFFFFF0], result=ZERO, error=INVALID_PARAMETER)
    elif export == 'ProcessIdToSessionId':
        call('GetCurrentProcessId', result=NONZERO, error=POISON, save=0)
        s.fill(0, b'\xee' * 4)
        call('ProcessIdToSessionId', [Slot(0), Buffer(0)], result=1, error=POISON)
        s.peb_save(session, 1)
        s.field(0, 0, Rel(1))
        s.fill(1, b'\xee' * 4)
        call('ProcessIdToSessionId', [0, Buffer(1)], result=ZERO, error=INVALID_PARAMETER)
        s.field(1, 0, 0xEEEEEEEE)
        call('ProcessIdToSessionId', [0x7FFFFFF0, Buffer(1)], result=ZERO, error=INVALID_PARAMETER)
    elif export == 'WTSGetActiveConsoleSessionId':
        s.peb_save(session, 0)
        call('WTSGetActiveConsoleSessionId', result=Rel(0), error=POISON)
    elif export == 'IsWow64Process':
        s.fill(0, b'\xee' * 4)
        call('IsWow64Process', [SELF, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, 1 if width == 4 else 0)
        call('IsWow64Process', [BOGUS, Buffer(1)], result=ZERO, error=INVALID_HANDLE)
        call('IsWow64Process', [THREAD, Buffer(1)], result=ZERO, error=INVALID_HANDLE)
    elif export == 'IsProcessorFeaturePresent':
        for feature, present in ((0, 0), (1, 0), (2, 1), (3, 1), (6, 1), (7, 0), (8, 1), (10, 1), (12, 1),
                                 (13, 1), (1000, 0), (0xFFFFFFFF, 0)):
            call('IsProcessorFeaturePresent', [feature], result=present, error=POISON)
    elif export == 'CheckRemoteDebuggerPresent':
        s.fill(0, b'\xee' * 4)
        call('CheckRemoteDebuggerPresent', [SELF, Buffer(0)], result=1, error=POISON)
        s.field(0, 0, 0)
        call('CheckRemoteDebuggerPresent', [SELF, 0], result=ZERO, error=INVALID_PARAMETER)
        call('CheckRemoteDebuggerPresent', [0, Buffer(1)], result=ZERO, error=INVALID_PARAMETER)
        call('CheckRemoteDebuggerPresent', [BOGUS, Buffer(1)], result=ZERO, error=INVALID_HANDLE)
    elif export == 'SwitchToThread':
        call('SwitchToThread', error=POISON)
        call('SwitchToThread', error=POISON)
    elif export == 'Sleep':
        call('Sleep', [0], error=POISON)
        call('Sleep', [1], error=POISON)
    elif export == 'SleepEx':
        call('SleepEx', [0, 0], result=0, error=POISON)
        call('SleepEx', [0, 1], result=0, error=POISON)
        call('SleepEx', [1, 1], result=0, error=POISON)
    elif export == 'GetThreadTimes':
        s.fill(0, b'\xee' * 32)
        call('GetThreadTimes', [THREAD, Buffer(0), s.buffer(0) + 8, s.buffer(0) + 16, s.buffer(0) + 24],
             result=1, error=POISON)
        s.field(0, 4, NONZERO)
        s.field(0, 8, 0)
        s.field(0, 12, 0)
        call('GetThreadTimes', [BOGUS, Buffer(1), Buffer(1), Buffer(1), Buffer(1)], result=ZERO,
             error=INVALID_HANDLE)
        call('GetThreadTimes', [SELF, Buffer(1), Buffer(1), Buffer(1), Buffer(1)], result=ZERO,
             error=INVALID_HANDLE)
    elif export == 'SetHandleCount':
        for count in (20, 0, 100000, 0xFFFFFFFF):
            call('SetHandleCount', [count], result=count, error=POISON)
    elif export == 'SetThreadLocale':
        # GetThreadLocale stays a frozen legacy placeholder, so only the setter's own results are checked.
        call('SetThreadLocale', [0x407], result=1, error=POISON)
        call('SetThreadLocale', [0x12345], result=ZERO, error=INVALID_PARAMETER)
        call('SetThreadLocale', [0x80000000], result=ZERO, error=INVALID_PARAMETER)
        call('SetThreadLocale', [0x409], result=1, error=POISON)
    elif export == 'SetProcessPriorityBoost':
        call('SetProcessPriorityBoost', [SELF, 1], result=1, error=POISON)
        call('SetProcessPriorityBoost', [SELF, 0], result=1, error=POISON)
        call('SetProcessPriorityBoost', [BOGUS, 1], result=ZERO, error=INVALID_HANDLE)
        call('SetProcessPriorityBoost', [THREAD, 1], result=ZERO, error=INVALID_HANDLE)
    elif export == 'GetCurrentPackageId':
        s.fill(0, b'\0' * 4)
        call('GetCurrentPackageId', [Buffer(0), 0], result=15700, error=POISON)
        s.field(0, 0, 0)
        s.fill(1, b'\x40' + b'\0' * 3)
        call('GetCurrentPackageId', [Buffer(1), Buffer(2)], result=15700, error=POISON)
        s.field(1, 0, 0x40)
    elif export == 'WerGetFlags':
        s.fill(0, b'\xee' * 4)
        call('WerGetFlags', [SELF, Buffer(0)], result=0x80070490, error=POISON)
        s.field(0, 0, 0xEEEEEEEE)
        call('WerGetFlags', [BOGUS, Buffer(0)], result=0xD0000008 if width == 4 else 0x80070006,
             error=INVALID_HANDLE)
    elif export in ('IsBadStringPtrA', 'IsBadStringPtrW'):
        wide = export.endswith('W')
        text = s.string('abc', wide)
        call(export, [text, 10], result=0, error=POISON)
        call(export, [text, 0], result=0, error=POISON)
        call(export, [0, 10], result=1, error=POISON)
        call(export, [16, 10], result=1, error=POISON)
        call(export, [0, 0], result=0, error=POISON)
    elif export == 'InitializeSListHead':
        s.fill(0, b'\xee' * 16)
        call('InitializeSListHead', [Buffer(0)], error=POISON)
        s.field(0, 0, 0)
        s.field(0, 4, 0)
        s.field(0, 8, 0 if width == 8 else 0xEEEEEEEE)
        s.field(0, 12, 0 if width == 8 else 0xEEEEEEEE)
    elif export == 'AreFileApisANSI':
        call('AreFileApisANSI', result=1, error=POISON)
    elif export == 'SetThreadDescription':
        name = s.string('emumee', True)
        call('SetThreadDescription', [THREAD, name], result=0x10000000, error=POISON)
        call('SetThreadDescription', [THREAD, 0], result=0x10000000, error=POISON)
        call('SetThreadDescription', [BOGUS, name], result=0xD0000008, error=POISON)
        call('SetThreadDescription', [SELF, name], result=0xD0000024, error=POISON)
    elif export in ('OutputDebugStringA', 'OutputDebugStringW'):
        text = s.string('emumee', export.endswith('W'))
        call(export, [text], error=POISON)
        call(export, [0], error=POISON)
    else:
        raise AssertionError(export)
    return s
