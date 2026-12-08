"""Self-checking handle-table guests: CloseHandle, DuplicateHandle and Get/SetHandleInformation.

Every expected value is what the installed Windows returns; the guests' native twins exit 1 on it.
"""
from native_pe_probe_scripts import NONZERO, ZERO, Buffer, ProbeScript, Rel, Slot
from native_pe_script_guest import POISON

EXPORTS = {
    'CloseHandle': dict(argc=1, modules=('kernel32', 'api-ms-win-core-handle-l1-1-0')),
    'DuplicateHandle': dict(argc=7),
    'GetHandleInformation': dict(argc=2),
    'SetHandleInformation': dict(argc=3),
}
IMPORTS = ('CreateEventW', 'SetEvent', 'ResetEvent', 'WaitForSingleObject', 'CloseHandle', 'DuplicateHandle',
           'GetHandleInformation', 'SetHandleInformation', 'CreateMutexW', 'ReleaseMutex')
SELF, THREAD = -1, -2
BOGUS = 0x1234
INVALID_HANDLE, ACCESS_DENIED, INVALID_PARAMETER, NOACCESS = 6, 5, 87, 998
INHERIT, PROTECT = 1, 2
CLOSE_SOURCE, SAME_ACCESS = 1, 2
SYNCHRONIZE, EVENT_MODIFY = 0x100000, 2
TIMEOUT, FAILED = 0x102, 0xFFFFFFFF


def build(case, header):
    s = ProbeScript(case, header, IMPORTS)
    export, width = case['export'], case['width']

    def event(save, manual=1, initial=0):
        s.call('CreateEventW', [0, manual, initial, 0], pointer=True, result=NONZERO, save=save)

    def wait(handle, expected, error=POISON):
        s.call('WaitForSingleObject', [handle, 0], result=expected, error=error)

    def info(handle, buffer, expected_result, flags=None, error=POISON):
        s.fill(buffer, b'\xee' * 4)
        s.call('GetHandleInformation', [handle, Buffer(buffer)], result=expected_result, error=error)
        if flags is not None:
            s.field(buffer, 0, flags)

    def close(handle, result, error=POISON):
        s.call('CloseHandle', [handle], result=result, error=error)

    if export == 'CloseHandle':
        event(0)
        close(Slot(0), 1)
        close(Slot(0), ZERO, INVALID_HANDLE)
        wait(Slot(0), FAILED, INVALID_HANDLE)
        close(0, ZERO, INVALID_HANDLE)
        close(BOGUS, ZERO, INVALID_HANDLE)
        close(SELF, 1)
        close(THREAD, 1)
        close(-3, 1)
        close(-6, 1)
        wait(SELF, TIMEOUT)
        event(1)
        s.call('SetHandleInformation', [Slot(1), PROTECT, PROTECT], result=1, error=POISON)
        close(Slot(1), ZERO, INVALID_HANDLE)
        s.call('SetEvent', [Slot(1)], result=1, error=POISON)
        wait(Slot(1), 0)
        s.call('SetHandleInformation', [Slot(1), PROTECT, 0], result=1, error=POISON)
        close(Slot(1), 1)
        s.call('CreateMutexW', [0, 1, 0], pointer=True, result=NONZERO, save=2)
        close(Slot(2), 1)
        event(3)
        s.call('DuplicateHandle', [SELF, Slot(3), SELF, Buffer(0), 0, 0, SAME_ACCESS], result=1, error=POISON)
        close(Slot(3), 1)
        # The duplicate keeps the event alive.
        wait((s.buffer(0),), TIMEOUT)
        close((s.buffer(0),), 1)
    elif export == 'DuplicateHandle':
        dup = Buffer(0)
        event(0)
        s.fill(0, b'\0' * 8)
        s.call('DuplicateHandle', [SELF, Slot(0), SELF, dup, 0, 0, SAME_ACCESS], result=1, error=POISON)
        s.pointer_field(0, 0, NONZERO)
        s.call('SetEvent', [(s.buffer(0),)], result=1, error=POISON)
        wait(Slot(0), 0)
        s.call('ResetEvent', [Slot(0)], result=1, error=POISON)
        s.call('CloseHandle', [(s.buffer(0),)], result=1, error=POISON)
        # Restricted access: SYNCHRONIZE only.
        s.call('DuplicateHandle', [SELF, Slot(0), SELF, Buffer(1), SYNCHRONIZE, 0, 0], result=1, error=POISON)
        s.call('SetEvent', [(s.buffer(1),)], result=ZERO, error=ACCESS_DENIED)
        s.call('SetEvent', [Slot(0)], result=1, error=POISON)
        wait((s.buffer(1),), 0)
        # DUPLICATE_CLOSE_SOURCE closes the source even though the copy survives.
        s.call('DuplicateHandle', [SELF, Slot(0), SELF, Buffer(2), 0, 0, SAME_ACCESS | CLOSE_SOURCE], result=1,
               error=POISON)
        wait((s.buffer(2),), 0)
        # Inheritance is set from the argument.
        s.call('DuplicateHandle', [SELF, (s.buffer(2),), SELF, Buffer(3), 0, 1, SAME_ACCESS], result=1, error=POISON)
        info((s.buffer(3),), 4, 1, INHERIT)
        # Pseudo handles duplicate into real process and thread handles.
        s.call('DuplicateHandle', [SELF, SELF, SELF, Buffer(5), 0, 0, SAME_ACCESS], result=1, error=POISON)
        s.pointer_field(5, 0, NONZERO)
        wait((s.buffer(5),), TIMEOUT)
        s.call('DuplicateHandle', [SELF, THREAD, SELF, Buffer(6), 0, 0, SAME_ACCESS], result=1, error=POISON)
        wait((s.buffer(6),), TIMEOUT)
        # Invalid source, process or target-process handles.
        s.call('DuplicateHandle', [SELF, BOGUS, SELF, Buffer(7), 0, 0, SAME_ACCESS], result=ZERO,
               error=INVALID_HANDLE)
        s.call('DuplicateHandle', [BOGUS, (s.buffer(2),), SELF, Buffer(7), 0, 0, SAME_ACCESS], result=ZERO,
               error=INVALID_HANDLE)
        s.call('DuplicateHandle', [SELF, (s.buffer(2),), BOGUS, Buffer(7), 0, 0, SAME_ACCESS], result=ZERO,
               error=INVALID_HANDLE)
        s.call('DuplicateHandle', [SELF, 0, SELF, Buffer(7), 0, 0, SAME_ACCESS], result=ZERO, error=INVALID_HANDLE)
        # A null target pointer discards the duplicate; DUPLICATE_SAME_ATTRIBUTES is accepted.
        s.call('DuplicateHandle', [SELF, (s.buffer(2),), SELF, 0, 0, 0, SAME_ACCESS], result=1, error=POISON)
        s.call('DuplicateHandle', [SELF, (s.buffer(3),), SELF, Buffer(8), 0, 0, 4], result=1, error=POISON)
        info((s.buffer(8),), 9, 1, INHERIT)
        s.call('DuplicateHandle', [SELF, (s.buffer(2),), SELF, Buffer(10), 0x80000000, 0, 0], result=1,
               error=POISON)
        s.call('SetEvent', [(s.buffer(10),)], result=ZERO, error=ACCESS_DENIED)
        s.call('DuplicateHandle', [SELF, (s.buffer(2),), SELF, 0, 0, 0, CLOSE_SOURCE], result=1, error=POISON)
        wait((s.buffer(10),), FAILED, ACCESS_DENIED)  # GENERIC_READ maps to no SYNCHRONIZE right.
        wait((s.buffer(8),), FAILED, ACCESS_DENIED)  # Access 0 without DUPLICATE_SAME_ACCESS.
    elif export == 'GetHandleInformation':
        event(0)
        info(Slot(0), 0, 1, 0)
        s.call('SetHandleInformation', [Slot(0), INHERIT, INHERIT], result=1, error=POISON)
        info(Slot(0), 1, 1, INHERIT)
        s.call('SetHandleInformation', [Slot(0), PROTECT, PROTECT], result=1, error=POISON)
        info(Slot(0), 2, 1, INHERIT | PROTECT)
        s.call('SetHandleInformation', [Slot(0), INHERIT | PROTECT, 0], result=1, error=POISON)
        info(Slot(0), 3, 1, 0)
        info(BOGUS, 4, ZERO, error=INVALID_HANDLE)
        info(0, 5, ZERO, error=INVALID_HANDLE)
        info(SELF, 6, 1, 0)
        info(-2, 8, 1, 0)
        s.call('CloseHandle', [Slot(0)], result=1, error=POISON)
        info(Slot(0), 7, ZERO, error=INVALID_HANDLE)
    elif export == 'SetHandleInformation':
        event(0)
        s.call('SetHandleInformation', [Slot(0), INHERIT, 1], result=1, error=POISON)
        info(Slot(0), 0, 1, INHERIT)
        s.call('SetHandleInformation', [Slot(0), 0, 3], result=1, error=POISON)
        info(Slot(0), 1, 1, INHERIT)
        s.call('SetHandleInformation', [Slot(0), INHERIT, 0xFFFFFFFE], result=1, error=POISON)
        info(Slot(0), 2, 1, 0)
        s.call('SetHandleInformation', [Slot(0), 3, 0xFFFFFFFF], result=1, error=POISON)
        info(Slot(0), 3, 1, INHERIT | PROTECT)
        s.call('SetHandleInformation', [Slot(0), 0xFFFFFFFC, 0], result=1, error=POISON)
        info(Slot(0), 4, 1, INHERIT | PROTECT)
        s.call('SetHandleInformation', [Slot(0), 0x80000002, 0], result=1, error=POISON)
        info(Slot(0), 5, 1, INHERIT)
        s.call('SetHandleInformation', [Slot(0), 2, 2], result=1, error=POISON)
        s.call('CloseHandle', [Slot(0)], result=ZERO, error=INVALID_HANDLE)
        s.call('SetHandleInformation', [Slot(0), PROTECT, 0], result=1, error=POISON)
        s.call('CloseHandle', [Slot(0)], result=1, error=POISON)
        s.call('SetHandleInformation', [Slot(0), INHERIT, 1], result=ZERO, error=INVALID_HANDLE)
        s.call('SetHandleInformation', [BOGUS, INHERIT, 1], result=ZERO, error=INVALID_HANDLE)
        s.call('SetHandleInformation', [SELF, INHERIT, 1], result=ZERO, error=ACCESS_DENIED)
        s.call('SetHandleInformation', [-2, INHERIT, 1], result=ZERO, error=ACCESS_DENIED)
        s.call('SetHandleInformation', [0, INHERIT, 1], result=ZERO, error=INVALID_HANDLE)
    else:
        raise AssertionError(export)
    return s
