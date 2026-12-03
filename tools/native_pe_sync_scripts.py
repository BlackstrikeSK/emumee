"""Single-threaded scripts for the kernel32 event, mutex, semaphore and wait contracts."""
from native_pe_script_guest import NONZERO, POISON, ZERO, Buffer, Script, Slot

EXPORTS = {
    'CreateEventA': 4, 'CreateEventW': 4, 'OpenEventA': 3, 'OpenEventW': 3, 'SetEvent': 1, 'ResetEvent': 1,
    'CreateMutexA': 3, 'CreateMutexW': 3, 'OpenMutexA': 3, 'OpenMutexW': 3, 'ReleaseMutex': 1,
    'CreateSemaphoreW': 4, 'WaitForSingleObject': 2, 'WaitForSingleObjectEx': 3, 'WaitForMultipleObjects': 4,
}
POINTER_RESULTS = {'CreateEventA', 'CreateEventW', 'OpenEventA', 'OpenEventW', 'CreateMutexA', 'CreateMutexW',
                   'OpenMutexA', 'OpenMutexW', 'CreateSemaphoreW'}
IMPORTS = (*EXPORTS, 'ReleaseSemaphore')
EVENT_ALL, MUTEX_ALL, SYNCHRONIZE, EVENT_MODIFY, MUTANT_QUERY = 0x1F0003, 0x1F0001, 0x100000, 2, 1
TIMEOUT, FAILED = 0x102, 0xFFFFFFFF
BOGUS = 0x1234  # Never a handle in these processes.


def security_attributes(width, length, inherit):
    """SECURITY_ATTRIBUTES: nLength, (padding,) lpSecurityDescriptor and bInheritHandle."""
    return length.to_bytes(4, 'little') + bytes(width * 2 - 4) + inherit.to_bytes(4, 'little') + bytes(4)


def build(case, header):
    s = Script(case, header, IMPORTS)
    export, arch = case['export'], case['architecture']
    wide = export.endswith('W')
    suffix = 'W' if wide else 'A'

    def name(tag):
        return s.string(f'emumee-sync-{arch}-{export}-{tag}', wide)

    def create(kind, arguments, **checks):
        api = {'event': 'CreateEvent' + suffix, 'mutex': 'CreateMutex' + suffix}[kind]
        s.call(api, arguments, pointer=True, **checks)

    def wait(handle, expected, error=POISON, timeout=0):
        s.call('WaitForSingleObject', [handle, timeout], result=expected, error=error)

    if export.startswith('CreateEvent'):
        create('event', [0, 1, 1, name('e')], result=NONZERO, error=0, save=0)
        create('event', [0, 0, 0, name('e')], result=NONZERO, error=183, save=1)
        wait(Slot(1), 0)
        wait(Slot(0), 0)
        create('event', [0, 0, 1, 0], result=NONZERO, error=0, save=2)
        wait(Slot(2), 0)
        wait(Slot(2), TIMEOUT)
        create('mutex', [0, 0, name('m')], result=NONZERO, error=0, save=3)
        create('event', [0, 0, 0, name('m')], result=ZERO, error=6)
        s.fill(0, security_attributes(case['width'], 0, 0))  # Windows ignores nLength.
        create('event', [Buffer(0), 1, 0, 0], result=NONZERO, error=0, save=4)
        wait(Slot(4), TIMEOUT)
        s.fill(2, security_attributes(case['width'], 1000, 1))
        create('event', [Buffer(2), 0, 1, 0], result=NONZERO, error=0, save=5)
        wait(Slot(5), 0)
    elif export.startswith('OpenEvent'):
        api = export
        create('event', [0, 0, 0, name('e')], result=NONZERO, error=0, save=0)
        s.call(api, [EVENT_ALL, 0, name('e')], result=NONZERO, error=POISON, save=1, pointer=True)
        s.call('SetEvent', [Slot(1)], result=1, error=POISON)
        wait(Slot(0), 0)
        s.call(api, [EVENT_ALL, 0, name('missing')], result=ZERO, error=2, pointer=True)
        create('mutex', [0, 0, name('m')], result=NONZERO, error=0, save=2)
        s.call(api, [EVENT_ALL, 0, name('m')], result=ZERO, error=6, pointer=True)
        s.call(api, [SYNCHRONIZE, 0, name('e')], result=NONZERO, error=POISON, save=3, pointer=True)
        s.call('SetEvent', [Slot(3)], result=0, error=5)
        s.call(api, [EVENT_MODIFY, 0, name('e')], result=NONZERO, error=POISON, save=4, pointer=True)
        s.call('SetEvent', [Slot(4)], result=1, error=POISON)
        wait(Slot(4), FAILED, 5)
        wait(Slot(0), 0)
        s.call(api, [0, 0, name('e')], result=ZERO, error=5, pointer=True)  # No access requested.
    elif export == 'SetEvent':
        create('event', [0, 0, 0, 0], result=NONZERO, error=0, save=0)
        s.call('SetEvent', [Slot(0)], result=1, error=POISON)
        s.call('SetEvent', [Slot(0)], result=1, error=POISON)
        wait(Slot(0), 0)
        wait(Slot(0), TIMEOUT)
        s.call('SetEvent', [BOGUS], result=0, error=6)
        s.call('SetEvent', [0], result=0, error=6)
        create('mutex', [0, 0, 0], result=NONZERO, error=0, save=1)
        s.call('SetEvent', [Slot(1)], result=0, error=6)
    elif export == 'ResetEvent':
        create('event', [0, 1, 1, 0], result=NONZERO, error=0, save=0)
        s.call('ResetEvent', [Slot(0)], result=1, error=POISON)
        wait(Slot(0), TIMEOUT)
        s.call('ResetEvent', [Slot(0)], result=1, error=POISON)
        s.call('SetEvent', [Slot(0)], result=1, error=POISON)
        wait(Slot(0), 0)
        wait(Slot(0), 0)
        s.call('ResetEvent', [BOGUS], result=0, error=6)
        s.call('CreateSemaphoreW', [0, 1, 1, 0], result=NONZERO, error=0, save=1, pointer=True)
        s.call('ResetEvent', [Slot(1)], result=0, error=6)
    elif export.startswith('CreateMutex'):
        create('mutex', [0, 1, name('m')], result=NONZERO, error=0, save=0)
        wait(Slot(0), 0)
        s.call('ReleaseMutex', [Slot(0)], result=1, error=POISON)
        s.call('ReleaseMutex', [Slot(0)], result=1, error=POISON)
        s.call('ReleaseMutex', [Slot(0)], result=0, error=288)
        create('mutex', [0, 1, name('m')], result=NONZERO, error=183, save=1)
        s.call('ReleaseMutex', [Slot(1)], result=0, error=288)
        wait(Slot(1), 0)
        s.call('ReleaseMutex', [Slot(1)], result=1, error=POISON)
        create('mutex', [0, 0, 0], result=NONZERO, error=0, save=2)
        create('event', [0, 0, 0, name('e')], result=NONZERO, error=0, save=3)
        create('mutex', [0, 0, name('e')], result=ZERO, error=6)
    elif export.startswith('OpenMutex'):
        api = export
        create('mutex', [0, 0, name('m')], result=NONZERO, error=0, save=0)
        s.call(api, [MUTEX_ALL, 0, name('m')], result=NONZERO, error=POISON, save=1, pointer=True)
        wait(Slot(1), 0)
        s.call('ReleaseMutex', [Slot(0)], result=1, error=POISON)
        s.call(api, [MUTEX_ALL, 0, name('missing')], result=ZERO, error=2, pointer=True)
        create('event', [0, 0, 0, name('e')], result=NONZERO, error=0, save=2)
        s.call(api, [MUTEX_ALL, 0, name('e')], result=ZERO, error=6, pointer=True)
        s.call(api, [SYNCHRONIZE, 0, name('m')], result=NONZERO, error=POISON, save=3, pointer=True)
        wait(Slot(3), 0)
        s.call('ReleaseMutex', [Slot(3)], result=1, error=POISON)
        s.call(api, [MUTANT_QUERY, 0, name('m')], result=NONZERO, error=POISON, save=4, pointer=True)
        wait(Slot(4), FAILED, 5)
        wait(Slot(3), 0)
        s.call('ReleaseMutex', [Slot(4)], result=1, error=POISON)  # Releasing needs no access right.
        s.call(api, [0, 0, name('m')], result=ZERO, error=5, pointer=True)
    elif export == 'ReleaseMutex':
        create('mutex', [0, 0, 0], result=NONZERO, error=0, save=0)
        s.call('ReleaseMutex', [Slot(0)], result=0, error=288)
        wait(Slot(0), 0)
        wait(Slot(0), 0)
        s.call('ReleaseMutex', [Slot(0)], result=1, error=POISON)
        s.call('ReleaseMutex', [Slot(0)], result=1, error=POISON)
        s.call('ReleaseMutex', [Slot(0)], result=0, error=288)
        s.call('ReleaseMutex', [BOGUS], result=0, error=6)
        create('event', [0, 0, 0, 0], result=NONZERO, error=0, save=1)
        s.call('ReleaseMutex', [Slot(1)], result=0, error=6)
    elif export == 'CreateSemaphoreW':
        def semaphore(arguments, **checks):
            s.call('CreateSemaphoreW', arguments, pointer=True, **checks)
        semaphore([0, 0, 2, 0], result=NONZERO, error=0, save=0)
        wait(Slot(0), TIMEOUT)
        s.fill(1, b'\xa5' * 4)
        s.call('ReleaseSemaphore', [Slot(0), 2, Buffer(1)], result=1, error=POISON)
        s.memory(s.buffer(1), 0)
        wait(Slot(0), 0)
        wait(Slot(0), 0)
        wait(Slot(0), TIMEOUT)
        s.call('ReleaseSemaphore', [Slot(0), 3, 0], result=0, error=298)
        semaphore([0, 3, 2, 0], result=ZERO, error=87)
        semaphore([0, 0, 0, 0], result=ZERO, error=87)
        semaphore([0, 0xFFFFFFFF, 2, 0], result=ZERO, error=87)
        semaphore([0, 1, 1, name('s')], result=NONZERO, error=0, save=1)
        semaphore([0, 0, 5, name('s')], result=NONZERO, error=183, save=2)
        wait(Slot(2), 0)
        wait(Slot(2), TIMEOUT)
        create('event', [0, 0, 0, name('e')], result=NONZERO, error=0, save=3)
        semaphore([0, 0, 1, name('e')], result=ZERO, error=6)
    elif export in ('WaitForSingleObject', 'WaitForSingleObjectEx'):
        extended = export.endswith('Ex')

        def any_wait(handle, expected, error=POISON, timeout=0):
            arguments = [handle, timeout, 1] if extended else [handle, timeout]
            s.call(export, arguments, result=expected, error=error)
        create('event', [0, 1, 1, 0], result=NONZERO, error=0, save=0)
        any_wait(Slot(0), 0)
        any_wait(Slot(0), 0)
        s.call('ResetEvent', [Slot(0)], result=1, error=POISON)
        any_wait(Slot(0), TIMEOUT)
        any_wait(Slot(0), TIMEOUT, timeout=1)
        any_wait(BOGUS, FAILED, 6)
        create('mutex', [0, 1, 0], result=NONZERO, error=0, save=1)
        any_wait(Slot(1), 0)
        s.call('CreateSemaphoreW', [0, 1, 1, 0], result=NONZERO, error=0, save=2, pointer=True)
        any_wait(Slot(2), 0)
        any_wait(Slot(2), TIMEOUT)
        any_wait(-1, TIMEOUT)  # The current process and thread are never signaled while running.
        any_wait(-2, TIMEOUT)
        any_wait(0, FAILED, 6)
    elif export == 'WaitForMultipleObjects':
        array = s.slot(0)

        def many(count, all_, expected, error=POISON, at=array):
            s.call('WaitForMultipleObjects', [count, at, all_, 0], result=expected, error=error)
        create('event', [0, 0, 0, 0], result=NONZERO, error=0, save=0)
        create('event', [0, 0, 1, 0], result=NONZERO, error=0, save=1)
        create('event', [0, 1, 1, 0], result=NONZERO, error=0, save=(2, 3, 4))
        many(2, 0, 1)
        many(2, 0, TIMEOUT)
        s.call('SetEvent', [Slot(0)], result=1, error=POISON)
        many(3, 1, TIMEOUT)
        s.call('SetEvent', [Slot(1)], result=1, error=POISON)
        many(3, 1, 0)
        many(2, 0, TIMEOUT)
        many(3, 0, 2)
        many(0, 0, FAILED, 87)
        many(65, 0, FAILED, 87)
        many(2, 1, FAILED, 87, at=s.slot(3))  # The same handle twice.
        many(2, 0, 0, at=s.slot(3))
        shared = s.string(f'emumee-sync-{arch}-{export}-e', False)
        s.call('CreateEventA', [0, 1, 1, shared], result=NONZERO, error=0, save=5, pointer=True)
        s.call('OpenEventA', [EVENT_ALL, 0, shared], result=NONZERO, error=POISON, save=6, pointer=True)
        many(2, 1, FAILED, 87, at=s.slot(5))  # Two handles to one object.
        many(2, 0, 0, at=s.slot(5))
        pseudo = s.data(b'\xff' * case['width'] * 2)
        many(2, 0, FAILED, 6, at=pseudo)  # Pseudo handles are not waitable here.
        many(1, 0, FAILED, 6, at=pseudo)
    else:
        raise AssertionError(export)
    return s
