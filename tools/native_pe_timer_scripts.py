"""Self-checking guests for the kernel32 waitable timer and extended mutex exports.

Every expected result and last error is what the installed Windows does; the guests' native twins exit 1 on
it. A due time in the past signals at once, so waits on it use a generous timeout and never depend on how
fast the guest runs; a due time a minute away never expires during a guest.
"""
import struct

from native_pe_format_scripts import FormatScript, STUB, twin
from native_pe_script_guest import NONZERO, POISON, ZERO, Slot
from native_pe_winstrings_guest import packed

__all__ = ['EXPORTS', 'build', 'twin']

EXPORTS = {
    'CreateWaitableTimerA': dict(argc=3, returns='pointer'),
    'CreateWaitableTimerW': dict(argc=3, returns='pointer'),
    'CreateWaitableTimerExA': dict(argc=4, returns='pointer', parts=2),
    'CreateWaitableTimerExW': dict(argc=4, returns='pointer', parts=2),
    'OpenWaitableTimerA': dict(argc=3, returns='pointer'),
    'OpenWaitableTimerW': dict(argc=3, returns='pointer'),
    'SetWaitableTimer': dict(argc=6, parts=3),
    'CancelWaitableTimer': dict(argc=1),
    'CreateMutexExA': dict(argc=4, returns='pointer', parts=2),
    'CreateMutexExW': dict(argc=4, returns='pointer', parts=2),
}
IMPORTS = ('CreateWaitableTimerW', 'SetWaitableTimer', 'CancelWaitableTimer', 'WaitForSingleObject',
           'WaitForSingleObjectEx', 'SleepEx', 'CreateEventW', 'CreateEventA', 'CreateMutexExW', 'ReleaseMutex',
           'CloseHandle')
TIMER_ALL, MUTEX_ALL, SYNCHRONIZE, MODIFY, QUERY = 0x1F0003, 0x1F0001, 0x100000, 2, 1
GENERIC_READ, GENERIC_ALL = 0x80000000, 0x10000000
MANUAL, HIGH_RESOLUTION, INITIAL_OWNER = 1, 2, 1
TIMEOUT, FAILED, IO_COMPLETION, INFINITE = 0x102, 0xFFFFFFFF, 0xC0, 0xFFFFFFFF
LONG = 10000  # Far longer than any wait here needs.
BOGUS = 0x1234  # Never a handle in these processes.
APC = 0x1F40  # The timer routine sits between the script and the twin's exit stub.


class TimerScript(FormatScript):
    """Adds due times, waits and a timer APC routine that counts its calls and records its arguments."""

    def __init__(self, case, header):
        super().__init__(case, header, IMPORTS)
        self.case = case
        self.suffix = 'W' if case['export'].endswith('W') else 'A'
        self.record = self.place(bytes(0x20))
        self.dues = {}
        self.uses_apc = False

    def name(self, tag, wide=None):
        wide = self.suffix == 'W' if wide is None else wide
        return self.string(f'emumee-tm-{self.case["architecture"]}-{self.case["export"]}-{tag}', wide)

    def due(self, ticks):
        """The address of a LARGE_INTEGER due time: positive is absolute, negative relative."""
        if ticks not in self.dues:
            self.dues[ticks] = self.place(struct.pack('<q', ticks))
        return self.dues[ticks]

    @property
    def past(self):
        return self.due(1)

    @property
    def minute(self):
        return self.due(-600_000_000)

    def make(self, manual, save, name=0):
        self.call('CreateWaitableTimerW', [0, manual, name], result=NONZERO, error=0, save=save, pointer=True)

    def set(self, handle, due, *, period=0, routine=0, argument=0, resume=0, result=1, error=0):
        self.call('SetWaitableTimer', [handle, due, period, routine, argument, resume], result=result, error=error)

    def cancel(self, handle, *, result=1, error=POISON):
        self.call('CancelWaitableTimer', [handle], result=result, error=error)

    def wait(self, handle, expected, *, timeout=0, error=POISON):
        self.call('WaitForSingleObject', [handle, timeout], result=expected, error=error)

    def alertable(self, handle, expected, *, timeout=0):
        self.call('WaitForSingleObjectEx', [handle, timeout, 1], result=expected, error=POISON)

    def sleep(self, expected, *, timeout=0, alertable=1):
        self.call('SleepEx', [timeout, alertable], result=expected, error=POISON)

    def release(self, handle, *, result=1, error=POISON):
        self.call('ReleaseMutex', [handle], result=result, error=error)

    def event(self, save, name):
        wide = self.suffix == 'W'
        self.call(f'CreateEvent{self.suffix}', [0, 0, 0, self.name(name, wide)], result=NONZERO, error=0, save=save,
                  pointer=True)

    # The timer routine -----------------------------------------------------------------------------------

    def routine(self):
        self.uses_apc = True
        return self.address(APC)

    def apcs(self, count):
        self.memory(self.record, count)

    def recorded(self, argument):
        """Check the routine's argument and that it received a present-day system time."""
        self.memory(self.record + 8, argument, pointer=True)
        self.memory(self.record + 20, NONZERO)

    def finish(self):
        image = bytearray(super().finish())
        if not self.uses_apc:
            return bytes(image)
        assert 0x1000 + len(self.guest.code) <= APC, 'guest code reaches the timer routine'
        count, argument, low, high = (self.record + offset for offset in (0, 8, 16, 20))
        if self.wide:
            code = (bytes.fromhex('4889c848a3') + packed(argument, 8) + bytes.fromhex('89d0a3') + packed(low, 8) +
                    bytes.fromhex('4489c0a3') + packed(high, 8) + bytes.fromhex('48b8') + packed(count, 8) +
                    bytes.fromhex('ff00c3'))
        else:
            code = b''.join(bytes.fromhex('8b4424') + bytes([4 + 4 * position]) + b'\xa3' + packed(address, 4)
                            for position, address in enumerate((argument, low, high)))
            code += bytes.fromhex('ff05') + packed(count, 4) + bytes.fromhex('c20c00')
        assert APC + len(code) <= STUB
        offset = 0x200 + APC - 0x1000
        image[offset:offset + len(code)] = code
        return bytes(image)


def create_timer(s, export):
    def create(manual, name, **checks):
        s.call(export, [0, manual, name], pointer=True, **checks)

    create(0, 0, result=NONZERO, error=0, save=0)
    s.wait(Slot(0), TIMEOUT)
    s.set(Slot(0), s.past)
    s.wait(Slot(0), 0, timeout=LONG)
    s.wait(Slot(0), TIMEOUT)  # A synchronization timer is consumed by the wait.
    create(1, s.name('t'), result=NONZERO, error=0, save=1)
    create(0, s.name('t'), result=NONZERO, error=183, save=2)
    s.set(Slot(2), s.past)
    s.wait(Slot(1), 0, timeout=LONG)
    s.wait(Slot(2), 0)  # The existing timer keeps its manual reset.
    s.event(3, 'e')
    create(0, s.name('e'), result=ZERO, error=6)
    s.call(f'CreateEvent{s.suffix}', [0, 0, 0, s.name('t')], result=ZERO, error=6, pointer=True)
    create(1, s.string('', s.suffix == 'W'), result=NONZERO, error=0, save=4)
    create(1, s.string('', s.suffix == 'W'), result=NONZERO, error=0, save=5)  # An empty name is no name.
    s.set(Slot(4), s.past)
    s.wait(Slot(4), 0, timeout=LONG)
    s.wait(Slot(5), TIMEOUT)


def create_timer_ex(s, export, part):
    def create(name, flags, access, **checks):
        s.call(export, [0, name, flags, access], pointer=True, **checks)

    if part == 1:
        # Each access right on a new timer: (access, set allowed, wait allowed).
        for access, sets, waits in ((TIMER_ALL, 1, 1), (0, 0, 0), (SYNCHRONIZE, 0, 1), (MODIFY, 1, 0),
                                    (SYNCHRONIZE | MODIFY, 1, 1), (GENERIC_READ, 0, 0), (GENERIC_ALL, 1, 1)):
            create(0, 0, access, result=NONZERO, error=0, save=0)
            s.set(Slot(0), s.past, result=sets, error=0 if sets else 5)
            if waits:
                s.wait(Slot(0), 0 if sets else TIMEOUT, timeout=LONG if sets else 0)
                s.wait(Slot(0), TIMEOUT)
            else:
                s.wait(Slot(0), FAILED, error=5)
            s.cancel(Slot(0), result=sets, error=POISON if sets else 5)
        return
    for flags in (MANUAL, HIGH_RESOLUTION, MANUAL | HIGH_RESOLUTION):
        create(0, flags, TIMER_ALL, result=NONZERO, error=0, save=0)
        s.set(Slot(0), s.past)
        s.wait(Slot(0), 0, timeout=LONG)
        s.wait(Slot(0), 0 if flags & MANUAL else TIMEOUT)
    for flags in (4, 8, 0x80000000):
        create(0, flags, TIMER_ALL, result=ZERO, error=87)
    create(s.name('h'), HIGH_RESOLUTION, TIMER_ALL, result=ZERO, error=87)  # A named timer has no resolution.
    create(s.name('t'), MANUAL, TIMER_ALL, result=NONZERO, error=0, save=1)
    create(s.name('t'), 0, SYNCHRONIZE, result=NONZERO, error=183, save=2)
    s.set(Slot(2), s.past, result=0, error=5)
    s.set(Slot(1), s.past)
    s.wait(Slot(2), 0, timeout=LONG)
    s.wait(Slot(2), 0)
    create(s.name('t'), 0, 0, result=ZERO, error=5)
    create(s.name('t'), 4, 0, result=ZERO, error=87)
    s.event(3, 'e')
    create(s.name('e'), 0, TIMER_ALL, result=ZERO, error=6)


def open_timer(s, export):
    wide = s.suffix == 'W'

    def opened(access, name, **checks):
        s.call(export, [access, 0, name], pointer=True, **checks)

    s.make(1, 0, s.name('t', True))
    opened(TIMER_ALL, s.name('t'), result=NONZERO, error=POISON, save=1)
    s.set(Slot(1), s.past)
    s.wait(Slot(0), 0, timeout=LONG)
    opened(TIMER_ALL, s.name('missing'), result=ZERO, error=2)
    opened(TIMER_ALL, s.string(f'EMUMEE-TM-{s.case["architecture"]}-{export}-t', wide), result=ZERO, error=2)
    s.event(2, 'e')
    opened(TIMER_ALL, s.name('e'), result=ZERO, error=6)
    opened(TIMER_ALL, 0, result=ZERO, error=87)
    opened(TIMER_ALL, s.string('', wide), result=ZERO, error=6)
    opened(0, s.name('t'), result=ZERO, error=5)
    # (access, set and cancel allowed, wait allowed)
    for access, sets, waits in ((SYNCHRONIZE, 0, 1), (MODIFY, 1, 0), (QUERY, 0, 0)):
        opened(access, s.name('t'), result=NONZERO, error=POISON, save=3)
        s.set(Slot(3), s.past, result=sets, error=0 if sets else 5)
        s.cancel(Slot(3), result=sets, error=POISON if sets else 5)
        s.wait(Slot(3), 0 if waits else FAILED, error=POISON if waits else 5)
    s.wait(Slot(0), 0)


def set_timer(s, part):
    s.make(0, 0)
    if part == 1:
        s.make(1, 1)
        for due in (s.past, s.due(0), s.due(-1)):
            s.set(Slot(0), due)
            s.wait(Slot(0), 0, timeout=LONG)
            s.wait(Slot(0), TIMEOUT)
        s.set(Slot(1), s.past)
        s.wait(Slot(1), 0, timeout=LONG)
        s.wait(Slot(1), 0)
        s.set(Slot(1), s.minute)  # Setting clears the signal.
        s.wait(Slot(1), TIMEOUT)
        s.set(Slot(1), s.past, resume=1)
        s.wait(Slot(1), 0, timeout=LONG)
        s.set(Slot(0), s.due(-20_000))
        s.wait(Slot(0), 0, timeout=INFINITE)
        s.wait(Slot(0), TIMEOUT)
        s.set(Slot(0), s.due(-20_000), period=20)
        for _ in range(3):
            s.wait(Slot(0), 0, timeout=INFINITE)
        s.set(Slot(0), s.past, period=0x7FFFFFFF)
        s.wait(Slot(0), 0, timeout=LONG)
        s.wait(Slot(0), TIMEOUT)
    elif part == 2:
        for period in (-1, 0x80000000):
            s.set(Slot(0), s.past, period=period, result=0, error=87)
        s.set(Slot(0), 0, result=0, error=87)
        s.wait(Slot(0), TIMEOUT)
        s.call('CreateEventA', [0, 0, 0, 0], result=NONZERO, error=0, save=2, pointer=True)
        for handle in (BOGUS, 0, Slot(2), -1):
            s.set(handle, s.past, result=0, error=6)
        s.set(BOGUS, s.past, period=-1, result=0, error=87)  # The period is checked before the handle.
        s.set(BOGUS, 0, result=0, error=87)
    else:
        routine = s.routine()
        s.set(Slot(0), s.past, routine=routine, argument=0x55)
        s.sleep(IO_COMPLETION, timeout=LONG)
        s.apcs(1)
        s.recorded(0x55)
        s.sleep(0)
        s.wait(Slot(0), 0)  # The routine leaves the timer signaled.
        s.set(Slot(0), s.past, routine=routine, argument=-2)
        s.sleep(0, timeout=1, alertable=0)  # Only an alertable wait runs the routine.
        s.apcs(1)
        s.alertable(Slot(0), IO_COMPLETION, timeout=LONG)  # The queued routine comes before the signal.
        s.apcs(2)
        s.recorded(-2)
        s.alertable(Slot(0), 0)
        s.set(Slot(0), s.past, routine=routine, argument=3)
        s.set(Slot(0), s.minute, routine=routine, argument=4)  # Setting again drops the queued call.
        s.sleep(0)
        s.apcs(2)
        s.set(Slot(0), s.past, routine=routine, argument=5)
        s.call('CloseHandle', [Slot(0)], result=1, error=POISON)  # Closing does not.
        s.sleep(IO_COMPLETION, timeout=LONG)
        s.apcs(3)
        s.recorded(5)


def cancel_timer(s):
    s.make(1, 0)
    s.cancel(Slot(0))  # A timer that was never set.
    s.set(Slot(0), s.past)
    s.wait(Slot(0), 0, timeout=LONG)
    s.cancel(Slot(0))
    s.wait(Slot(0), 0)  # Canceling keeps the signal.
    s.set(Slot(0), s.due(-200_000))
    s.cancel(Slot(0))
    s.wait(Slot(0), TIMEOUT, timeout=60)
    s.cancel(Slot(0))
    s.make(0, 1)
    s.set(Slot(1), s.due(-10_000), period=10)
    s.wait(Slot(1), 0, timeout=INFINITE)
    s.wait(Slot(1), 0, timeout=INFINITE)
    s.cancel(Slot(1))
    s.wait(Slot(1), None)  # A period that ended before the cancel may still have left a signal.
    s.wait(Slot(1), TIMEOUT, timeout=40)
    s.set(Slot(1), s.past, routine=s.routine(), argument=1)
    s.cancel(Slot(1))
    s.sleep(0, timeout=1)
    s.apcs(0)  # Canceling drops the queued call.
    s.call('CreateEventA', [0, 0, 0, 0], result=NONZERO, error=0, save=2, pointer=True)
    for handle in (BOGUS, 0, Slot(2), -1):
        s.cancel(handle, result=0, error=6)


def create_mutex_ex(s, export, part):
    def create(name, flags, access, **checks):
        s.call(export, [0, name, flags, access], pointer=True, **checks)

    if part == 1:
        for flags in (0, INITIAL_OWNER):
            for access, waits in ((MUTEX_ALL, True), (0, False), (SYNCHRONIZE, True), (QUERY, False)):
                create(0, flags, access, result=NONZERO, error=0, save=0)
                if flags:
                    s.release(Slot(0))  # Releasing needs no access right.
                s.release(Slot(0), result=0, error=288)
                s.wait(Slot(0), 0 if waits else FAILED, error=POISON if waits else 5)
                if waits:
                    s.release(Slot(0))
        return
    for flags in (2, 3, 4, 0x80000000):
        create(0, flags, MUTEX_ALL, result=ZERO, error=87)
    create(s.name('m'), INITIAL_OWNER, MUTEX_ALL, result=NONZERO, error=0, save=0)
    create(s.name('m'), INITIAL_OWNER, SYNCHRONIZE, result=NONZERO, error=183, save=1)
    s.release(Slot(1))
    s.release(Slot(0), result=0, error=288)  # The existing mutex was not acquired again.
    s.wait(Slot(1), 0)
    s.release(Slot(0))
    create(s.name('m'), 0, 0, result=ZERO, error=5)
    create(s.name('m'), 2, MUTEX_ALL, result=ZERO, error=87)
    s.event(2, 'e')
    create(s.name('e'), 0, MUTEX_ALL, result=ZERO, error=6)
    create(s.name('e'), 0, 0, result=ZERO, error=6)
    create(s.string('', s.suffix == 'W'), INITIAL_OWNER, MUTEX_ALL, result=NONZERO, error=0, save=3)
    create(s.string('', s.suffix == 'W'), 0, MUTEX_ALL, result=NONZERO, error=0, save=4)
    s.release(Slot(4), result=0, error=288)


def build(case, header):
    s = TimerScript(case, header)
    export, part = case['export'], case['part']
    if export.startswith('CreateWaitableTimerEx'):
        create_timer_ex(s, export, part)
    elif export.startswith('CreateWaitableTimer'):
        create_timer(s, export)
    elif export.startswith('OpenWaitableTimer'):
        open_timer(s, export)
    elif export == 'SetWaitableTimer':
        set_timer(s, part)
    elif export == 'CancelWaitableTimer':
        cancel_timer(s)
    elif export.startswith('CreateMutexEx'):
        create_mutex_ex(s, export, part)
    else:
        raise AssertionError(export)
    return s
