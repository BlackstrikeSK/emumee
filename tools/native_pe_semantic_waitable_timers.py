"""Qualify the kernel32 waitable timer and extended mutex exports on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_timer_scripts as scripts

CREATE = ('a new object reports last error 0 and an existing one ERROR_ALREADY_EXISTS with its own reset mode, an '
          'empty name is no name, and a name held by another object type fails with ERROR_INVALID_HANDLE.')
ACCESS = ('the handle carries exactly the requested access after generic mapping, no access is allowed only on a new '
          'object, and unknown flags fail before the name is looked up')
OPEN = ('Open a named timer with the requested access and leave the last error alone; a missing name, another object '
        'type, a NULL name, an empty name and no access each fail with their own Windows error.')
CHANGES = {
    'CreateWaitableTimerA': f'Create or open a real waitable timer: {CREATE}',
    'CreateWaitableTimerW': f'Create or open a real waitable timer: {CREATE}',
    'CreateWaitableTimerExA': f'Create a timer from flags and an access mask: {ACCESS}; a named timer cannot be high '
                              'resolution.',
    'CreateWaitableTimerExW': f'Create a timer from flags and an access mask: {ACCESS}; a named timer cannot be high '
                              'resolution.',
    'OpenWaitableTimerA': OPEN,
    'OpenWaitableTimerW': OPEN,
    'SetWaitableTimer': ('Arm the timer on the guest clock: absolute and relative due times, periods, one APC per '
                         'expiry batch delivered only to an alertable wait of the setting thread, a cleared signal '
                         'and last error 0; the period and the due pointer are checked before the handle.'),
    'CancelWaitableTimer': ('Stop the timer and drop its queued APC, keep the signal and the last error, and require '
                            'the modify right.'),
    'CreateMutexExA': f'Create a mutex from flags and an access mask: {ACCESS}; an existing mutex is not acquired.',
    'CreateMutexExW': f'Create a mutex from flags and an access mask: {ACCESS}; an existing mutex is not acquired.',
}

FAMILY = ScriptFamily(
    slug='waitable-timers', module_file=__file__, scripts=scripts,
    review='docs/native-pe/waitable-timer-contracts.md', changes=CHANGES, models=(),
    decision='Use the installed Windows timer and mutex objects',
    oracle='Self-checking timer and mutex guests whose expected results come from the installed Windows.',
    negative='every result and last error, including access rights, name collisions, signals, periods and APC calls')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
