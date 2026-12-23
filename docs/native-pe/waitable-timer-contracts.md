# Waitable timer and extended mutex contracts

The x86 and x64 guests submit these KERNEL32 exports by name:
`CreateWaitableTimerA/W`, `CreateWaitableTimerExA/W`,
`OpenWaitableTimerA/W`, `SetWaitableTimer`, `CancelWaitableTimer` and
`CreateMutexExA/W`.

Each guest runs one script of calls. It sets the last error to a poison
value before each call and checks the result and the last error after
it. A failed check returns its check number (2 and up) from the entry
point. A guest that passes every check returns 1.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0, a 1 MB stack and
heap reserve and an entry stub that passes the guest's result to
`ExitProcess`. The twins run on the installed x86 and x64 kernel32 and
exit with 1. Every qualification run and seal runs all twins again.

No check depends on how fast a guest runs. A due time in the past
signals at once and is waited for with a long timeout. A due time a
minute away never expires during a guest.

## Behavior

Timers:

- `SetWaitableTimer` clears the signal and sets the last error to 0 on
  success. The other calls leave the last error alone on success, except
  that the create calls report 0 or `ERROR_ALREADY_EXISTS`.
- A negative period and a NULL due time fail with
  `ERROR_INVALID_PARAMETER` before the handle is checked.
- A wait consumes the signal of a synchronization timer. Canceling keeps
  the signal.
- An expired timer queues its routine to the thread that set it. The
  routine runs only in an alertable wait. A routine that is already
  queued ends the wait with `WAIT_IO_COMPLETION` before the object's
  signal is looked at, so the signal is still there afterwards.
- Setting or canceling the timer drops a queued routine. Closing the
  handle does not.
- The set and cancel calls need `TIMER_MODIFY_STATE`, and a wait needs
  `SYNCHRONIZE`.

Extended create calls:

- An unknown flag fails with `ERROR_INVALID_PARAMETER` before the name is
  looked up. A named timer cannot be high resolution.
- A new object can be created with no access at all. An existing object
  opened with no access fails with `ERROR_ACCESS_DENIED`.
- `CREATE_MUTEX_INITIAL_OWNER` acquires only a new mutex. Releasing a
  mutex needs no access right.

## Limitations

- The guests are single threaded. Delivery to a second thread is not
  covered.
- `fResume` is accepted and has no effect. The contained machine never
  suspends.
- The timer resolution is not modeled, so a high-resolution timer behaves
  like any other.
- Security descriptors and handle inheritance are not checked here.
