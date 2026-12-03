# Sync-object contracts

The x86 and x64 guests submit these KERNEL32 exports by name:

- `CreateEventA`, `CreateEventW`, `OpenEventA`, `OpenEventW`,
  `SetEvent` and `ResetEvent`;
- `CreateMutexA`, `CreateMutexW`, `OpenMutexA`, `OpenMutexW` and
  `ReleaseMutex`;
- `CreateSemaphoreW`;
- `WaitForSingleObject`, `WaitForSingleObjectEx` and
  `WaitForMultipleObjects`.

Each guest runs one script of calls. Before each call it sets the last
error to a poison value. After each call it checks the result, and then
the last error, which is often expected to stay the poison value. A
failed check returns its check number (2 and up) from the entry point.
A guest that passes every check returns 1.

## Native measurement

**Guest twins.** Each guest has a twin with operating-system and
subsystem version 6.0 and a 1 MB stack and heap reserve, which the
Windows loader requires. The twins run on the installed x86 and x64
kernel32 and exit with 1, so Windows passes every check. Every
qualification run and seal runs all twins again.

**Probes.** The pilot's MSVC probe `native_sync_probe.c` measured the
rights, aliasing, pseudo-handle and `SECURITY_ATTRIBUTES` rules below
on both architectures.

## Rules

**Creation:**

- A new named or unnamed object sets the last error to 0. Creating an
  existing name opens it and sets `ERROR_ALREADY_EXISTS` (183).
- A name held by another object type fails with
  `ERROR_INVALID_HANDLE` (6).
- `SECURITY_ATTRIBUTES.nLength` is ignored. Only the inherit flag is
  read.
- `CreateEvent` honors the manual-reset and initial-state arguments.
- `CreateMutex` grants initial ownership only when it creates the
  mutex.
- `CreateSemaphoreW` fails with `ERROR_INVALID_PARAMETER` (87) when the
  maximum isn't positive, or the initial count is negative or above
  the maximum.

**Opening:**

- Success leaves the last error untouched.
- A missing name fails with `ERROR_FILE_NOT_FOUND` (2).
- Another type fails with `ERROR_INVALID_HANDLE`.
- Zero desired access fails with `ERROR_ACCESS_DENIED` (5).
- The handle keeps only the requested rights:
  - `SetEvent` needs `EVENT_MODIFY_STATE`;
  - waits need `SYNCHRONIZE`;
  - `ReleaseMutex` needs no right at all.

**Signaling:**

- `SetEvent` and `ResetEvent` leave the last error untouched. Invalid,
  null and non-event handles fail with `ERROR_INVALID_HANDLE`.
- `ReleaseMutex` releases one level of the caller's ownership. An
  unowned mutex fails with `ERROR_NOT_OWNER` (288).
- Releasing a semaphore past its maximum fails with
  `ERROR_TOO_MANY_POSTS` (298).

**Waiting:**

- A successful wait leaves the last error untouched. It acquires the
  object: it clears an auto-reset event, takes or recurses a mutex, or
  decrements a semaphore.
- An unsignaled object returns `WAIT_TIMEOUT` (0x102).
- The current-process (-1) and current-thread (-2) pseudo handles
  return `WAIT_TIMEOUT` with the last error untouched.
- A null or unknown handle returns `WAIT_FAILED` with
  `ERROR_INVALID_HANDLE`.
- `WaitForMultipleObjects`:
  - returns the first signaled index;
  - for wait-all, acquires every object or none;
  - fails with `ERROR_INVALID_PARAMETER` for a count of 0 or more
    than 64;
  - fails with `ERROR_INVALID_PARAMETER` for one object named twice in
    wait-all, through the same handle or two handles. Wait-any accepts
    both;
  - fails with `ERROR_INVALID_HANDLE` for pseudo handles.
- `WaitForSingleObjectEx` behaves like `WaitForSingleObject` for an
  alertable wait with no queued APCs.

## Model limits

emumee stops with an explicit error when a single wait on the current
process or thread pseudo handle has a nonzero timeout. Windows would
block until the timeout expires.

## Frozen behavior

The pinned frozen behavior is the speakeasy kernel32 hooks, plus the
emumee `WaitForSingleObject` guard in `src/emumee/virtualprocess.py`.

- `CreateEvent` and `CreateMutex` share one name space across types:
  a type collision returns the other object with 183.
- `OpenEvent` sets 183 on success and `ERROR_PATH_NOT_FOUND` on a
  miss. `OpenMutex` sets `ERROR_INVALID_PARAMETER` on a miss.
- Neither enforces access rights.
- `SetEvent` resets the last error. `ResetEvent` and `ReleaseMutex`
  always succeed.
- `CreateSemaphoreW` returns NULL. `ReleaseSemaphore` has no hook.
- `WaitForSingleObjectEx` and `WaitForMultipleObjects` return 0 for
  every input.
- The guard fails every event, mutex and semaphore wait with error 50,
  and resets the last error on a pseudo-handle timeout.

Every export and architecture diverges. All 30 contracts are accepted
intentional changes.

See Microsoft's
[`CreateEventW`](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-createeventw)
and
[`WaitForMultipleObjects`](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects)
references.
