# Handle-table contracts

The x86 and x64 guests submit these KERNEL32 exports by name:
`CloseHandle`, `DuplicateHandle`, `GetHandleInformation` and
`SetHandleInformation`. `CloseHandle` is also submitted through
`api-ms-win-core-handle-l1-1-0`.

Each guest runs one script of calls. Before each call it sets the last
error to a poison value. After each call it checks the result and then
the last error, which is expected to stay the poison value on success.
Events and mutexes created by `CreateEventW` and `CreateMutexW` give the
handles something to name. `SetEvent`, `ResetEvent` and
`WaitForSingleObject` show whether a handle still works and what access
it carries.

A failed check returns its check number (2 and up) from the entry point.
A guest that passes every check returns 1.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0 and a 1 MB stack
and heap reserve. The twins run on the installed x86 and x64 kernel32
and exit with 1. Every qualification run and seal runs all twins again.

The pilot's MSVC probe `h.c` measured the rules below on both
architectures.

The frozen Python runtime fails every guest, so all four exports are
accepted intentional changes. The guests don't check the last error of
the helper creation calls, so the classification depends only on the
handle exports themselves.

## Rules

**Last error.** Success never touches the last error.

**`CloseHandle`:**

- Closes a table handle. A second close, or a wait on the closed
  handle, fails with `ERROR_INVALID_HANDLE` (6).
- Null and unknown handles fail with `ERROR_INVALID_HANDLE`.
- The pseudo handles -1 to -6 (current process, thread and the token
  pseudo handles) close successfully and keep working.
- A handle with `HANDLE_FLAG_PROTECT_FROM_CLOSE` fails with
  `ERROR_INVALID_HANDLE` and stays open.
- A duplicate keeps its object alive after the original closes.

**`DuplicateHandle`:**

- `DUPLICATE_SAME_ACCESS` copies the source access. Otherwise the copy
  gets the requested access, with generic rights mapped to the object's
  specific rights. `GENERIC_READ` on an event doesn't include
  `SYNCHRONIZE`, and access 0 grants nothing.
- `DUPLICATE_CLOSE_SOURCE` closes the source even when the copy is
  discarded.
- `bInheritHandle` sets the copy's inherit flag, and
  `DUPLICATE_SAME_ATTRIBUTES` (4) copies the source's flags instead.
- A null target pointer duplicates and discards the copy.
- The current-process and current-thread pseudo handles duplicate into
  real handles.
- Null or unknown source, source-process or target-process handles fail
  with `ERROR_INVALID_HANDLE`.

**`GetHandleInformation`:**

- Reports `HANDLE_FLAG_INHERIT` (1) and
  `HANDLE_FLAG_PROTECT_FROM_CLOSE` (2).
- The current-process and current-thread pseudo handles report no flags.
- Null, unknown and closed handles fail with `ERROR_INVALID_HANDLE`.

**`SetHandleInformation`:**

- Changes only the flags selected by the mask. Unknown mask and flag
  bits are ignored, and a mask of 0 changes nothing.
- The pseudo handles fail with `ERROR_ACCESS_DENIED` (5).
- Null, unknown and closed handles fail with `ERROR_INVALID_HANDLE`.

## Rust model

`emumee-core` `user_sync.rs` maps generic rights per object type,
supports `DUPLICATE_SAME_ATTRIBUTES` and refuses to close protected
handles. The engine binds the API-set spelling of `CloseHandle`, accepts
pseudo handles in `CloseHandle` and `GetHandleInformation`, denies them
in `SetHandleInformation`, allows a null `DuplicateHandle` target and
masks flags instead of rejecting unknown bits.
