# Process and thread query contracts

The x86 and x64 guests submit these KERNEL32 exports by name:
`GetCurrentThread`, `GetThreadId`, `GetThreadPriority`,
`GetExitCodeThread`, `GetExitCodeProcess`, `GetProcessVersion`,
`ProcessIdToSessionId`, `WTSGetActiveConsoleSessionId`,
`IsWow64Process`, `IsProcessorFeaturePresent`,
`CheckRemoteDebuggerPresent`, `SwitchToThread`, `Sleep`, `SleepEx`,
`GetThreadTimes`, `SetHandleCount`, `SetThreadLocale`,
`SetProcessPriorityBoost`, `GetCurrentPackageId`, `WerGetFlags`,
`IsBadStringPtrA`, `IsBadStringPtrW`, `InitializeSListHead`,
`AreFileApisANSI`, `SetThreadDescription`, `OutputDebugStringA` and
`OutputDebugStringW`.

Each guest runs one script of calls. Before each call it sets the last
error to a poison value. After each call it checks the result and then
the last error. Where Windows leaves the last error alone, the guest
expects the poison value.

A failed check returns its check number (2 and up) from the entry point.
A guest that passes every check returns 1.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0 and a 1 MB stack
and heap reserve. The twins run on the installed x86 and x64 kernel32
and exit with 1. Every qualification run and seal runs all twins again.

The pilot's MSVC probe `q.c` measured the rules below on both
architectures.

Some values differ between machines or between a guest and its twin.
The guests check these against the process's own state instead of
constants:

- thread identifiers, against `GetCurrentThreadId` and the TEB client
  identifier;
- session numbers, against the PEB `SessionId`;
- the process version, against the subsystem version in the guest's own
  image header. The twin's header says 6.0 and the contained guest's
  says 0.0.

`SetThreadLocale` is checked only through its own results.
`GetThreadLocale` remains a frozen legacy placeholder with its own
proof, so the guest doesn't read the locale back.

The frozen Python runtime passes the guests for `AreFileApisANSI`,
`IsProcessorFeaturePresent`, `Sleep`, `SleepEx`, `SwitchToThread` and
`WTSGetActiveConsoleSessionId`, so those are verified models. It fails
the other 21 exports, which are accepted intentional changes.

## Rules

**Pseudo handles.** `GetCurrentThread` returns -2. Thread queries
accept -2 and real thread handles. Process queries accept -1 and real
process handles. Each kind fails the other kind's pseudo handle, null
and unknown handles with `ERROR_INVALID_HANDLE` (6).

**Thread queries:**

- `GetThreadId(-2)` equals `GetCurrentThreadId` and the TEB thread
  identifier.
- `GetThreadPriority` returns `THREAD_PRIORITY_NORMAL` (0). On failure
  it returns `THREAD_PRIORITY_ERROR_RETURN` (0x7FFFFFFF).
- `GetExitCodeThread` reports `STILL_ACTIVE` (259).
- `GetThreadTimes` reports a nonzero creation time and a zero exit time.
- `SetThreadDescription` returns HRESULTs built from NT statuses and
  leaves the last error alone:
  - `0x10000000` (success) for the current thread, including a null
    description;
  - `0xD0000024` (object type mismatch) for the process pseudo handle;
  - `0xD0000008` (invalid handle) for unknown handles.

**Process queries:**

- `GetExitCodeProcess` reports `STILL_ACTIVE`.
- `GetProcessVersion` takes a process identifier. For 0 or the current
  process it returns the image's subsystem version, major in the high
  word. An unknown identifier fails with `ERROR_INVALID_PARAMETER`
  (87), and the System process (4) fails with `ERROR_ACCESS_DENIED`
  (5).
- `ProcessIdToSessionId` reports the PEB session for the current
  process. Process 0 and unknown identifiers fail with
  `ERROR_INVALID_PARAMETER` and leave the output alone.
- `WTSGetActiveConsoleSessionId` returns the session the process runs
  in.
- `IsWow64Process` reports TRUE for x86 guests and FALSE for x64
  guests.
- `CheckRemoteDebuggerPresent` reports FALSE. A null output pointer or
  a null handle fails with `ERROR_INVALID_PARAMETER`. Unknown handles
  fail with `ERROR_INVALID_HANDLE`.
- `SetProcessPriorityBoost` accepts the current process.
- `WerGetFlags` returns `HRESULT_FROM_WIN32(ERROR_NOT_FOUND)`
  (0x80070490) for the current process, because no flags were set, and
  leaves the output alone. For unknown handles it sets
  `ERROR_INVALID_HANDLE` and returns `0xD0000008` on x86 and
  `0x80070006` on x64.
- `GetCurrentPackageId` returns `APPMODEL_ERROR_NO_PACKAGE` (15700)
  and leaves the length, buffer and last error alone.

**Processor and scheduling:**

- `IsProcessorFeaturePresent` reports the features of a modern x86-64
  processor: 2, 3, 6, 8, 10, 12 and 13 are present; 0, 1, 7, 1000 and
  0xFFFFFFFF are not.
- `SwitchToThread` returns FALSE because no other thread is ready.
- `Sleep` and `SleepEx` return without touching the last error.
  `SleepEx` returns 0.

**Other:**

- `SetHandleCount` returns its argument.
- `SetThreadLocale` accepts installed locales such as 0x407 and 0x409.
  Unknown locales and locales with a sort identifier fail with
  `ERROR_INVALID_PARAMETER`.
- `IsBadStringPtrA` and `IsBadStringPtrW` return 0 for readable
  strings and 1 for null or unmapped pointers. With a zero length they
  return 0 even for null.
- `InitializeSListHead` zeroes the header: 8 bytes on x86, 16 on x64.
- `AreFileApisANSI` returns TRUE.
- `OutputDebugStringA` and `OutputDebugStringW` accept text and null
  and leave the last error alone.

## Rust model

`user_runtime.rs` binds and models `GetThreadPriority`,
`GetThreadTimes`, `GetProcessVersion`, `SetHandleCount`,
`SetProcessPriorityBoost`, `SetThreadLocale`, `WerGetFlags`,
`InitializeSListHead`, `SetThreadDescription` and the
`OutputDebugString` pair as above. The existing models of the other
exports were changed only where they disagreed with Windows.
