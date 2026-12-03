# Critical-section contracts

The x86 and x64 guests submit KERNEL32 `InitializeCriticalSection`,
`InitializeCriticalSectionAndSpinCount`, `InitializeCriticalSectionEx`,
`EnterCriticalSection`, `LeaveCriticalSection` and
`DeleteCriticalSection` by name.

Each guest runs one script on sections prefilled with `0xA5` bytes.
After every call it checks the following, and stops at an `int3` on
any difference:

- the result;
- the last error, which is set to a poison value before each call;
- all six words of the section: `DebugInfo`, `LockCount`,
  `RecursionCount`, `OwningThread`, `LockSemaphore` and `SpinCount`.

## Native measurement

**Guest twins.** Each guest has a twin with operating-system and
subsystem version 6.0 and a 1 MB stack and heap reserve, which the
Windows loader requires. The twins run on the installed x86 and x64
kernel32 and return 1, so Windows passes every check. A twin built
from a deliberately wrong expectation stops at its `int3`
(0x80000003). Every qualification run and seal runs all twins again.

**Probes.** The pilot's MSVC probes measured the same rules:

- `native_cs_probe.c` prints the words after each step.
- `native_cs_init.c` reads initialization inputs from stdin. It
  matches the reference rule on 3,000 random counts and flag sets on
  each architecture.

The host has eight processors. The model doesn't cover
single-processor spin rules.

## Rules

**Words:**

- `DebugInfo` is -1: no debug data.
- `LockCount` is -1 while the section is free and -2 while a thread
  owns it, at any recursion depth.
- `OwningThread` is the owner's thread ID.
- `LockSemaphore` stays zero.
- The last error is never touched, except by the
  `InitializeCriticalSectionEx` failure.

**`SpinCount`:**

- `InitializeCriticalSection` stores `0x020007D0`: the dynamic-spin
  flag and 2000.
- `InitializeCriticalSectionAndSpinCount` stores the count's low 24
  bits, or `0x020007D0` when they are zero. It always returns TRUE.
- `InitializeCriticalSectionEx`:
  - **Fails** with `ERROR_INVALID_PARAMETER` and leaves the section
    untouched when any of these holds:
    - the count uses its high byte;
    - a flag in `0xE0000000` is set;
    - `CRITICAL_SECTION_NO_DEBUG_INFO` and the force-debug-info flag
      are both set.
  - **Otherwise stores:**
    - the count's low 24 bits, or `0x020007D0` when they are zero or
      the dynamic-spin flag is set;
    - combined with the no-debug-info (`0x01000000`) and resource-type
      (`0x08000000`) flags.
  - **Other flags** in the low 24 bits are ignored.
- `SetCriticalSectionSpinCount` keeps the flag byte, replaces the low
  24 bits and returns the previous count. It has no open contract.
  The model follows the measurement.

**Ownership:**

- `EnterCriticalSection` takes the section, or adds to the recursion
  count of a section the caller already owns.
- `LeaveCriticalSection` releases one level. At zero it clears the
  owner and restores `LockCount` -1.

**Deletion:** `DeleteCriticalSection` zeroes every word of an unowned
section.

**Reinitialization:** a free section may be initialized again.

## Model limits

emumee stops with an explicit error for these cases:

- **Unmodeled flags:** `InitializeCriticalSectionEx` with the
  static-init flag (`0x04000000`) or the force-debug-info flag
  (`0x10000000`). Windows leaves the words untouched for the
  static-init flag, and points `DebugInfo` at loader-heap debug data
  for the force-debug-info flag.
- **Undefined calls:** reinitializing or deleting an owned section,
  and leaving a section the caller doesn't own. The documentation
  leaves these undefined.

Not exercised: contention. While other threads wait, Windows lowers
`LockCount` further. The model keeps -2 and wakes waiters through its
scheduler.

## Frozen behavior

The pinned frozen behavior is the speakeasy kernel32 hooks.

- None of them write the section.
- `InitializeCriticalSection` and `InitializeCriticalSectionEx` reset
  the last error to zero.
- `InitializeCriticalSectionEx` reports success for every input.

Every export and architecture diverges. All 12 contracts are accepted
intentional changes.

See Microsoft's
[`InitializeCriticalSectionEx`](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-initializecriticalsectionex)
and
[`InitializeCriticalSectionAndSpinCount`](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-initializecriticalsectionandspincount)
references.
