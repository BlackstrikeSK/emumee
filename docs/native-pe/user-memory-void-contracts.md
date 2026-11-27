# Frozen user memory, last-error and debugger contracts

The submitted x86 and x64 controls place a sentinel in the scalar return
register immediately before each void call. They check the register and
trace after return, alongside the modeled memory or last-error effects.

- `SetLastError` writes a DWORD to the active thread's error slot while
  preserving the return register. Subsequent reads verify zero and nonzero
  values.
- Kernel32 and ntdll `RtlCopyMemory`, `RtlMoveMemory` and `RtlZeroMemory`
  reproduce the frozen byte effects for ordinary, overlapping-move and
  zero-length controls. The effective virtual-process wrapper provides the
  frozen copy callback. The Rust model explicitly refuses a read-only
  destination.
- OLE Automation `SysFreeString` and ordinal 6 retire the backing guest
  allocation. The controls read the allocation before release, confirm it
  is inaccessible afterward, and exercise null, repeated release and invalid
  pre-prefix pointers. The frozen callback reads the string and leaves the
  allocation live.
- `IsDebuggerPresent` reports false and emits a `virtual_debugger_check`
  effect with the process identity. The result and event correspond to the
  effective frozen virtual-process callback.

The stricter access and retirement behavior uses the retained Rust decision
in [behavior-decisions.json](behavior-decisions.json). Every claim remains
bound to the exact release replay and the independent closure audit.
