# Module-loader contracts

The x86 and x64 guests submit these KERNEL32 exports by name:
`GetModuleHandleA`, `GetModuleHandleW`, `GetModuleHandleExA`,
`GetModuleHandleExW`, `GetProcAddress`, `LoadLibraryA`,
`LoadLibraryW`, `LoadLibraryExA`, `LoadLibraryExW`, `FreeLibrary`,
`GetModuleFileNameA`, `GetModuleFileNameW`, `SetDllDirectoryA` and
`SetDllDirectoryW`. `GetProcAddress`, the four `LoadLibrary` spellings
and `FreeLibrary` are also submitted through
`api-ms-win-core-libraryloader-l1-2-0`.

Each guest runs one script of calls. Before each call it sets the last
error to a poison value. After each call it checks the result and then
the last error. Between calls the guest also checks output handles and
file-name buffers.

A failed check returns its check number (2 and up) from the entry point.
A guest that passes every check returns 1.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0 and a 1 MB stack
and heap reserve. The twins run on the installed x86 and x64 kernel32
and exit with 1. Every qualification run and seal runs all twins again.

The pilot's MSVC probe `mod.c` measured the rules below on both
architectures. Some checks are adjusted to stay machine-independent:

- Module handles are compared with each other and with the guest's own
  image base, never with constants.
- File names are checked by length and terminator. Windows reports
  kernel32 as `C:\WINDOWS\System32\KERNEL32.DLL`, which is 32
  characters. WoW64 reports the same path to x86 guests.

The frozen Python runtime passes the `SetDllDirectory` guests, so those
two exports are verified models. It fails the other twelve, which are
accepted intentional changes.

### Limits

**Unknown exports.** The guests don't look up kernel32 names or
ordinals that don't exist. Windows answers those with
`ERROR_PROC_NOT_FOUND` (127) or `ERROR_INVALID_ORDINAL` (182). The
contained loader instead stops the run with a diagnostic, because it
can't establish that an export is missing from the installed kernel32.

**Missing exports of the process image.** Looking up a name in the
image returns `ERROR_PROC_NOT_FOUND`, and the guests check that.

## Rules

**`GetModuleHandleA`, `GetModuleHandleW`:**

- NULL returns the process image.
- Names match without regard to case, and the `.dll` extension is
  optional.
- Unknown modules, the empty name and a name with a trailing dot fail
  with `ERROR_MOD_NOT_FOUND` (126).
- Success leaves the last error alone.

**`GetModuleHandleExA`, `GetModuleHandleExW`:**

- Store the handle and return TRUE for a module name, for NULL (the
  process image) and for `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` with
  an address inside a module.
- Unknown modules and addresses store NULL and fail with
  `ERROR_MOD_NOT_FOUND`.
- These fail with `ERROR_INVALID_PARAMETER` (87): a null output
  pointer, `PIN` together with `UNCHANGED_REFCOUNT`, and unknown flags.

**`GetProcAddress`:**

- Returns the same address on every lookup.
- A NULL module means the process image. A name missing from it fails
  with `ERROR_PROC_NOT_FOUND`.
- An unmapped module fails with `ERROR_MOD_NOT_FOUND`.

**`LoadLibraryA`, `LoadLibraryW`, `LoadLibraryExA`, `LoadLibraryExW`:**

- Return the already-loaded module for kernel32 in any case, and leave
  the last error alone.
- Unknown modules fail with `ERROR_MOD_NOT_FOUND`.
- Null and empty names fail with `ERROR_INVALID_PARAMETER`.
- `LoadLibraryEx` also fails a nonzero reserved file handle with
  `ERROR_INVALID_PARAMETER`.

**`FreeLibrary`:**

- Returns TRUE for loaded modules, including kernel32 and the process
  image, which both stay loaded.
- NULL and unmapped handles fail with `ERROR_MOD_NOT_FOUND`.

**`GetModuleFileNameA`, `GetModuleFileNameW`:**

- Return the path length without the terminator and set `NO_ERROR`.
- A short buffer receives a truncated, terminated path. The call
  returns the buffer size and sets `ERROR_INSUFFICIENT_BUFFER` (122),
  including for size 0.
- Unknown modules fail with `ERROR_MOD_NOT_FOUND`.

**`SetDllDirectoryA`, `SetDllDirectoryW`** accept a directory, the empty
string and NULL, return TRUE and leave the last error alone.

## Rust model

- `dynamic_loader.rs` reports the Windows errors for null and empty
  names, the reserved file handle and unknown `FreeLibrary` handles.
- `providers.rs` resolves a NULL `GetProcAddress` module as the process
  image.
- `user_runtime.rs` models `GetModuleHandleEx` and `SetDllDirectory`,
  and sets `NO_ERROR` after a complete `GetModuleFileName`.
