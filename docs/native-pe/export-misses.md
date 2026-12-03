# Export spellings Windows lacks

The frozen inventory names 161 contracts whose export the installed
Windows library does not export on that architecture. Most of them are
speakeasy handler names without the width suffix the real library uses,
such as `user32` `LoadIcon` for `LoadIconA` and `LoadIconW`. Others are
universal C runtime names that `msvcrt` does not export, or x86-only
names such as `_ftol` and `_except_handler3` on x64. These contracts
are not applicable: no Windows program can bind these names, so Windows
has no behavior for emumee to match.

## Proof

**Library absence.** The pilot's x86 and x64 probes call
`LoadLibraryA` and `GetProcAddress` for every open contract's module and
export:

- each of these 161 rows loads its module and fails with
  `ERROR_PROC_NOT_FOUND`;
- `api-ms-win-core-memory-l1-1-0` resolves through the API set to its
  host library.

**Loader refusal.** Each contract has a submitted guest, built like the
other semantic guests. Each guest imports `SetLastError` and the
contract's export by name. Every qualification run and seal also runs a
twin of each guest on the host Windows:

- **Twin layout:** the twin is the same image with operating-system and
  subsystem version 6.0 and a 1 MB stack and heap reserve. The Windows
  loader requires those fields, and the contained runner ignores them.
- **Missing names:** each twin of a guest that imports a missing name
  exits with `STATUS_ENTRYPOINT_NOT_FOUND` (0xC0000139) before any
  guest code runs.
- **Positive controls:** one twin per module and architecture imports a
  present spelling instead, such as `LoadIconA`, `GetVersionExA` and
  `malloc`. Each one loads and returns 1, which shows the template, the
  module and the import table load natively.
- **Dialogs:** loader error dialogs are suppressed with `SetErrorMode`.

## What emumee does

emumee's contained runner binds every import, so it runs these guests
where Windows would refuse to load them. The proof records what emumee
does in each case:

- **56 unmodeled rows:** the guest calls the export. emumee stops at the
  call with `Unsupported Windows API: <module>.<export>`.
- **7 explicitly refused rows:** the guest calls the export. emumee
  stops with its explicit refusal: the file-mapping model's error for the
  `api-ms-win-core-memory-l1-1-0` `A` names, and the missing model's
  error for x64 `msvcrt` `_EH_prolog`, `_except_handler4_common` and
  `_ftol`.
- **98 bound rows:** emumee keeps the frozen compatibility binding. The
  guest only imports the name and returns 1, without calling the binding,
  because no native result exists to compare a call against. These
  bindings stay as compatibility extensions. Closing the row says that no
  Windows contract exists, not that the binding's behavior was verified.

## Rows

**Bound on both architectures:**

- `advapi32`: `ChangeServiceConfig2`, `EnumServicesStatus`,
  `OpenSCManager`, `QueryServiceConfig`, `RegisterServiceCtrlHandler`,
  `RegisterServiceCtrlHandlerEx` and `StartService`.
- `kernel32`: `FindFirstFileEx`, `GetStringTypeWA`, `GetStringTypeWW`,
  `GetVersionEx`, `VerifyVersionInfo`, `_lopenA` and `_lopenW`.
- `mpr`: `WNetAddConnection2`, `WNetEnumResource` and `WNetOpenEnum`.
- `msvcrt`: `__acrt_iob_func`, `__current_exception`,
  `__current_exception_context`, `__stdio_common_vfprintf`,
  `__stdio_common_vsprintf`, `_configthreadlocale`,
  `_configure_narrow_argv`, `_crt_atexit`,
  `_get_initial_narrow_environment`, `_get_initial_wide_environment`,
  `_initialize_narrow_environment`, `_initialize_onexit_table`,
  `_register_onexit_function`,
  `_register_thread_local_exe_atexit_callback`, `_seh_filter_dll`,
  `_seh_filter_exe`, `_set_app_type`, `_set_invalid_parameter_handler`,
  `_set_new_mode`, `_setusermatherr` and `terminate`.
- `shell32`: `ExtractIcon`.
- `wininet`: `HttpSendRequest`, `InternetQueryOption` and
  `InternetSetOption`.
- `ws2_32`: `WSASocket`.

**Bound on one architecture only:**

- x86 only: `kernel32` `RtlLookupFunctionEntry` and `msvcrt`
  `??3@YAXPEAX@Z`.
- x64 only: `msvcrt` `??2@YAPAXI@Z`, `??3@YAXPAX@Z`, `__p___argc`,
  `__p___argv`, `__p___initenv`, `__p___wargv`, `__p__commode`,
  `__p__fmode`, `_adjust_fdiv` and `_except_handler3`.

The other architecture exports these names, so its rows are not part of
this family.

**Unmodeled on both architectures:**

- `kernel32`: `CreateProcessInternal`, `EnumProcesses`,
  `GetModuleFileNameExAA`, `GetModuleFileNameExAW`, `GetModuleHandleEx`,
  `GetProfileInt`, `K32GetModuleBaseName`, `K32GetModuleFileNameEx`,
  `Module32FirstA`, `Module32NextA`, `Process32FirstA` and
  `Process32NextA`.
- `psapi`: `GetModuleBaseName` and `GetModuleFileNameEx`.
- `user32`: `CreateDialogIndirectParam`, `CreateWindowStation`,
  `DispatchMessage`, `GetMessage`, `GetMonitorInfo`,
  `GetUserObjectInformation`, `LoadAccelerators`, `LoadBitmap`,
  `LoadCursor`, `LoadIcon`, `MessageBoxEx`, `SendMessage`,
  `SetWindowLong` and `SetWindowsHookEx`.

**Explicitly refused:**

- `api-ms-win-core-memory-l1-1-0` `CreateFileMappingA` and
  `OpenFileMappingA`, on both architectures.
- x64 `msvcrt` `_EH_prolog`, `_except_handler4_common` and `_ftol`.

## Excluded

These rows are not part of this family:

- **`com_api` rows:** they name COM interface methods, not library
  exports.
- **`comctl32` `ordinal_17` and `ws2_32` `#181`:** they stand for
  imports by ordinal, which the by-name proof does not cover.
