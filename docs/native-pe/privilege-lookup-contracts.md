# Privilege lookup contracts

The x86 and x64 guests submit ADVAPI32 `LookupPrivilegeValueA/W`,
`LookupPrivilegeNameA/W` and `LookupPrivilegeDisplayNameA/W` by name.

The installed x86 and x64 libraries were measured with one compiled
probe, one process per fault sample. Every vector gives the same result
on both architectures, and the A forms match the W forms except where
noted.

All three functions first open the LSA policy on `lpSystemName`:

- NULL, an empty name or the computer's own name is the local machine.
  The name may carry a leading `\\`, a trailing `.` and any ASCII
  case.
- `.`, `localhost` and `127.0.0.1`, with or without `\\`, go through
  the loopback transport. They succeed like the local machine but leave
  `ERROR_IO_PENDING` (997) as the last error.
- `\\` alone fails with `ERROR_INVALID_COMPUTERNAME` (1210).
- The guest has no network, so every other name is an unreachable host
  and fails with `RPC_S_SERVER_UNAVAILABLE` (1722). The installed
  library reached the same answer for unknown hosts, a lone space and a
  trailing space. It resolves some further spellings of the local
  machine, such as four leading backslashes; the model treats those as
  unreachable too.

A system failure writes nothing. Otherwise success sets the last error
to 0, or to 997 for the loopback names.

- `LookupPrivilegeValue(System, Name, Luid)` matches names with ASCII
  case folding only, so `ı` (U+0131) and a trailing space do not match.
  An unknown or null name stores a zero LUID and fails with
  `ERROR_NO_SUCH_PRIVILEGE` (1313). A null `Luid` faults, even for an
  unknown name.
- `LookupPrivilegeName(System, Luid, Name, cchName)` answers
  `RPC_X_NULL_REF_POINTER` (1780) for a null `Luid`. A nonzero high part
  or an unknown low part answers 1313. Both write nothing. Then a count
  at or below the name's length stores the length plus the terminator
  and fails with `ERROR_INSUFFICIENT_BUFFER`. Otherwise the name and
  its terminator are written and the count becomes the length. A null
  count faults for a known LUID, and a null buffer faults when the count
  is large enough.
- `LookupPrivilegeDisplayName(System, Name, DisplayName, cchDisplayName,
  LanguageId)` answers 1313 for an unknown or null name, without
  touching the outputs. For a known name it stores the language first,
  so a null `LanguageId` faults even with a zero count. It then applies
  the same counted-buffer rule as `LookupPrivilegeName`.
- The ANSI `LookupPrivilegeNameA` and `LookupPrivilegeDisplayNameA` read
  the count before anything else, so a null count faults even where the
  W form answers 1780, 1313 or a system failure.

Low parts 2 through 36 name the 35 privileges, and 0, 1 and 37 to 39
are unknown. The display text is the English text the installed library
answers when no resource exists for the UI language. This host's UI
language is 0x41b and has no such resource. The reported language is the
calling thread's UI language: the library reported 0x41b here with
English text, and it followed `SetThreadUILanguage`. The model has no
localized tables. It always answers the English text and reports the
guest thread's UI language, which the guests read with
`GetThreadUILanguage`. A Windows host with a language pack would answer
localized text for that language.

The guests check the result, the last error, every output byte, the
untouched neighbors, and the fault on each null pointer.

The pinned emumee token hooks differ on every contract. They refuse
any system name with `ERROR_INVALID_PARAMETER` and answer that error
instead of faulting on null pointers. They leave the LUID untouched for
an unknown name, and they report fixed English text with language
0x409 only after a successful copy. Their display text for 11
privileges was the privilege name itself, and they did not know
`SeDelegateSessionUserImpersonatePrivilege` (36) at all. All 12
contracts are accepted intentional changes.

See Microsoft's
[`LookupPrivilegeValueW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupprivilegevaluew),
[`LookupPrivilegeNameW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupprivilegenamew)
and
[`LookupPrivilegeDisplayNameW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupprivilegedisplaynamew)
contracts.
