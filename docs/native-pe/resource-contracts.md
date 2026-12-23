# Resource and LoadString contracts

The x86 and x64 guests submit these exports by name:

- KERNEL32: `FindResourceA/W`, `FindResourceExA/W`, `LoadResource`,
  `LockResource`, `SizeofResource` and `FreeResource`;
- USER32: `LoadStringA/W`;
- `api-ms-win-core-libraryloader-l1-2-0`: `LoadStringW`.

Each guest carries its own resource directory, which
`tools/native_pe_resource_scripts.py` builds. The image never relocates,
so every resource handle, address and size is a constant that the guest
checks exactly. The last part of each lookup export runs in an image
without a resource directory.

Before each call the guest sets the last error to a poison value. After
it the guest checks the result and the last error. `LoadString` guests
also check the output byte by byte, with a guard of eight bytes that
must stay untouched.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0, a 1 MB stack and
heap reserve and an entry stub that passes the guest's result to
`ExitProcess`. The twins run on the installed x86 and x64 libraries and
exit with 1. Every qualification run and seal runs all twins again.

## Behavior

- The selectors are read before the module is looked at. An unreadable
  selector and a `#number` above 65535 fail with
  `ERROR_INVALID_PARAMETER`.
- `#number` is read as decimal: blanks first, then digits up to the first
  other character, and 0 without any. The wide exports refuse a lone `#`.
  The narrow exports read it as id 0.
- A missing type, name and language fail with errors 1813, 1814 and 1815,
  in that order. A module without resources fails with 1812.
- An explicit language matches exactly, then without its sublanguage, then
  the neutral resource. A neutral request takes the neutral resource, the
  UI language, en-US and then the first language stored.
- `LoadString` uses the low word of the id. A miss still terminates the
  buffer. An empty entry returns 0 and leaves the last error alone.
- With no capacity `LoadStringW` stores a pointer to the resource and
  `LoadStringA` returns -1, or 0 for an empty string.

`LockResource` returns its argument, and `FreeResource` returns FALSE and
keeps the resource mapped. The frozen legacy runtime passes both guests,
so these two are verified models. The other rows are accepted intentional
changes toward Windows.

## Limitations

- The host's UI language is Slovak and its ANSI code page is 1250. The
  contained profile uses en-US and 1252. So neutral requests reach only
  resources where both resolve alike, and the narrow strings use only
  characters both code pages share. The en-US fallbacks were measured
  separately on the host.
- `LoadString` with a negative capacity faults on Windows. The model stops
  with an error instead, and no guest submits it.
- Modules mapped as data files, whose handles carry tag bits, are not
  covered.
