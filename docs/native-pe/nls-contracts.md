# NLS contracts

The x86 and x64 guests submit these KERNEL32 exports by name:
`MultiByteToWideChar`, `LCMapStringA`, `LCMapStringW`, `LCMapStringEx`
and `GetStringTypeA`.

Each guest runs one script of calls. Before each call it sets the last
error to a poison value. After each call it checks:

- the result;
- the last error;
- the output region, byte by byte. The image fills the region with `Q`
  beforehand, and the check covers the whole capacity plus a guard of
  at least four bytes, so short, long and stray writes all fail.

Full-table calls pass all 256 bytes of a code page, or 256 consecutive
UTF-16 units, through one call. The checks compare a dword at a time
to stay inside the contained instruction budget. A failed check returns
its check number (2 and up) from the entry point. A guest that passes
every check returns 1.

## Reference

Every expected value comes from the installed Windows.
`tools/native_pe_nls_measure.py` makes each planned call through ctypes
against the x64 kernel32. It uses the guest's own layout: the same input
bytes, a `Q`-filled region of the same size and a poisoned last error.
Each guest's calls run in their own process, because some results depend
on what ran earlier in the process. The results are pinned in
`tools/native_pe_nls_scripts.py` as `EXPECTED`.

Each guest has a twin with operating-system and subsystem version 6.0
and a 1 MB stack and heap reserve. The twin enters through a stub that
passes the guest's result to `ExitProcess`. The twins run on the
installed x86 and x64 kernel32 and exit with 1. Every qualification run
and seal runs all twins again.

The contained profile's ANSI and OEM code pages are 1252 and 437, but
the host's are 1250 and 852. So the guests send only ASCII through
`CP_ACP`, `CP_THREAD_ACP` and the default locales, and only byte 0x82
through `CP_OEMCP`, which both OEM code pages decode to `é`. Every other
locale the guests name has ANSI code page 1252 on any Windows.

The frozen Python runtime fails every guest, so all five exports are
accepted intentional changes.

## Rules

**MultiByteToWideChar** decodes code pages 1252, 437, 850 and UTF-8.
`CP_ACP` and `CP_THREAD_ACP` mean the modeled ANSI code page and
`CP_OEMCP` the modeled OEM code page.

- **Parameter errors** set `ERROR_INVALID_PARAMETER` (87) before any
  flag check. They are a null source, a count of 0, a negative capacity,
  a positive capacity with a null destination, and a destination that
  overlaps the source. Any negative count reads up to and including the
  terminator.
- **Flags.** Bits above 0xf fail with `ERROR_INVALID_FLAGS` (1004), as
  do `MB_PRECOMPOSED | MB_COMPOSITE` on a single-byte code page. UTF-8
  ignores the composition flags.
- **Tables.** The five bytes 1252 leaves undefined (0x81, 0x8d, 0x8f,
  0x90 and 0x9d) map to the same code points, even with
  `MB_ERR_INVALID_CHARS`.
- **Invalid UTF-8** becomes U+FFFD:
  - an invalid lead byte, or a lead byte without a continuation byte,
    is one error;
  - a continuation byte outside the range its lead allows (an overlong
    form, a surrogate or a value above U+10FFFF) forms one error with
    its lead;
  - a sequence cut short by any other byte, or by the end, is one
    error.
- **`MB_ERR_INVALID_CHARS`** writes the decoded units first and then
  fails with `ERROR_NO_UNICODE_TRANSLATION` (1113). A size query fails
  the same way.
- **Short buffers.** A short buffer receives the units that fit before
  the call fails with `ERROR_INSUFFICIENT_BUFFER` (122).
- **Success** returns the unit count and leaves the last error alone.

**LCMapStringA, LCMapStringW and LCMapStringEx** map case with
`LCMAP_LOWERCASE` or `LCMAP_UPPERCASE`.

- **Case tables.** Windows leaves these characters alone: the sharp s,
  the dotless i, the long s, the micro sign, `İ` in lowercase and the
  Kelvin sign. Titlecase digraphs such as `ǅ` keep their case, and
  their capital and small forms map to each other. Outside the basic
  plane, only the Deseret letters (U+10400 to U+1044F) change case. A
  surrogate pair counts as one character, and a lone surrogate is left
  alone.
- **LCMapStringA** maps code page 1252 bytes with Windows' tables, such
  as `ÿ` (0xff) to `Ÿ` (0x9f) and `š` (0x9a) to `Š` (0x8a).
- **Parameter errors** (87) come first: a null source, a count of 0, a
  negative capacity or a positive capacity with a null destination. For
  `LCMapStringEx`, a nonzero sort handle is also one. The locale name is
  not checked for a case mapping, and the reserved pointer is ignored.
- **Flag errors** (1004) come next. These fail: a flag set of 0,
  `NORM_IGNORECASE` without `LCMAP_SORTKEY`, bit 31, and both case
  flags in `LCMapStringA`.
- **Sort tables.** Windows loads its sort tables once per process, and
  the load clears the last error. `lstrcmp` and `CompareString` load
  them too. A case mapping loads them in two cases:
  - its source holds a surrogate;
  - one of the case flags comes with an invalid companion, which loads
    the tables before the call fails with 1004.

  A flag set without a case flag fails before the load. So does
  `LCMapStringA` with both case flags. A short buffer fails after the
  load.
- **LCMapStringA** also clears the last error whenever it maps 129
  bytes or more, counting the terminator of a counted-to-nul source.
  Otherwise success leaves the last error alone.
- **Short buffers.** In `LCMapStringA`, a short buffer receives the
  bytes that fit before 122. The wide spellings write nothing. A
  terminator is copied only when the source was counted to its nul.
  Mapping a buffer in place works.

**GetStringTypeA** writes one word per source byte from the
`CT_CTYPE1`, `CT_CTYPE2` or `CT_CTYPE3` table of code page 1252
locales. A negative count includes the terminator.

- **Parameter errors** (87) come first: a null source, a count of 0 or
  a null output.
- **Flag errors.** A combined, zero or unknown information type fails
  with 1004.
- **Success** returns 1 and leaves the last error alone.

## Rust model

- `emumee-core/src/nls.rs` holds the measured tables. They come from
  `nls_tables.rs`, which the pilot probe `nls2.c` generated; the x86 and
  x64 libraries agree byte for byte. The file also holds the UTF-8
  decoder and the case mapping with the Deseret pairs.
- `winstrings.rs` routes `MultiByteToWideChar` (`to_wide`),
  `GetStringTypeA` (`string_type`) and the three `LCMapString`
  spellings (`map_string`) to them.
- **Sort tables.** `sort_tables_loaded` is the one per-process sort
  table state that `lstrcmp` already used.
- **Refusals.** `LCMapString` and `GetStringTypeA` stop the run with a
  diagnostic instead of guessing at these:
  - locales whose ANSI code page is not 1252;
  - `LCMapStringEx` version information;
  - other mappings, such as title case, sort keys, width, kana and
    linguistic casing;
  - input beyond 32767 units.

  `MultiByteToWideChar` keeps its earlier convention. It records a
  diagnostic and fails with 87 or 1004 for other code pages, for
  `MB_COMPOSITE` and `MB_USEGLYPHCHARS` on a single-byte code page, and
  for input beyond the bound.
- **Unit tests.** The M5 `BadType` fixture used to expect `CT_CTYPE2` to
  stop the run. `CT_CTYPE2` is now modeled, so the fixture asks for
  `CT_CTYPE1` in Russian (code page 1251) instead.

## Limitations

- The model doesn't set the sort-table state from a `CompareStringW`
  call with surrogates, which loads the tables on Windows.
- The host's own code pages (1250 and 852) are not modeled. The
  contained profile is a code page 1252 system.
