# Secure strings and scalar CRT contracts

The contained x86 and x64 `msvcrt` controls exercise cdecl argument and
return transport, guest output bytes, and preservation of Win32 last error.
The proof executes the corresponding pinned Speakeasy and Emumee callbacks
in a bounded synthetic guest memory model and records their observations.

`strncpy_s` checks the declared writable capacity, reads only the required
prefix, and resolves `_TRUNCATE` using the architecture's `size_t` width.
Denied reads and writes return `EINVAL` with an unsupported-string
diagnostic before publishing any output. `isdigit` tests the full 32-bit
integer and `towupper` maps a representable UTF-16 unit. These three models
agree with the frozen observations on the selected controls.

`strncat_s` requires a terminator in the declared destination capacity.
It validates the source prefix before writing a terminated suffix, reports
`ERANGE` and clears the first destination byte when a counted append cannot
fit, and returns `STRUNCATE` when `_TRUNCATE` shortens the source. The
frozen implementation used raw counted copies and an unchecked suffix.

The folded comparison spellings return the signed first differing unit
and respect the counted prefix. The in-place forms preserve encoded byte
or code-unit width and explicitly stop on inaccessible memory. The byte
forms use CP1252 for single-byte mappings, leaving undefined bytes and
unrepresentable expansions in place. The narrow scalar `tolower` and
`toupper` preserve the full integer for non-ASCII inputs, including EOF.

`atoi` reads the signed decimal prefix and clamps the result to 32 bits.
`_itoa`, `_ltoa` and `_itow` produce a terminated string in the requested
radix and return the destination pointer. `_ultow` matches the frozen
unsigned output and invalid-radix return. Its invalid-radix path omits
the extra unsupported-string diagnostic.

## Counted character conversion

The fixtures exercise the invariant ASCII profile. `wcstombs` reports
the required byte count for a size query and writes a terminator only
when it fits in the declared output. `mbstowcs_s` respects the counted
prefix, returns the converted size in architecture-sized `size_t`
storage, and includes the terminator in that count. Both of its output
ranges are checked before writing. The controls exercise zero capacity,
exact capacity, truncation, inaccessible output, overlapping outputs,
and refusal of non-ASCII conversion in this profile.

See the Microsoft CRT references for [wcstombs](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/wcstombs-wcstombs-l?view=msvc-170)
and [mbstowcs_s](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/mbstowcs-s-mbstowcs-s-l?view=msvc-170).
