# Command-line splitting contracts

The x86 and x64 guests submit shell32 `CommandLineToArgvW` and
`CommandLineToArgvA` by name.

The installed x86 and x64 shell32 were measured with one compiled probe.
Every control vector gives the same result on both architectures.
Differential fuzzing compared the rules below with both libraries:
300,000 random lines over quotes, backslashes, blanks, control
characters and non-ASCII units, plus 200,000 more through ctypes on
x64. It found no difference.

`CommandLineToArgvW(CmdLine, NumArgs)`:

- A null `NumArgs` answers NULL with `ERROR_INVALID_PARAMETER`, before
  the line is read, so a null line does not fault then. Otherwise a
  null line faults on its first character.
- An empty line answers one argument: the full image path that
  `GetModuleFileNameW(NULL)` reports.
- `argv[0]` takes no escapes. A leading quote runs to the next quote,
  and the character after that quote starts the next argument.
  Otherwise `argv[0]` runs to the first unit at or below a space, and
  that one unit is consumed whatever it is. A line that starts with a
  blank therefore has an empty `argv[0]`.
- Only space and tab separate the later arguments; other control
  characters, U+00A0 and U+3000 are ordinary characters. Trailing
  blanks add no argument.
- In later arguments, `2n` backslashes before a quote become `n`
  backslashes and toggle quoting. `2n+1` backslashes become `n`
  backslashes and a literal quote. Other backslashes are literal.
  Within a run of quotes, every third quote counts as a literal quote,
  and a count of two returns to unquoted text. So `"a""b"` and
  `"a"""b"` are both `a"b`, and `""""""` is `""`.
- Success stores the count, sets the last error to 0 and answers one
  `LocalAlloc` block. The block holds `argc + 1` pointers, the last of
  which is NULL, then the NUL-terminated arguments in order. `LocalSize`
  is exactly that size, and `LocalFree` releases it.

shell32 exports no `CommandLineToArgvA`; the export tables of both
installed copies list only the wide form. A guest that imports it would
not load on Windows. The model keeps the speakeasy registration and
applies the wide rules to ANSI bytes. It uses the same block layout,
errors and last-error behavior, and reports the image path in the ANSI
code page for an empty line.

The guests check every returned pointer against the block's own
address, the NULL terminator, the packed strings, `LocalSize`,
`LocalFree`, the stored count and the last error. The empty-line
controls compare `argv[0]` with the guest's own `GetModuleFileName`
answer.

The pinned speakeasy callback differs on every contract. It splits
with POSIX `shlex`, so it removes quotes and backslashes by shell rules,
and it raises on an unbalanced quote. It answers no arguments for an
empty line instead of the image path, and it ignores a null count
pointer. It never touches the last error, and its ANSI form decodes
UTF-8. All 4 contracts are accepted intentional changes.

See Microsoft's
[`CommandLineToArgvW`](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-commandlinetoargvw)
contract.
