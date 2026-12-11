# Buffer printf contracts

The x86 and x64 guests submit these buffer formatters by name:

- msvcrt: `sprintf`, `_snprintf`, `_vsnprintf`, `_snwprintf`,
  `_vsnwprintf`, `swprintf_s` and `_snwprintf_s`;
- user32: `wsprintfA`, `wsprintfW`, `wvsprintfA` and `wvsprintfW`;
- shlwapi: `wnsprintfA`, `wnsprintfW` and `wvnsprintfA`;
- ucrtbase and `api-ms-win-crt-private-l1-1-0`:
  `__stdio_common_vswprintf` and `_o___stdio_common_vswprintf`.

Each guest runs one script of calls. Before each call it sets the last
error to a poison value. After each call it checks:

- the result;
- the last error, which no formatter touches;
- the output region, byte by byte. The image fills the region with `Q`
  beforehand, and the check runs two units past the last byte the call
  should write, so stray writes fail too.

A failed check returns its check number (2 and up) from the entry point.
A guest that passes every check returns 1.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0 and a 1 MB stack
and heap reserve. The twins run on the installed x86 and x64 libraries
and exit with 1. Every qualification run and seal runs all twins again.

The twin enters through a stub that calls the guest entry and passes its
result to `ExitProcess`. A process whose main thread only returns exits
with the code of its last thread. Loading msvcrt, ucrtbase, user32 or
shlwapi starts loader worker threads, which sometimes outlive the main
thread and end the process with code 0. The contained sample is the same
image with the original entry point.

The pilot's MSVC probes `fmt.c` and `bound.c` measured the rules below
on both architectures. The guests avoid these calls:

- **Floating-point conversions.** msvcrt and ucrt format them, but the
  model doesn't, so it stops the run with a diagnostic.
- **`%n` in ucrt.** It ends the process.
- **Non-ASCII text across widths.** Converting it depends on the code
  page.

The frozen Python runtime fails every guest, so all sixteen exports are
accepted intentional changes.

## Grammar

**msvcrt** (`sprintf`, `_snprintf`, `_vsnprintf`, `_snwprintf`,
`_vsnwprintf`):

- Flags: `-`, `+`, space, `#` and `0`. `*` widths and precisions read an
  argument. A negative width left-justifies, and a negative precision
  counts as none.
- A precision of 0 prints nothing for the value 0. A precision turns off
  `0` padding. `#x` adds `0x` only to nonzero values. `#o` adds a
  leading zero.
- The `0` flag also pads strings and characters with zeros.
- Lengths:
  - `h` and `hh` truncate to 16 bits;
  - `l` and `I32` mean 32 bits;
  - `ll` and `I64` mean 64 bits;
  - `I`, `z` and `t` mean pointer size.
- `%p` prints the pointer in uppercase hex, zero-padded to 8 or 16
  digits.
- `%s` and `%c` read the call's own width. `%S` and `%C` read the other
  width, as do `l`/`w` (wide) and `h` (narrow).
- A null string prints `(null)`, cut by the precision.
- An unknown conversion such as `%q` is copied and reads no argument.
  `%5%` prints `%`, and a lone `%` at the end prints nothing.
- `%n` stops the call: it writes what was formatted, adds a terminator
  and returns -1.

**Secure msvcrt** (`swprintf_s`, `_snwprintf_s`) uses the same grammar,
but refuses unknown conversions, a decorated `%%` such as `%5%`, a
trailing `%` and `%n`. A refusal clears the first unit and returns -1.

**shlwapi** (`wnsprintf*`) renders like msvcrt, except that `%n` and
the floating-point conversions are unknown conversions.

**user32** (`wsprintf*`, `wvsprintf*`):

- Flags: `-`, `#` and `0` only. `+`, space and `*` end the
  specification and are copied, so `%+d` prints `+d`.
- No octal: `%o` prints `o`.
- `#x` adds `0x` even to zero, outside the width: `%#5x` of 0 prints
  four spaces and `0x0`.
- A precision of 0 still prints the digit 0.
- `h` truncates only `%d` and `%i`.
- `ll`, `hh` and `z` are not lengths, so `%lld` prints `ld`.
- A null string prints nothing.
- Output stops at 1024 characters.

**ucrt** (`__stdio_common_vswprintf`, with the locale argument 0):

- The msvcrt grammar.
- `%s` and `%c` read narrow text and `%S` and `%C` wide text, unless
  option 4 (legacy wide specifiers) restores the msvcrt meaning.

## Bounds

With `n` the formatted length:

| Formatter | `n` fits | `n` equals the count | `n` exceeds the count |
| --- | --- | --- | --- |
| `sprintf`, `wsprintf` | terminated, `n` | — | — |
| `_snprintf` family | terminated, `n` | no terminator, `n` | count units, no terminator, -1 |
| `wnsprintf` | terminated, `n` | count-1 units and terminator, -1 | count-1 units and terminator, -1 |
| ucrt, options 0 or 4 | terminated, `n` | count-1 units and terminator, -2 | count-1 units and terminator, -2 |
| ucrt, option 1 | terminated, `n` | no terminator, `n` | count units, -1 |
| ucrt, option 2 | terminated, `n` | count-1 units and terminator, `n` | count-1 units and terminator, `n` |

A count of 0 writes nothing:

- the `_snprintf` family, `wnsprintf` and ucrt options 0, 1 and 4
  return -1;
- ucrt option 2 returns `n`.

A negative `wnsprintf` count writes one terminator and returns -1.

**`swprintf_s` and `_snwprintf_s`** always terminate the last unit of
the buffer. `_snwprintf_s` works as follows:

- With a count below the size, it formats into count + 1 units. If the
  text is longer, it writes count units and a terminator and returns -1.
- With `_TRUNCATE`, it does the same in the whole buffer.
- Otherwise, as in `swprintf_s`, overflow writes size - 1 units, clears
  the first unit and returns -1.

## Rust model

- `emumee-core/src/printf.rs` implements the four dialects and plans
  each bounded write.
- `crt_format.rs` routes the user-mode msvcrt, ucrtbase, user32 and
  shlwapi formatters to it. The kernel formatters keep their own
  profile.
- `wvsprintf` and `wvnsprintf` are WINAPI (stdcall). The other
  formatters are cdecl.
- The older unit fixtures in `crt_format_tests.rs` now follow the
  installed Windows too. A probe against msvcrt `_vsnwprintf` showed
  that an isolated surrogate in the format or a `%c` argument is copied
  as one unit and returns 1, so neither is refused. `%n` stops the call,
  so the refusal fixture uses `%f`, which the model still refuses.
