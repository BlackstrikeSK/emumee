# lstrcmp contracts

The x86 and x64 guests submit these KERNEL32 exports by name:
`lstrcmpA`, `lstrcmpW`, `lstrcmpiA` and `lstrcmpiW`.

Each guest compares 32 pairs of strings. Before each call it sets the
last error to a poison value. After each call it checks the result and
then the last error. A failed check returns its check number (2 and up)
from the entry point. A guest that passes every check returns 1.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0 and a 1 MB stack
and heap reserve. The twins run on the installed x86 and x64 kernel32
and exit with 1. Every qualification run and seal runs all twins again.

The pilot's MSVC probes `ls.c` and `order.c` measured the rules below
on both architectures. `order.c` sorts every ASCII character with
`lstrcmpA` and compares pairs that separate the sort levels.

The strings use only ASCII and avoid letter sequences whose order
depends on the locale, such as the Slovak "ch". The results therefore
hold for any user locale.

The frozen Python runtime fails every guest, so all four exports are
accepted intentional changes.

## Rules

**Word sort.** `lstrcmp` compares like `CompareString` with the user
locale and no `SORT_STRINGSORT`. The levels apply in this order:

1. **Primary weights.** Characters order as follows:
   - blanks (space, then tab to carriage return);
   - punctuation: `! " # $ % & ( ) * , . / : ; ? @ [ \ ] ^ _` and the
     backquote, then `{ | } ~`;
   - `+ < = >`;
   - digits;
   - letters, regardless of case.

   A string that is a prefix of the other comes first.
2. **Case.** Compared left to right, lowercase before uppercase.
   `lstrcmpi` skips this level.
3. **Special weights.** The control characters, then the apostrophe,
   then the hyphen. These characters have no primary weight, so "coop"
   and "co-op" are equal until this level. A string with more special
   characters orders later. Where both strings have one, an earlier
   position orders later, so "-a" > "a-".

**Results** are -1, 0 or 1.

**Null strings.** A null string orders before every other string, and
two nulls are equal. Each comparison with a null sets
`ERROR_INVALID_PARAMETER` (87).

**Last error.** Other comparisons leave the last error alone. The
exception is the first comparison in a process, which can clear the
last error while Windows loads its sort tables. The guests don't check
the last error of their first call.

## Rust model

`winstrings.rs` compares ASCII strings with the measured word-sort
tables and levels. Strings outside ASCII keep the previous code-unit
comparison. Null strings are handled as above, and success no longer
clears the last error.
