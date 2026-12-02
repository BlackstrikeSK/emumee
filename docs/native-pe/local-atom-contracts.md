# Local atom contracts

The x86 and x64 guests submit kernel32 `AddAtomA`, `AddAtomW`,
`FindAtomA`, `FindAtomW`, `GetAtomNameA`, `GetAtomNameW` and
`DeleteAtom` by name. Each sample runs a script against a fresh local
atom table. It checks every result and last error, and every buffer the
call writes.

Each script was run in a new process against the installed x86 and x64
kernel32. Both architectures gave the same results.

- No call clears or sets the last error on success.
- An argument below 0x10000 is an integer atom (`MAKEINTATOM`). Zero
  answers 0 and keeps the last error. A value from 1 to 0xBFFF is its
  own atom. A larger value fails with `ERROR_INVALID_PARAMETER`.
- A name of `#` followed only by decimal digits is an integer atom. The
  value wraps at 32 bits, so `#4294967301` is 5 and leading zeros are
  allowed beyond 255 characters. A value of 0, or of 0xC000 or more,
  fails with `ERROR_INVALID_PARAMETER`. Any other character, such as a
  sign, a space or `x`, makes the name a string atom.
- An empty name fails with `ERROR_INVALID_NAME`. A string name longer
  than 255 characters fails with `ERROR_INVALID_PARAMETER` in `AddAtom`,
  and with `ERROR_FILE_NOT_FOUND` in `FindAtom`.
- String atoms are numbered from 0xC000 in a table of 0x4000 slots;
  a full table fails with `ERROR_NOT_ENOUGH_MEMORY`. Adding an existing
  name adds a reference. A freed slot is reused last in, first out.
  Names compare without regard to ASCII case only: `Äb` and `äB` are
  different atoms. A missing name fails with `ERROR_FILE_NOT_FOUND`.
- `DeleteAtom` returns 0. It ignores an integer atom, removes one
  reference from a string atom, and frees the slot at zero. An unknown
  string atom sets `ERROR_INVALID_HANDLE`.
- `GetAtomName` checks a zero size first (`ERROR_MORE_DATA`), then a
  zero atom (`ERROR_INVALID_PARAMETER`), then an unknown string atom
  (`ERROR_INVALID_HANDLE`). An integer atom is named `#` and its decimal
  value. `GetAtomNameW` with a null buffer and a positive size returns
  that size and writes nothing. A size of 1 then fails with
  `ERROR_INSUFFICIENT_BUFFER`. Otherwise the name is truncated to the
  size less one, then terminated, and the call returns the characters
  copied. A negative size copies the whole name. A null buffer faults
  in `GetAtomNameA`, and in `GetAtomNameW` with a negative size.

On x64, only the low 16 bits of an atom and the low 32 bits of a size
are significant; the controls set the upper register bits.

The pinned speakeasy callbacks differ on every contract. They parse any
text after `#` as an integer and raise on non-digits. They have no
length or range limits, never reuse a number, and fold case for every
character. Their `DeleteAtom` returns the atom on failure. Their
`GetAtomName` reports unknown atoms as `ERROR_FILE_NOT_FOUND`, and it
always writes. All 14 contracts are accepted intentional changes.

See Microsoft's [`AddAtomW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-addatomw),
[`FindAtomW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-findatomw),
[`GetAtomNameW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getatomnamew)
and [`DeleteAtom`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-deleteatom)
contracts.
