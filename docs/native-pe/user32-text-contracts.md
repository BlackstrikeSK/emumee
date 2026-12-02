# User32 case, cursor and OEM text contracts

The bounded contract covers twelve User32 names in both x86 and x64.
Each name has an ordinary and a boundary control. The contained guest
checks the import identity, return, last error and relevant memory bytes.
The qualifier independently checks the exact effective frozen callbacks,
including the explicit `CharPrevW` registration.

- `CharUpperA`, `CharLowerA` and `CharLowerW` map the scalar form or a
  terminated buffer in place. Mapping preserves one byte or one UTF-16
  unit at a time and leaves expanding case mappings unchanged.
- `CharLowerBuffA/W` and `CharUpperBuffA/W` update exactly the requested
  count, including embedded nulls. A zero count leaves the buffer
  untouched. An over-bound or inaccessible request returns zero.
- `CharNextA/W` advances by one byte or one UTF-16 unit. It stays at a
  null, terminator or inaccessible address. `CharPrevA/W` clamps to
  the start and handles a partial unit without stepping below it.
- `OemToCharA` decodes CP437 and encodes CP1252, using `?` for
  unrepresentable characters. It supports the same input and output
  address and returns failure for inaccessible buffers.

The frozen callbacks differ on at least one control for each identity.
The seal records their observed returns, bytes and exceptions beside the
bounded expectations. These rows use the intentional-change category.
`CharUpperW` retains its existing independent proof.
