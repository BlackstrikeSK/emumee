# Frozen SHLWAPI path and string queries

These checks cover `PathFindExtension`, `PathFindFileName`,
`PathIsRelative`, `StrCmpI` and the case-sensitive `StrStr` in both
A and W spellings on x86 and x64. Each submitted call checks the result,
last error, completion and every byte of the caller's arena for successful
calls. The comparison replays the pinned frozen callback and string reader.

- `PathFindExtension` returns the address of the extension in the last
  component or the terminating NUL. `PathFindFileName` points to the leaf
  of a bare name, drive-prefixed name or path. Both accept slash and backslash
  delimiters and compute offsets from the buffer's code units. The frozen
  routines only scan backslashes, return Python offsets in both encodings,
  and return the terminator for a bare file name.
- `PathIsRelative` recognizes root and drive prefixes. The frozen callback
  checks for two dots anywhere. An absolute path with a parent component and
  a relative bare file name distinguish the implementations.
- `StrCmpI` returns the sign of the comparison after case conversion.
  The narrow model decodes Windows-1252 and the wide model decodes UTF-16.
  Success clears last error and inaccessible input returns zero with 87.
  The frozen callback returns one for every pair that differs.
- `StrStr` searches exact bytes or UTF-16 units and returns the address of
  the first match. The empty needle matches at the beginning. Unreadable input
  returns zero with 87. The frozen callback uses decoded character offsets.

The checks include empty strings, case differences, accented bytes, a UTF-16
surrogate pair, and an unreadable input for every spelling. Invalid path
buffers stop with an explicit modeled error. The accepted changes are recorded
under [behavior-decisions.json](behavior-decisions.json).
