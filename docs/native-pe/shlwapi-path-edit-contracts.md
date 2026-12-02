# SHLWAPI bounded path edits

The contract covers the ANSI and Unicode forms of three SHLWAPI
path edits for both guest architectures. The fixtures check the full
buffer, return value and last error.

- `PathAddBackslash` returns the terminator address, keeps an empty
  string empty, and refuses an append that would exceed MAX_PATH.
- `PathRemoveFileSpec` removes the final component of the path,
  preserving a drive prefix or leading backslash root. Only backslashes
  divide components for this operation. Forward slashes are ordinary
  characters.
- `PathRenameExtension` finds the extension after the last backslash or
  space. The replacement can be empty, can omit a leading dot, and must
  fit with its terminator in MAX_PATH.

The pinned callbacks differ in at least one control for each contract.
The checked model follows the documented
[`PathAddBackslash`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-pathaddbackslashw),
[`PathRemoveFileSpec`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-pathremovefilespecw)
and [`PathRenameExtension`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-pathrenameextensionw)
behavior and the 42 captured native Windows vectors. The submitted
bundle verifies those vectors independently on both guest
architectures.
