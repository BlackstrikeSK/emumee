# SHLWAPI frozen path join

The frozen `PathAppendA` and `PathAppendW` callbacks normalize separators
and join two Windows path strings. The contained probes check drive
changes, rooted children, UNC shares, forward slashes, navigation
components and empty input on both guest architectures.

The model reads both guest strings before writing the bounded result.
A null child returns failure and leaves the destination unchanged.
The pinned callback attempts to read that argument and fails. The
valid-input controls check every output byte, the return and last
error. This contract follows the frozen Windows join, whose handling
of rooted children and navigation differs from
[`PathAppendW`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-pathappendw).
