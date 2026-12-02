# SHLWAPI path mutation ABI

Both widths of `PathRemoveExtension` and `PathStripPath` use the
documented void signatures. The guest checks the input buffer after
the call, including bytes after the new terminator, and verifies that
the Rust dispatch preserves the caller accumulator and last error.
The controls cover a transformed path, a path requiring no edit, and
an empty input or result. Both x86 and x64 are covered.

The pinned callbacks produce the same bytes for these controls.
`PathRemoveExtension` additionally returns the input pointer in the
frozen callback, which the Rust model intentionally omits.
`PathStripPath` has no return value in either implementation.

Microsoft documents these ABIs for
[`PathRemoveExtensionA`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-pathremoveextensiona),
[`PathRemoveExtensionW`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-pathremoveextensionw),
[`PathStripPathA`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-pathstrippatha),
and [`PathStripPathW`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-pathstrippathw).
