# SHLWAPI case-insensitive substring contracts

`StrStrIA` and `StrStrIW` find the first matching substring using the
guest's fixed code pages and case mappings that preserve the input
width. The probes check the returned address in the original buffer,
including an accented match and a UTF-16 match after a surrogate pair.
They also check that the buffers and last error are preserved. Empty
needles and missing matches return null in these controls.

The pinned callback computes a character index and adds it to the
guest address. That differs from a byte offset for UTF-16. It also
returns the starting address for an empty needle. The controls compare
with the installed Windows library for 13 ANSI and Unicode vectors,
and verify the same expectations in both guest architectures.
Microsoft documents the first matching address in
[`StrStrIW`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-strstriw).
