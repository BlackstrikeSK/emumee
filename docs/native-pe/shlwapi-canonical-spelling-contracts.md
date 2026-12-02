# Frozen SHLWAPI PathCanonicalize spelling

The frozen inventory has an exact unsuffixed `shlwapi.PathCanonicalize`
registration. Its callback reads a UTF-16 string and copies it with its
terminator to the destination. The x86 and x64 probes check the return,
the complete source and destination buffers, preserved last error,
empty input, same-address operation and unchanged navigation segments.

The A and W spellings are outside this proof. The SDK's
[`PathCanonicalizeW`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-pathcanonicalizew)
operation has different path normalization semantics.
