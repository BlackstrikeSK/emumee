# Kernel32 system information

The x86 and x64 submissions verify every field written by
`GetSystemInfo` and `GetNativeSystemInfo`, the bytes after the structure,
and the last-error value across both void calls. An x86 caller receives
the x86 structure layout even when requesting the native x64 architecture.

For configured guests, the visible processor count and affinity mask
use the same caller-width limit. The controls exercise 12, 32, 34, and
64 logical processors and a selected processor signature. They bind the
configuration to the worker request and inspect the output in the guest.

The frozen CPU override uses the same width limit. For AMD64 results the
Rust model reports the AMD64 processor type (8664), where the frozen
override uses the Pentium type (586) for every architecture. The original
Rust model could report a count greater than the number of bits in its
x86 affinity mask. Four prior-model controls reproduce that discrepancy.

See Microsoft's [SYSTEM_INFO description](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/ns-sysinfoapi-system_info)
and [GetNativeSystemInfo contract](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getnativesysteminfo).
