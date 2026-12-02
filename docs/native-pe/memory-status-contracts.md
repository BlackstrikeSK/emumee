# Kernel32 memory-status queries

The controls verify `GlobalMemoryStatus` and `GlobalMemoryStatusEx`
against the frozen machine-persona formulas. The model derives physical
memory from the configured guest, preserves the frozen page-file and
virtual-memory estimates, and rounds the load percentage to the nearest
integer with ties to even. The legacy x86 structure saturates its
32-bit quantities. The extended structure uses 64-bit quantities and
a zero reserved field on both architectures.

The extended call requires a length of 64. Null pointers and incorrect
lengths return error 87. Inaccessible guest storage returns error 998.
The checks inspect all output bytes, guard bytes, last error, and the
legacy call's void return.

The installed-memory query writes the configured physical memory in
KiB as a 64-bit value and rejects a null destination. This replaces
the frozen callback's constant 2 GiB with the guest's configured total.
The model represents installed and OS-usable physical memory with one
configured value.

[Microsoft's extended memory-status contract](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-globalmemorystatusex)
[Microsoft's installed-memory contract](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getphysicallyinstalledsystemmemory)
