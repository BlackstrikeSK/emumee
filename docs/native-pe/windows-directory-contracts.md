# Kernel32 Windows and system directory queries

The x86 and x64 controls verify the ANSI and Unicode forms of
`GetWindowsDirectory` and `GetSystemDirectory`. They also verify the
frozen inventory's exact `GetWindowsDirectory` spelling, which the
submitted model exposes as ANSI. The frozen denominator counts that exact spelling and the two SystemDirectory forms on each architecture. Explicit WindowsDirectory A/W calls provide additional controls.

An insufficient capacity returns the required length including the null
terminator and leaves the buffer untouched. A sufficient capacity writes
the path and terminator and returns the length excluding the terminator.
Both cases preserve the caller's last error. The controls verify the
entire guarded buffer for zero capacity, one unit short, an exact fit,
and spare capacity. The model uses errors 87 and 998 for null and
inaccessible output buffers when a write would be required.

The frozen callbacks return a length that includes the terminator on
success, clear last error, and return zero with error 122 when the buffer
is too short. The explicit ANSI and Unicode model spellings follow the
Win32 size contract. The legacy unsuffixed spelling uses the same
modeled ANSI size contract.

[Microsoft's GetWindowsDirectoryW documentation](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectoryw)
[Microsoft's GetSystemDirectoryW documentation](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemdirectoryw)
