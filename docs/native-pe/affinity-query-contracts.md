# Kernel32 process affinity query

The contained x86 and x64 tests configure guests with 2, 34, and 64
logical processors. The model writes two caller-width masks for the
single modeled processor group. In this profile both masks include
all visible processors. The 32-bit mask exposes up to 32 processors.

The guest queries the current process with its pseudohandle and with
handles opened with either of the documented query rights. The checks
verify return values, both complete buffers, their guard bytes and the
last-error sentinel. Unknown handles and handles without query rights
return error 6. The model refuses a null output with error 87 before
writing either output.

The frozen callback writes the constant mask 1 to each supplied
pointer and ignores the handle. The submitted model derives the mask
from its configured CPU and checks the handle and both output buffers.

[Microsoft's GetProcessAffinityMask documentation](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getprocessaffinitymask)
