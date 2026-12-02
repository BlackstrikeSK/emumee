# Windows console mode and output

The x86 and x64 controls verify the frozen bindings for console modes,
input and output code pages, screen-buffer information and console
writes. They cover Kernel32 and the two console API sets, plus both
KernelBase write bindings.

The tested console starts in CP437 with separate input and output modes.
Mode changes through one DLL are visible through another. An input
mode that requests echo without line input is rejected without changing
the mode. The modeled screen reports a fixed 80×25 geometry and the
controls verify its 22-byte layout, output guards and invalid handles.

Writes keep stdout and stderr separate. The controls verify CP437 output,
UTF-16 code-unit counts, a supplementary Unicode character, and the
exact raw bytes and hashes in the submitted receipt. Invalid handles,
reserved arguments, inaccessible pointers and oversized writes leave
the captured streams unchanged. The model captures guest output in
structured evidence and uses fixed screen geometry.

[Microsoft's console-mode documentation](https://learn.microsoft.com/en-us/windows/console/getconsolemode)
[Microsoft's screen-buffer documentation](https://learn.microsoft.com/en-us/windows/console/getconsolescreenbufferinfo)
[Microsoft's console-write documentation](https://learn.microsoft.com/en-us/windows/console/writeconsole)
