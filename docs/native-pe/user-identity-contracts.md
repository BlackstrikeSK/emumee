# Frozen pointer and guest identity contracts

The contained controls use the frozen kernel32 and ntdll callbacks as the
behavioral reference. They check the actual result register on both
architectures, preserve the caller's last error for pure queries, and compare
the entire caller-owned memory arena.

The four encode and decode names implement the frozen synthetic plus-one and
minus-one transformations. The controls cover zero, valid and unmapped pointer
bits, the sign boundary, and the maximum pointer. The guest observes the result
at its own pointer width. These simulated transforms have no cryptographic
meaning.

`GetCurrentProcess` returns the all-ones pseudohandle at the guest width.
`GetCurrentProcessId` and `GetCurrentThreadId` return the active logical
identities. The PID reference uses the effective extension hook in
`src/emumee/native.py`. The paired bootstrap and M4 controls cover the root, an ordinary
worker thread and the primary thread of an isolated child.

A second `GetLastError` read retains the value in Rust. The frozen callback
clears the value after reading it. The thread-switch controls check independent
logical thread error state. The change is qualified under
[behavior-decisions.json](behavior-decisions.json).
