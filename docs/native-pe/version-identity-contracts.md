# Native version identity contracts

A primary EXE or DLL supplies its own compatibility manifest through
the embedded PE resource directory. The Rust worker reads the
file-backed manifest under fixed resource and XML limits. It accepts
UTF-8 and UTF-16 manifests and ignores declarations that contain a
DTD or entity declaration. Missing, invalid or unsupported
compatibility resources select the unmanifested view.

The frozen CPU callback selects Windows 6.2 build 9200 for an
unmanifested executable, Windows 6.3 build 9600 for the Windows 8.1
identifier, and Windows 10.0 with the configured build for the
Windows 10 identifier. When both identifiers are present, Windows 10
takes precedence. The contained process controls give the parent and
child different manifests and verify the parent's original view after
the child exits.

The Win32 queries and predicates covered here are `GetVersion`,
`GetVersionExA/W` and `VerifyVersionInfoA/W`. The native queries
`RtlGetVersion`, `RtlGetNtVersionNumbers` and
`RtlVerifyVersionInfo` read the configured native persona. The
guest controls check both structure sizes, independent comparison
operators for each selected field, the ordered major/minor/service
pack comparison, invalid pointers and sizes, and the thread's last
error or returned NTSTATUS.

The Rust dispatch honors the declared void ABI for
`RtlGetNtVersionNumbers`. It writes each present DWORD, sets the
reported build's high nibble, and preserves the caller accumulator.
The frozen override explicitly returns zero after its writes. This
receipt records accumulator preservation as an accepted change.

The independent qualifier covers 16 x86/x64 binding rows, 80 ordinary
controls and four distinct parent/child controls. The unsuffixed
`GetVersionEx` and `VerifyVersionInfo` bindings have separate
frozen registration paths and remain open.
