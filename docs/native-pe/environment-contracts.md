# Guest environment contracts

The contained CLI receives a synthetic environment through
`--inputs` and binds the requested overrides to the exact submitted
execution. The tests confirm that reads and mutations affect the
current guest process. They check case-insensitive lookup, counted
CP437 and UTF-16 output, missing names and inaccessible input or output.

The setter deletes an existing variable when its value pointer is NULL.
On this Windows host, a process-local test with an isolated variable
confirmed that deleting an already-absent name succeeds and preserves the
last error. The guest keeps that behavior and updates its process
parameters when the environment actually changes. The frozen callback
ignored deletion and did not validate malformed input. See
[SetEnvironmentVariableW](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-setenvironmentvariablew).

Expansion replaces all recognized references once, preserves unknown
references and returns the full required size including NUL. A short
destination stays untouched. The legacy callback ignored the supplied
capacity and handled each name at most once. The fixture checks
repeated names and confirms that replacement text remains literal.

A and W environment blocks are independent read-only snapshots. Tests
check the configured string bytes, page protection and the allocation
and release events. An incompatible-width free leaves the snapshot
live. A repeated free or null pointer returns error 87. The frozen
wildcard free hook also handled the unsuffixed import as narrow. That
spelling uses the same matching release authority in Rust. See
[Win32 environment blocks](https://learn.microsoft.com/en-us/windows/desktop/procthread/environment-variables).
