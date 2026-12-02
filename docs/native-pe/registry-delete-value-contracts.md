# Registry value deletion contracts

The x86 and x64 guest programs exercise `RegDeleteValueA` and
`RegDeleteValueW`. They seed a named value and a separate unnamed
value, then check case-insensitive lookup, invalid handles, a handle
with query access only, missing values, deletion and repeated deletion.
The programs query the key between mutations to confirm that failed
operations leave the values intact.

The frozen callback ignores the query-only right for deletion and fails
to find the empty name created by the frozen setter. The Rust guest
registry requires write access and resolves a null name to the unnamed
value. These four bindings are intentional changes with no host
registry access.
