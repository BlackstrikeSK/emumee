# Frozen registry key contracts

The frozen dispatch installs the key lifecycle callbacks from
`src/emumee/virtualregistry.py` in ADVAPI32 and the
`api-ms-win-core-registry-l1-1-0` API set. The qualifier uses the pinned
bridge and registry manager on bounded synthetic state, then runs
each binding through the released, contained x86 and x64 worker.

The covered exports are `RegCreateKeyA/W`, `RegCreateKeyExA/W`,
`RegOpenKeyA/W`, `RegOpenKeyExA/W`, `RegDeleteKeyA/W` and
`RegCloseKey`. The guest checks the status and unchanged last error,
the full predefined HKEY cell, ANSI and wide paths, case-insensitive
lookup, distinct issued handles, disposition writes and closure.
Negative controls include unknown and closed handles, missing subkeys,
nonempty and deleted keys, unwritable outputs and unsupported options.

The registry store belongs to one emulated run. A suspended child can
read a value the parent writes after creating it. The parent can read
the child's write after the child exits. Closing a parent's HKEY in
the child returns `ERROR_INVALID_HANDLE`; issued handles retire with
their owning guest process. Guest address spaces remain independent.
The fixture tests both architectures with the publicly submitted PE
worker and a staged, harmless child image.

The existing Rust behavior policy retains output transactions,
per-handle access enforcement and deleted-key invalidation. The
frozen callbacks can insert a key before discovering an unwritable
output, and `RegCreateKeyEx` can publish a handle before writing a
denied disposition. The Rust control expects the key to remain absent
and the handle output unchanged. A read-only HKEY rejects mutation.
After deletion, a previously issued handle rejects access with
`ERROR_KEY_DELETED` and can still be closed. Unsupported creation
and open options produce a terminal diagnostic with no guest return.

The qualifying results cover 44 x86/x64 binding rows. Value
read/write, enumeration, service control and native `Nt`/`Zw`
registry APIs have separate rows and are outside this receipt.
