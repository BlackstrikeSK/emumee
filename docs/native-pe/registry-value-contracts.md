# Frozen registry value contracts

These controls cover `RegSetValueExA/W`, `RegQueryValueExA/W`,
`RegGetValueA/W` and `RegEnumValueA/W` in ADVAPI32 and the registry
API set. They run as contained synthetic x86 and x64 guests through
the public interface. The reference evaluates the pinned bridge,
baseline setter and registry manager on decisive bounded inputs.

The writer stores binary data under a mixed-case accented name. The
guest reads it through a different spelling. The public result
includes the exact captured bytes and their registry attribution.
Access, type and size checks happen before guest payload reads,
without cloning the key store. The API set uses the same owned
writer. The frozen hook lacks the original setter that its success
branch calls for that module.

The raw query retains unterminated text as written and converts the
data to the requested A/W encoding when needed. `RegGetValue` also
expands the guest's environment variables, writes terminated strings,
and reports the greater of the original and expanded byte counts.
A separate call exercises `RRF_NOEXPAND`. Enumeration reports value
names in character units and data in bytes. Tests cover damaged
output pointers, undersized buffers, invalid and retired handles,
unsupported flags, and end of enumeration.

The existing Rust behavior policy retains full output validation
before writes. If a guest buffer is unwritable, the query or
enumerator returns `ERROR_NOACCESS` with its valid outputs intact.
The frozen bridge can publish its type or size before encountering
the denied buffer. Unsupported filters and value types produce a
terminal diagnostic and no guest return.

The independent qualifier covers 32 registry value binding rows.
