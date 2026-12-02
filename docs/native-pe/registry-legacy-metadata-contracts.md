# Exact unsuffixed registry metadata

The x86 and x64 guest controls submit the exact `advapi32.RegEnumKey`
and `advapi32.RegQueryInfoKey` imports. The enumeration control checks
the four-argument ABI, by-value ANSI buffer capacity, child name and
terminator, exhausted index and invalid outputs. The information
control checks requested counts and maximum lengths, optional outputs,
reserved input, invalid handles and refusal of partial output writes.

The pinned enumeration callback passes its arguments to `RegEnumKeyEx`.
That callback receives a string from the frozen registry manager and
tries to call `get_path` on it. The probe records that exception and
the unchanged buffer. The pinned information callback returns success
without writing requested counts. The Rust guest returns bounded
metadata for both exact spellings.
