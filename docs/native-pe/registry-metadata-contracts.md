# Frozen registry key metadata contracts

These controls cover `RegEnumKeyExA/W` and `RegQueryInfoKeyA/W` in
ADVAPI32 and the registry API set. Both x86 and x64 guests verify a
key with two direct subkeys and a nested descendant. Enumeration
preserves insertion order, writes the name using the requested
encoding and reports its length in character units. The guest
checks the empty class result, subkey and value counts, maximum name
lengths, and maximum data size. A file artifact contains the
timestamp written by the guest and the verifier matches it to the
run's initial registry clock value.

The optional timestamp requires the same access as subkey
enumeration. The compatibility hook also publishes zero for the
modeled security descriptor size when the caller requests that
field. Contained controls exercise both optional outputs on both
architectures. They also verify that short and denied buffers are
handled without committing unrelated writes.

The independent qualifier covers 16 registry metadata binding rows.
The unsuffixed query and enumeration contracts remain open.
