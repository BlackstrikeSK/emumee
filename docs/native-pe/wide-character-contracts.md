# Wide-character search, bounded compare and lead-byte qualification

This closes the three remaining registrations of the frozen Windows-string
installer: `wcschr` for `ucrtbase` and `api-ms-win-crt-private-l1-1-0`,
`wcsncmp` for `msvcrt`, `ucrtbase`, `api-ms-win-crt-private-l1-1-0` and
`api-ms-win-crt-string-l1-1-0`, and `IsDBCSLeadByte` for `kernel32` and
`api-ms-win-core-localization-l1-2-0`. That is eight module and export pairs,
16 architecture contracts. `msvcrt.wcschr` is registered by the frozen CRT
search handler instead and stays open with the rest of that family.

The frozen handlers walk one code unit at a time. A search answers the address
of the first matching unit, including the terminator's own address when the
wanted value is zero, and only the low word of the wanted value selects the
unit. A bounded comparison answers the sign alone, never the difference, and a
zero count answers equal without reading either pointer. Both stop after 32768
units. An inaccessible, unterminated or over-long argument is reported as a
diagnostic with a zero result; the call still returns and the guest continues.
The lead-byte probe answers zero for every value, because the default persona
uses a single-byte ANSI code page.

## The differences this found, and the release that fixes them

These six pairs previously reached the shared CRT string model. Running the new
controls against the previous sealed release under
`output/rust-pe-heap-checks-20261126/bundle/` exposed four departures, and 16 of
26 decisive controls failed. The runs are preserved under
`output/rust-pe-wide-20261126/exploratory-before-change/`.

An inaccessible or unterminated string ended the entire run with an API
permission error instead of returning zero and recording a diagnostic. Refusing
behavior the baseline performed is a migration gap, and it affected a null
pointer, an unreadable page and a string walking off the end of its mapping.
The search also walked to 65536 units rather than the frozen 32768, so the
over-long case died on an off-mapping read instead of reporting the bound. The
bounded comparison returned the code-unit difference rather than the sign; that
is invisible for adjacent characters, which is why `less` and `greater` over
`Alpha` and `Alphb` passed on the old release, and visible for 0xffff against
0x0001, which it answered 0xfffe. An over-long comparison returned zero with no
diagnostic at all.

The fix adds dedicated frozen-faithful models in
`rust/emumee-engine/src/api/winstrings.rs`, following the existing `lstrlenA/W`
precedent, reached only by the module and export pairs the frozen installer
registers. `msvcrt.wcschr`, the narrow helpers and every other CRT string
export keep their current handler and their current evidence. No accepted
deviation is claimed here: these 16 contracts are exact baseline equivalence,
so the 2026-11-24 acceptance policy is not used and `verified_model` is the
status.

## The proof

`tools/native_pe_wide_reference.py` extracts the frozen string class from the
hash-pinned legacy source by AST, without importing the legacy runtime, and
exercises it over a bounded 64 KiB synthetic mapping with an adjacent page for the mapping-boundary cases with explicit read and
write permission bits. It records 228 observations for the 16 contracts:
results, last error, the complete arena hash, and the exact import-qualified
diagnostic of every failure path. Found, absent, terminator, masked-wanted,
odd-aligned, raw-surrogate, read-only, null, unreadable, crossing distinct readable mappings, walks-off-mapping and
over-long cases are explicit, as are the comparison's count rules, its unsigned
unit ordering and its enormous-count early terminator.

The same 228 cases also run as contained submitted PEs through the packaged
worker. Each control allocates the arena, seeds it, optionally restricts its
protection, poisons last error, makes exactly one target call through a real
named import with the frozen calling convention, asserts the result and last
error in the guest, and writes the whole arena to a guest file so the checker
can compare the full arena and any adjacent page. The two bound controls fill the arena from the
guest itself with a single string store, because no bounded import blob can
carry 64 KiB. `tools/native_pe_semantic_wide.py` regenerates every guest from
the frozen case, refuses a changed ABI or route, and binds each report to its
contained request and the exact release bundle. The direct Rust regression
checks all 228 observations again inside the engine, including that neither
handler writes guest memory.

## Limits

The qualification is unit-level and persona-bound. The 32768-unit ceiling is
the frozen model's, not a Windows limit. Nothing here claims NLS, collation or
DBCS code-page behavior: the lead-byte answer is the default single-byte ANSI
persona's, and a DBCS persona is not modeled, so a guest that installs one is
outside this evidence. The remaining CRT string and localization contracts,
including `msvcrt.wcschr`, stay open.

## Release qualification

The current proof and raw contained runs are under `output/rust-pe-wide-20261126-02/`.
The nine semantic families publish atomically. The ledger qualifies 294 of 2590
contracts, with 2296 open. The source validation index and M10/M11 receipts bind
the result to this exact release. The earlier boundary controls are preserved in
`boundary-before-fix/` under the same qualification root.
