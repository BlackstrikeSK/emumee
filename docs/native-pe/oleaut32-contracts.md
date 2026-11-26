# Frozen OLE Automation allocation and initialization

The frozen OLE Automation handler declares `SysAllocString` at ordinal 2,
`SysAllocStringLen` at ordinal 4 and `VariantInit` at ordinal 8. Each
name and ordinal is tested independently in an x86 and an x64 submitted PE.
The checker replays the pinned Python callback bodies in a bounded guest memory
oracle using the pinned Speakeasy string reader. It re-creates each submitted PE and checks the exact release receipt,
arguments, return type, last error, completion and exported guest bytes.

`VariantInit` writes 16 bytes on x86 and 24 bytes on x64. Both the frozen
callback and Rust clear the selected region and leave surrounding canaries
intact. With a null pointer neither writes or exposes a scalar result. The
submitted controls preserve the caller's last error.

For `SysAllocString`, nonempty UTF-16 input is copied to a BSTR with a
four-byte byte-count prefix and a two-byte terminator. Rust returns null for
a null source, while the frozen callback attempts to read that address. An
empty non-null source produces an empty BSTR in Rust. The frozen callback
returns zero for that input. Rust also rejects malformed UTF-16, while the
frozen string reader ignores unpaired surrogates.

For `SysAllocStringLen`, Rust preserves exactly the requested UTF-16 code
units, including bytes after an embedded NUL and unpaired surrogates. The frozen callback decodes input
as a NUL-terminated string before slicing it. Rust returns an allocated BSTR
for an empty non-null source with readable requested units. For a null source
it allocates a zero-initialized payload. Counts above 1,048,576 units stop with
a modeled error. Success and refusal preserve last error. These string
contracts use the retained Rust behavior decision in
[behavior-decisions.json](behavior-decisions.json).

The 48 controls qualify 12 contracts. Release and allocator ownership semantics
for `SysFreeString` and ordinal 6 remain open.
