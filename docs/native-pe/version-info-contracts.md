# File version contracts

The x86 and x64 guests submit these VERSION exports by name:
`GetFileVersionInfoSizeA/W`, `GetFileVersionInfoSizeExA/W`,
`GetFileVersionInfoA/W`, `GetFileVersionInfoExA/W` and `VerQueryValueA/W`.

Each guest carries its own version resource, which
`tools/native_pe_version_scripts.py` builds. The guest finds its own file
with `GetModuleFileName`, so the native twin and the contained run read
the same resource from their own files. The parts of a guest differ in
the resource: padded, short, too long, unsigned, empty, in several
languages, under another id, or missing. `VerQueryValue` guests also
query blocks placed in guest memory.

Before each call the guest sets the last error to a poison value. After
it the guest checks the result, the last error and every output byte,
with a guard behind each buffer.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0, a 1 MB stack and
heap reserve and an entry stub that passes the guest's result to
`ExitProcess`. The twins run on the installed x86 and x64 libraries and
exit with 1. Every qualification run and seal runs all twins again.

## Behavior

- The size query clears the handle, even when it fails, and the handle is
  never read. It asks for twice the aligned block plus four bytes. Only
  this query checks the signature.
- A NULL or empty name, a directory and a file that is no PE fail with
  1812. A missing file fails with 2 and a PE without version resource 1
  with 1813. A resource shorter than its fixed part or than its own length
  fails with 13.
- The copy uses half of the buffer. The other half starts with the marker
  `FE2X` and belongs to the narrow queries. A smaller buffer truncates the
  block. The plain exports then restore the fixed information whole. The
  `Ex` exports do not.
- A buffer below 72 bytes fails with 122 before the name is read, and one
  below 92 bytes after it. The plain exports fail with 13 below 96 bytes.
- A query splits its path at backslashes, ignores empty parts and case, and
  walks the nodes in order. A node that does not fit in its parent ends the
  search. A miss fails with 1813 and leaves the pointer alone.
- An empty value is reported at its key's terminator. Narrow text is
  written behind the block and always ends with a NUL.

The frozen legacy runtime fails these guests, so every row is an accepted
intentional change toward Windows.

## Limitations

- The guest filesystem does not hold the sample itself. The version of a
  loaded sample image is read from its mapping, so a guest that rewrote its
  own resources in memory would see its changes.
- The guest filesystem holds no system files. Asking for the version of a
  system module stops with an error instead of reporting a missing file.
- 16-bit version blocks stop with an error.
- The flags of the `Ex` exports only steer language satellites, which the
  guest filesystem does not hold.
- The host's ANSI code page is 1250 and the contained profile uses 1252, so
  narrow text uses only characters both share.
