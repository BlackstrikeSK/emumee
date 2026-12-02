# Guest path and working-directory contracts

The contained x86 and x64 fixtures exercise the frozen named Win32 and
API-set path exports. They verify lengths and capacities in encoded units,
preservation of output buffers on insufficient capacity, the guest file
part pointer, and the last-error result for unreadable or unwritable
buffers. The frozen callback observations are recorded alongside the
contained Rust results.

The guest resolves and validates current directories against its own
filesystem. `GetCurrentDirectory` reports encoded units, including
supplementary UTF-16 characters. `GetFullPathName` computes the file part in
bytes and checks both destinations before writing. The modeled volume
keeps its existing spelling for `GetShortPathName` without generating 8.3
aliases.

Staged child controls check inherited, absolute, relative, and absent
working directories in both character widths. A child sees the same
directory through `GetCurrentDirectory` and relative VFS lookup. An
invalid requested directory leaves the parent and the process-information
buffer unchanged. A child's subsequent directory change remains local to
its logical process.

## Directory lifetime and file attributes

The additional controls exercise directory creation and duplicate-name
refusal, removal of nested directories in child-first order, protection
of the active working directory, and attribute reads and writes on both
files and directories. The extended query validates fixed-width attribute,
timestamp and size fields. The fixture pins the persona clock and verifies
the captured bytes of a small guest-created file.

The modeled route checks guest pointer access and refuses unsupported
security attributes and attribute bits explicitly. Every capacity or
permission failure used by the fixtures checks the returned status and
last error. Output checks use sentinel bytes to detect partial metadata
writes around the fixed structure.

## Directory enumeration

`FindFirstFile`, `FindNextFile` and `FindClose` are exercised through both
the kernel32 and API-set imports. The fixtures compare the full A and W
result structures, including the case-preserved filename, guest file time,
and canary beyond the output extent. The snapshot remains stable after a
new entry is created. An inaccessible output neither issues a search
handle nor consumes the next entry. Error checks distinguish an exhausted
search from an invalid or retired handle.

## File positioning and shared guest storage

File size and position outputs are checked in both guest ABIs. The
controls distinguish inaccessible output, an invalid seek method, a
negative position and a position beyond the modeled file limit. A
metadata-only handle cannot move the cursor. Truncation uses the active
handle position and extension fills the newly allocated bytes with zero.
The captured contents independently confirm the final file state.

Logical processes share guest file content and sharing checks. Each
process retains its working directory, and each handle retains its
issuing process. A suspended child sees files the parent creates after
launch. The parent sees the child's updates, while a foreign close and
an incompatible shared open fail. On child exit, the runtime releases
the child's handles and attributes its modified files to that child.

## Volume identity and enumeration

The volume controls cover disk space, drive type and mask, volume
identity, mount paths, DOS devices, and typed enumeration handles in
both architectures. Disk space queries include the kernelbase and
API-set imports, and report the configured capacity and free space.
Required output lengths are checked in character units. Volume identity
and mount-path queries validate all writable outputs before publishing
any part of a successful result. A short mount-path request can still
report its required length. The enumeration controls distinguish an
exhausted live handle from an unknown or retired handle.
