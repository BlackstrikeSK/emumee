# Virtual-memory contracts

The x86 and x64 guests submit these KERNEL32 exports by name:
`VirtualAlloc`, `VirtualAllocEx`, `VirtualAllocExNuma`, `VirtualFree`,
`VirtualFreeEx`, `VirtualProtect`, `VirtualProtectEx` and
`VirtualQuery`.

Each guest runs one script of calls. Before each call it sets the last
error to a poison value. After each call it checks the result and then
the last error, which is expected to stay the poison value on success.
Between calls the guest also checks:

- `MEMORY_BASIC_INFORMATION` fields returned by `VirtualQuery`, against
  constants or against addresses the guest saved earlier;
- memory contents, read and written through the returned pointers.

The allocation exports need more checks than fit in one 4 KB code page,
so each has two guests per architecture (parts 1 and 2). Both parts
belong to the same contract.

A failed check returns its check number (2 and up) from the entry point.
A guest that passes every check returns 1.

## Reference

Every expected value comes from the installed Windows, never from the
frozen Python runtime or speakeasy. Each guest has a twin with
operating-system and subsystem version 6.0 and a 1 MB stack and heap
reserve, which the Windows loader requires. The twins run on the
installed x86 and x64 kernel32 and exit with 1. Every qualification run
and seal runs all twins again.

The pilot's MSVC probes `vm.c`, `vm2.c` and `vm3.c` measured the rules
below on both architectures before the guests were written. Values that
depend on what else is mapped were left out of the guests: a large x86
reservation, for example, can succeed in a large-address-aware guest.

The frozen Python runtime fails every guest, so all eight exports are
accepted intentional changes.

## Rules

**Last error.** Success never touches the last error.

**`VirtualAlloc`, `VirtualAllocEx`, `VirtualAllocExNuma`:**

- Reservations start on a 64 KB boundary. An unaligned address rounds
  down to it and the end rounds up to a page.
- Committing inside a reservation rounds the address down to a page and
  returns it. New pages are zero.
- `MEM_COMMIT` without `MEM_RESERVE` at 0 reserves and commits.
- `MEM_TOP_DOWN` is accepted.
- Reserving over an existing reservation, or committing outside one,
  fails with `ERROR_INVALID_ADDRESS` (487).
- These fail with `ERROR_INVALID_PARAMETER` (87):
  - a zero size;
  - no allocation type, or an unknown type bit;
  - a zero, combined or unknown protection;
  - `PAGE_WRITECOPY`, `PAGE_EXECUTE_WRITECOPY` and `PAGE_NOACCESS`
    with a modifier;
  - `MEM_RESET` combined with `MEM_COMMIT` or `MEM_RESERVE`.
- `MEM_RESET` alone at address 0 fails with `ERROR_INVALID_ADDRESS`.
- `PAGE_GUARD` and `PAGE_NOCACHE` are kept as modifiers.
- A size larger than the user address space fails with
  `ERROR_NOT_ENOUGH_MEMORY` (8) on x86 and `ERROR_INVALID_PARAMETER` on
  x64.
- The `Ex` spellings accept the current-process pseudo handle (-1) and
  fail invalid or null process handles with `ERROR_INVALID_HANDLE` (6).
- `VirtualAllocExNuma` accepts `NUMA_NO_PREFERRED_NODE` (0xFFFFFFFF)
  and fails nodes beyond the machine's with `ERROR_INVALID_PARAMETER`.

**`VirtualFree`, `VirtualFreeEx`:**

- `MEM_DECOMMIT` returns pages to the reserved state. A size of 0
  decommits the whole reservation from the given address.
- A decommit that runs past the end of its reservation fails with
  `ERROR_INVALID_PARAMETER`.
- `MEM_RELEASE` needs the reservation base and a size of 0. A nonzero
  size fails with `ERROR_INVALID_PARAMETER`, and an address inside the
  reservation fails with `ERROR_INVALID_ADDRESS`.
- No free type, both types together, or an unknown type fails with
  `ERROR_INVALID_PARAMETER`.
- Freeing a released range fails with `ERROR_INVALID_ADDRESS`.
- Releasing the submitted image fails with `ERROR_INVALID_PARAMETER`.

**`VirtualProtect`, `VirtualProtectEx`:**

- Return the protection of the first page in the range.
- The range is rounded out to pages, so a range starting mid-page covers
  both pages.
- `PAGE_GUARD` is reported back as part of the old protection.
- A zero or combined protection, or a zero size, fails with
  `ERROR_INVALID_PARAMETER`.
- A null old-protection pointer fails with `ERROR_NOACCESS` (998).
- A range that is reserved but not committed, that runs past its
  reservation, or that was released, fails with
  `ERROR_INVALID_ADDRESS`.
- Image pages: `PAGE_EXECUTE_READWRITE` and `PAGE_READWRITE` become the
  copy-on-write forms `PAGE_EXECUTE_WRITECOPY` (0x80) and
  `PAGE_WRITECOPY` (8), and `VirtualQuery` reports them so.

**`VirtualQuery`:**

- Returns the size of `MEMORY_BASIC_INFORMATION` (28 bytes on x86, 48
  on x64) and fills it.
- A buffer smaller than the structure fails with `ERROR_BAD_LENGTH`
  (24). A larger one is filled to the structure size.
- The region runs from the page holding the address to the end of the
  run of pages with the same state and protection.
- Image pages report `MEM_IMAGE`, the image base as allocation base and
  `PAGE_EXECUTE_WRITECOPY` as allocation protection.
- Free memory, including address 0, reports `MEM_FREE`, `PAGE_NOACCESS`
  and zero allocation fields.
- `KUSER_SHARED_DATA` at 0x7FFE0000 is one committed read-only private
  page.
- Kernel addresses fail with `ERROR_INVALID_PARAMETER`.
- An unwritable buffer fails with `ERROR_NOACCESS`. A null buffer is the
  same on x64. On x86 the WoW64 layer returns the size without writing
  anything.

## Rust model

`emumee-core` `virtual_memory.rs` validates protections and allocation
types as above, keeps per-page protections for the submitted image and
answers queries for image pages. `allocation.rs` no longer rejects
flags before the model sees them, and `win_alloc.rs` implements the
`VirtualQuery` length, buffer and error rules.
