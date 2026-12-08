# Global and Local memory contracts

The x86 and x64 guests submit these KERNEL32 exports by name:
`GlobalAlloc`, `GlobalFlags`, `GlobalFree`, `GlobalHandle`,
`GlobalLock`, `GlobalSize`, `GlobalUnlock`, `LocalAlloc`, `LocalFree`,
`LocalLock` and `LocalReAlloc`.

Each guest runs one script of calls. Before each call it sets the last
error to a poison value. After each call it checks the result and then
the last error, which is expected to stay the poison value on success.
Between calls the guest also checks:

- block contents and alignment, read and written through returned
  pointers;
- whether two returned handles or pointers are equal or differ.

A failed check returns its check number (2 and up) from the entry point.
A guest that passes every check returns 1.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0 and a 1 MB stack
and heap reserve. The twins run on the installed x86 and x64 kernel32
and exit with 1. Every qualification run and seal runs all twins again.

The pilot's MSVC probe `gl.c` measured the rules below on both
architectures. Two kinds of call stay out of the guests:

- **Double frees.** Windows ends the process on them.
- **Unknown handles on x64.** The x64 kernel32 dereferences them and
  faults. Only the x86 guests check unknown handles.

The frozen Python runtime fails every guest, so all eleven exports are
accepted intentional changes.

## Rules

**Last error.** Success never touches the last error.

**Fixed and moveable blocks:**

- A fixed block's handle is its pointer.
- A moveable block's handle differs from the pointer that locking
  returns. `GlobalHandle` maps the pointer back to the handle.

**`GlobalAlloc`, `LocalAlloc`:**

- Allocate fixed blocks (flags 0) and moveable blocks
  (`GMEM_MOVEABLE`).
- `GMEM_ZEROINIT` zeroes the block.
- Fixed zero-byte blocks are valid. A zero-byte moveable block is
  discarded: locking it fails with `ERROR_DISCARDED` (157), its flags
  are `GMEM_DISCARDED` (0x4000) and its size is 0.
- An unsatisfiable size fails with `ERROR_NOT_ENOUGH_MEMORY` (8).
- Flags outside `GMEM_VALID_FLAGS`, such as 0x8000 or 0x10000, fail
  with `ERROR_INVALID_PARAMETER` (87).

**`GlobalLock`, `LocalLock`:**

- Return a fixed block's own pointer.
- For a moveable block, return the same pointer every time and raise
  the lock count.
- Return NULL for NULL and leave the last error alone.
- Fail unknown handles with `ERROR_INVALID_HANDLE` (6).

**`GlobalUnlock`:**

- Returns TRUE for fixed blocks and for NULL.
- For a moveable block it returns TRUE while locks remain. The last
  unlock returns FALSE and sets `NO_ERROR`. Unlocking an unlocked
  block returns FALSE with `ERROR_NOT_LOCKED` (158).

**`GlobalFlags`:**

- Returns 0 for fixed blocks.
- Returns the lock count for moveable blocks, plus `GMEM_DISCARDED`
  when discarded.
- Returns `GMEM_INVALID_HANDLE` (0x8000) with `ERROR_INVALID_HANDLE`
  for NULL and unknown handles.

**`GlobalSize`:**

- Returns the requested size, or 0 for a discarded block.
- Returns 0 with `ERROR_INVALID_HANDLE` for NULL and unknown handles.

**`GlobalHandle`** returns the handle of a fixed pointer, a locked
pointer or a moveable handle. NULL fails with `ERROR_INVALID_HANDLE`.

**`GlobalFree`, `LocalFree`:**

- Free fixed, moveable, locked and discarded blocks and return NULL.
- NULL returns NULL and leaves the last error alone.
- An unknown handle is returned with `ERROR_INVALID_HANDLE`.

**`LocalReAlloc`:**

- Shrinking a fixed block keeps it in place.
- Without `LMEM_MOVEABLE` a fixed block can grow only in place. Growth
  that doesn't fit, such as 16 bytes to 64 KB, fails with
  `ERROR_NOT_ENOUGH_MEMORY`. With `LMEM_MOVEABLE` the block may move.
  Whether a small growth fits depends on the heap layout, so the guests
  don't check one.
- The contents are kept, and `LMEM_ZEROINIT` zeroes the growth.
- A moveable block keeps its handle.
- `LMEM_MODIFY` returns the handle unchanged.
- NULL fails with `ERROR_NOT_ENOUGH_MEMORY`, and unknown handles fail
  with `ERROR_INVALID_HANDLE`.

## Rust model

`win_alloc.rs` keeps a table of moveable blocks with their lock counts.
Each handle points at the pointer field of a heap-allocated
handle-table entry, as on Windows. Fixed blocks remain plain
process-heap blocks. Validation errors are reported with the Windows
last errors above instead of stopping the run.
