# Heap lifecycle contracts

The x86 and x64 guests submit these KERNEL32 exports by name:
`GetProcessHeap`, `HeapCreate`, `HeapAlloc`, `HeapReAlloc`, `HeapSize`,
`HeapFree` and `HeapDestroy`.

Each guest runs one script of calls. Before each call it sets the last
error to a poison value. After each call it checks the result and then
the last error, which is usually expected to stay the poison value.
Between calls the guest also checks:

- block contents and alignment, read through the returned pointers;
- whether two returned handles or pointers are equal;
- `PEB.ProcessHeap`.

A failed check returns its check number (2 and up) from the entry point.
A guest that passes every check returns 1.

## Native measurement

**Guest twins.** Each guest has a twin with operating-system and
subsystem version 6.0 and a 1 MB stack and heap reserve, which the
Windows loader requires. The twins run on the installed x86 and x64
kernel32 and exit with 1. Every qualification run and seal runs all
twins again.

**Mutants.** Guests with a wrong expectation for each new kind of check
(PEB heap, equality, inequality, contents and alignment) stop at that
check natively.

**Probe.** The pilot's MSVC probe `native_heap_probe.c` measured the
rules below on both architectures.

## Rules

**Last error:**

- Success never touches the last error.
- A failed allocation, reallocation or heap creation sets
  `ERROR_NOT_ENOUGH_MEMORY` (8).

**`GetProcessHeap`** returns the same handle every time. It equals
`PEB.ProcessHeap` and differs from every heap that `HeapCreate`
returns.

**`HeapCreate`:**

- Creates a growable heap with or without `HEAP_NO_SERIALIZE` or
  `HEAP_CREATE_ENABLE_EXECUTE`.
- The initial size is a commitment hint. A heap created with 64 KB
  still serves a 192 KB block.
- An initial size that can't be committed fails.

**`HeapAlloc`:**

- Blocks are aligned to two pointers, and `HEAP_ZERO_MEMORY` zeroes
  them.
- Zero-byte blocks are valid.
- An unsatisfiable size, including `SIZE_T` all-ones, fails.

**`HeapSize`** returns the requested size, including 0.

**`HeapReAlloc`:**

- Keeps the old contents. Under `HEAP_ZERO_MEMORY` it zeroes the growth.
- `HEAP_REALLOC_IN_PLACE_ONLY`:
  - shrinking returns the same pointer;
  - growth that doesn't fit fails and leaves the block and its size
    unchanged.
- Resizing to zero bytes is valid.
- A NULL block returns NULL and sets the last error to 0.

**`HeapFree`** returns TRUE for a block or for NULL.

**`HeapDestroy`:**

- Frees a private heap with its outstanding blocks.
- Returns TRUE for NULL.
- Refuses the process heap with `ERROR_INVALID_HANDLE` (6). The process
  heap keeps working.

## Model limits

emumee places every block in its own committed region. Pointers are
therefore page-aligned, which satisfies the two-pointer alignment rule.

emumee stops with an explicit error for these cases:

- `HeapCreate` with a maximum size (a fixed heap), with
  `HEAP_GENERATE_EXCEPTIONS`, or with other flags;
- `HEAP_NO_SERIALIZE` on the process heap;
- invalid, freed or wrong-heap pointers. Windows treats these as heap
  corruption.

Blocks and initial sizes above 128 MB fail with
`ERROR_NOT_ENOUGH_MEMORY`. This is the profile's resource limit.

## Frozen behavior

The pinned frozen behavior is the speakeasy kernel32 hooks.

- `GetProcessHeap` returns the first heap ever created, which can be one
  that the caller made with `HeapCreate`.
- `HeapCreate` ignores its sizes and never fails.
- `HeapAlloc` and `HeapFree` set the last error to 0.
- `HeapSize` sets `ERROR_INVALID_PARAMETER` for a zero-byte block.
- `HeapReAlloc`:
  - always moves the block;
  - ignores `HEAP_REALLOC_IN_PLACE_ONLY` and `HEAP_ZERO_MEMORY`;
  - never sets the last error.
- `HeapDestroy` returns TRUE for every handle.

The replay treats a mapping above 1 GB as failing in the emulator. Every
export already diverges on an earlier call.

Every export and architecture diverges. All 14 contracts are accepted
intentional changes.

See Microsoft's
[`HeapAlloc`](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapalloc)
and
[`HeapReAlloc`](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heaprealloc)
references.
