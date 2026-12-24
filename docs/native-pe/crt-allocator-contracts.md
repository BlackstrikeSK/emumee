# MSVCRT allocator contracts

The guests submit these MSVCRT exports by name: `malloc`, `calloc` and
`free` on x86 and x64, `operator new` (`??2@YAPAXI@Z`) on x86, and
`operator delete` as `??3@YAXPAX@Z` on x86 and `??3@YAXPEAX@Z` on x64.

Before each call the guest sets errno to 77 and the last error to a poison
value. After it the guest checks the result, errno, the last error, the
alignment and the bytes of the block.

## Reference

Every expected value comes from the installed Windows. Each guest has a
twin with operating-system and subsystem version 6.0, a 1 MB stack and
heap reserve and an entry stub that passes the guest's result to
`ExitProcess`. The twins run on the installed x86 and x64 libraries and
exit with 1. Every qualification run and seal runs all twins again.

## Behavior

- An empty request returns a distinct block. Blocks are aligned to twice
  the pointer size, and `calloc` clears them.
- Success and every release leave errno and the last error alone. Releasing
  NULL does nothing.
- A request the heap refuses returns NULL with errno 12 and last error 8.
  A request above the CRT's own limit, or a `calloc` product that
  overflows, sets errno only.

The frozen legacy runtime cannot serve an empty request, so it fails these
guests, and every row is an accepted intentional change toward Windows.

## Limitations

- The contained heap refuses blocks above 128 MB, which Windows may grant.
  No guest asks for one.
- On Windows these blocks come from the process heap. The contained runner
  keeps a separate heap for the CRT and refuses Win32 heap calls on it.
- Freeing an unknown block stops with an error.
