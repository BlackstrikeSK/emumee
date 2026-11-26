# Frozen MSVCRT memory contracts

The frozen MSVCRT handlers and the Emumee virtual-process wrapper supply the
baseline for `memcpy`, `memmove`, `memset` and `memcmp`. The proof
replays both pinned callback layers for the bounded inputs. Each submitted PE
uses the actual CRT calling convention, starts with a poisoned last error, and
checks the returned pointer or comparison value. Successful cases export and
compare the entire seeded guest arena.

- `memcpy` copies disjoint blocks and returns the destination. Rust
  explicitly refuses overlapping ranges.
- `memmove` preserves overlap in both directions and handles identical
  pointers and zero-length copies.
- `memset` fills the requested bytes. Rust converts the fill value to an
  unsigned byte, so `0x1ff` writes `0xff`. The frozen handler raises an
  overflow error for that value.
- `memcmp` considers the whole length including NUL bytes and returns the
  first unsigned byte difference. The frozen callback repeatedly compares the
  first byte and reports only the sign.

The frozen wrapper's transfer cap is 32 MiB. The Rust CRT cap is 16 MiB and
its rejection at 16 MiB plus one byte is tested for every export. Oversized and
overlap refusals require an error with no fabricated completion or output file.
The eight contracts across x86 and x64 use the retained Rust behavior decision
in [behavior-decisions.json](behavior-decisions.json). The evidence does not
extend to similarly named Win32, kernel or UCRT contracts.
