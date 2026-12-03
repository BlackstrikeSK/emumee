# CRT random and abs contracts

The x86 and x64 guests submit MSVCRT `rand`, `srand` and `abs` and NTDLL
`RtlGetLastWin32Error` by name.

The installed x86 and x64 libraries were measured with one compiled
probe. Both architectures print the same answers.

- `rand()` steps the documented Microsoft generator,
  `seed = seed * 214013 + 2531011`, and answers `(seed >> 16) & 0x7fff`.
  The state is per thread. Every thread starts from seed 1, so the first
  answers are 41, 18467, 6334, 26500 and 19169 on the main thread and on
  each new thread.
- `srand(seed)` stores the full 32-bit seed in the calling thread's
  state only. After `srand(0)` the answers are 38, 7719 and 21238, after
  `srand(0xFFFFFFFF)` they are 35, 29739 and 3374, and after
  `srand(12345)` they are 7584, 19164 and 25795. A thread that calls
  `srand(7)` answers 61, 17422 and 15215. The main thread then continues
  its own seed-12345 sequence with 22125, 5828 and 23405.
- `abs(x)` answers the absolute value of the 32-bit `int`. `abs(INT_MIN)`
  is `INT_MIN`. On x64 the upper 32 bits of the argument register are
  ignored.
- None of the three touches the last error.
- `RtlGetLastWin32Error()` answers the calling thread's last error and
  leaves it unchanged, like `GetLastError`.

The model keeps one generator state per guest thread and drops it when
the thread is retired, so a later thread with the same id starts from
seed 1 again. It maps `RtlGetLastWin32Error` to the same last-error
model as `GetLastError`.

The guests check every answer and confirm that the last error is
unchanged after each call. The thread controls run a second guest
thread while the main thread waits on it. The x64 guests put nonzero
upper bits in the `srand` and `abs` argument registers.

The pinned speakeasy MSVCRT hooks differ. `rand` counts up from 1 over a
single process-wide counter, `srand` does nothing, and `abs` takes the
absolute value of the raw unsigned register, so negative inputs come
back unchanged. Those 6 contracts are accepted intentional changes. The
pinned NTDLL hook answers the emulator's last error, which matches
Windows. Its 2 contracts are verified models.

See Microsoft's
[`rand`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/rand),
[`srand`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/srand)
and
[`abs`](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/abs-labs-llabs-abs64)
references.
