# TLS and FLS slot contracts

The x86 and x64 guests submit KERNEL32 `TlsAlloc`, `TlsFree`,
`TlsGetValue`, `TlsSetValue`, `FlsAlloc`, `FlsFree`, `FlsGetValue`,
`FlsGetValue2` and `FlsSetValue` by name.

The contained guests import only system DLLs and load no C runtime. So
the installed x86 and x64 libraries were measured the same way. A script
runner was built without a C runtime and loads only ntdll, kernel32,
kernelbase and apphelp. It runs each guest's exact steps on a main thread
and a worker thread in lockstep. It prints every result and last error,
and the values the FLS callbacks receive, with the thread each one runs on.

The x86 and x64 runners print the same answers. The reference model
below matches all of them. It also matches 300 random allocate-and-free
sequences for each kind of slot on each architecture. Those cover about
34,000 calls each and reach FLS index 213 and TLS index 209.

## Shared rules

- **Last error:** successful allocations, frees and sets leave the last
  error untouched. Successful `TlsGetValue` and `FlsGetValue` set it to
  zero.
- **Invalid index:** every invalid index fails with
  `ERROR_INVALID_PARAMETER`.
- **Values:**
  - Values belong to a thread and an index. Whether the index is
    allocated doesn't matter.
  - A set at an unallocated in-range index succeeds, and a later get
    returns the value.
  - A new thread starts with no values.

## TLS

- **Range:** indices 0 to 1087.
- **`TlsAlloc`:**
  - Returns the lowest free index.
  - Windows' own DLLs hold indices 0 and 16 before the program runs. So
    the first allocation returns 1, and 16 is skipped.
  - Clears the caller's stale value at that index. Other threads keep
    theirs.
  - When every index is in use, it returns `TLS_OUT_OF_INDEXES` with
    `ERROR_NOT_ENOUGH_MEMORY`.
- **`TlsFree`:** frees an allocated index and clears its value in every
  thread. It fails for an index that isn't allocated or is out of range.
- **`TlsGetValue` and `TlsSetValue`:** work at any in-range index.

## FLS

- **Range:** indices 1 to 4079. Index 0 is never handed out and is out
  of range.
- **FLS storage:** a thread has none until its first successful
  `FlsSetValue`. Until then:
  - `FlsGetValue` fails for every index;
  - `FlsGetValue2` returns zero.

  Neither allocation nor a failed set gives the thread storage.
- **`FlsAlloc`:**
  - **Chunks:** indices come in chunks of 16, 32, 64, 128, 256, 512,
    1024 and 2048 indices, counting index 0 in the first chunk.
  - **Search:** allocation takes the first chunk with a free index. It
    searches that chunk from the offset equal to the number of indices
    in use in the chunk, wrapping back to the chunk's start. So a freed
    index in the middle of a chunk usually comes back only after the
    chunk's later indices are used.
  - **Callback:** any pointer is accepted, including data and null.
  - **Stored values:** allocation keeps them.
  - **Exhaustion:** after 4079 allocations it returns `FLS_OUT_OF_INDEXES`
    with `ERROR_NOT_ENOUGH_MEMORY`.
- **`FlsFree`:**
  - Frees an allocated index and clears its value in every thread.
  - Before clearing, it runs the index's callback on the calling thread
    for each thread's non-null value, the main thread's first.
  - It fails for an unallocated, reserved or out-of-range index.
- **Thread exit:** the exiting thread runs, for each allocated index in
  ascending order, the callback for its non-null value. Values at
  unallocated indices and at indices with no callback produce no call.
- **`FlsGetValue2`:** returns the value `FlsGetValue` would return, or
  zero, and never touches the last error.

## Model and guests

The model implements these rules.

**Not exercised:**

- **Exhaustion:** the native runners exhaust TLS: the last index is
  1087, with `ERROR_NOT_ENOUGH_MEMORY`. A guest can't run it, because a
  submitted run records at most 512 API events and the evidence requires
  every event. FLS exhaustion takes 4079 calls. Unit tests cover both in
  the model.
- **Freeing a held index:** the guests don't free TLS index 0 or 16.
  Windows' own DLLs use them.

**Guest layout:**

- One guest per script, for each export and architecture, 18 in all.
- The guest's worker thread and the main thread hand the turn to each
  other with two auto-reset events, as the runner does.
- The FLS callback records each value and whether it runs on the main
  thread.

**Checks:** each guest checks every result, every last error and the
callback record. The verifier compares each thread's slot calls with the
model.

## Frozen behavior

The pinned frozen behavior is the speakeasy kernel32 hooks. They keep a
list per thread that grows from index 0. They differ on every contract:

- `TlsAlloc` and `FlsAlloc` return the thread's list length. They start
  at 0 and never fail.
- Get and set fail for indices past the calling thread's list, even
  allocated ones. Successful sets reset the last error to zero.
- `TlsFree` and `FlsFree` report success for any index and keep values.
  `FlsFree` runs no callbacks.
- `FlsGetValue2` calls a method speakeasy does not define. So it always
  returns `0x1000`.

All 18 contracts are accepted intentional changes.

See Microsoft's
[`TlsAlloc`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-tlsalloc)
and
[`FlsAlloc`](https://learn.microsoft.com/en-us/windows/win32/api/fibersapi/nf-fibersapi-flsalloc)
references.
