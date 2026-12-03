# lstrcpy, lstrcpyn and lstrcat contracts

The x86 and x64 guests submit KERNEL32 `lstrcpyA/W`, `lstrcpynA/W` and
`lstrcatA/W` by name.

The installed x86 and x64 libraries were measured with one compiled
probe. The probe uses an arena of four pages: read-write, no access,
read-only and read-write. It covered null, read-only and page-edge
destinations; null, empty, short, long, unterminated and overlapping
sources; and every count from -5 to 5 plus the extremes. It also swept
destinations 1 to 24 units before the no-access page against sources of
0 to 12 units. The A and W forms follow the same rules over 8-bit and
16-bit units. The reference model below matches all 4,596 measured
answers on each architecture, including a 96-byte window of the
destination.

All three functions copy inside a structured exception handler.

- **Faults:** a read or write fault returns null. Units written before
  the fault stay written. None of the three touches the last error, on
  success or on failure.
- **`lstrcpy(Dst, Src)`:** reads each unit and writes it before reading
  the next, through the terminator. It returns `Dst`.
- **`lstrcpyn(Dst, Src, Count)`:**
  - A zero count returns `Dst` without reading or writing.
  - Otherwise it copies while units remain in the count and the
    source's current unit is not the terminator. Each copied unit uses
    up one from the count.
  - When the count runs out, the terminator replaces the last unit
    written. Otherwise the terminator follows the copied units.
  - A negative count is a large unsigned one.
  - A count of one reads the first source unit, so a null source fails.
- **`lstrcat(Dst, Src)`:** first finds the terminator of `Dst`.
  - The x64 library then copies like `lstrcpy`.
  - The x86 library measures `Src` first, then moves the length plus
    the terminator as a memory copy. It moves whole 4-byte blocks, then
    the remaining bytes one at a time. A block that would cross into
    an unwritable page is not written at all.
  - Both read an overlapping source as it is being overwritten. So
    appending a string to itself:
    - on x86, stops after the measured length, without a terminator;
    - on x64, runs until it faults.

The model implements these rules, including the x86 `lstrcat` block
copy. Windows has no length bound. The model stops a copy after 16M
units and records the stop as unsupported, which only a self-overlapping
copy through a very large writable region can reach.

The guests allocate the same arena at a fixed address with
`VirtualAlloc` and set the page protections with `VirtualProtect`. They
reset the read-write pages with `WriteProcessMemory` before every
vector. Each guest then checks the result and the unchanged last error,
and compares the readable part of a 96-byte destination window.

The pinned frozen behavior is the emumee string guard in
`virtualprocess.py` in front of the speakeasy kernel32 hooks. It differs
on every contract:

- The guard halts the run, instead of returning null, for a null or
  unmapped string and for a `lstrcpyn` count outside 1 to 65536.
- The hooks ignore page protections. They write into read-only pages and
  read through no-access pages.
- The hooks terminate wide concatenations with a single zero byte.

All 12 contracts are accepted intentional changes.

See Microsoft's
[`lstrcpyW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lstrcpyw),
[`lstrcpynW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lstrcpynw)
and
[`lstrcatW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lstrcatw)
references.
