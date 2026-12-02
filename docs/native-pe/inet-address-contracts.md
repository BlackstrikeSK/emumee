# Winsock text-address contracts

The x86 and x64 guests submit `inet_addr`, `inet_ntoa`, `inet_pton` and
`inet_ntop` by name. They also submit `inet_addr` as ordinal 11 and
`inet_ntoa` as ordinal 12; the runtime reports both under their
canonical names.

The installed x86 and x64 `ws2_32` were measured with one compiled
probe. Every control vector gives the same result on both
architectures, before and after `WSAStartup`. A Python statement of the
grammar matched the x64 library on about 1.8 million randomized and
structured inputs.

- No helper requires `WSAStartup`.
- `inet_addr` accepts one to four parts in decimal, octal (`0`) or
  hexadecimal (`0x`). A short form fills the low bytes from its last
  part: `1.2.3` is 1.2.0.3. The 32-bit accumulator wraps; a part fails
  only when a digit makes the wrapped value smaller. Whitespace ends
  the address, so `1.2.3.4 junk` parses. Leading whitespace, an empty
  string and a bad octal digit answer `INADDR_NONE`. A string holding one
  space answers 0. A null pointer answers `INADDR_NONE` with
  `WSAEFAULT`. Otherwise the last error is kept.
- `inet_ntoa` formats the address into one static buffer and clears
  the last error.
- `inet_pton` fails with -1 and `WSAEFAULT` for a null source or
  destination, before it checks the family. An unsupported family fails
  with `WSAEAFNOSUPPORT`. IPv4 text must be four decimal parts without
  leading zeros. IPv6 text follows the ntdll parser, which writes each
  word into the destination as it parses. A rejected string can
  therefore leave a partial or gap-filled address behind. A parse that
  stops before the end of the string answers 0 after writing the
  address, for example `fe80::1%1` or `1.2.3.4 `. A `0x` word ends the
  address. Results 1 and 0 keep the last error.
- `inet_ntop` checks the family first (`WSAEAFNOSUPPORT`), then null
  pointers (`WSAEINVAL`). The size is a 32-bit count that must hold the
  text and its terminator; a shorter size fails with `WSAEINVAL` and
  writes nothing. IPv6 text compresses the first longest run of two or
  more zero words. It uses a dotted tail for compatible (`::1.2.3.4`),
  mapped (`::ffff:1.2.3.4`), translated (`::ffff:0:1.2.3.4`) and ISATAP
  (`…:5efe:1.2.3.4`) addresses. A compatible, mapped or translated
  address needs a nonzero seventh word. Success keeps the last error.
  `InetNtopW` shares the rules, with the size counted in characters.

On x64, only the typed width of the family, address and size arguments
is significant; the controls set the upper register bits.

The pinned callbacks call the host Python socket helpers. `inet_addr`
fails on a null pointer. The other three helpers keep the last error
on every path; `inet_ntoa` also rejects bits above the address on x64.
`inet_pton` and `inet_ntop` support only IPv4 and fault on null pointers.
All 12 contracts are accepted intentional changes.

The model's numbered aliases 180 and 181 for `inet_ntop` and
`inet_pton` are not covered here. Those ordinals name other exports in
the installed libraries: `WahInsertHandleContext` and
`WahNotifyAllProcesses` on x64, and `inet_pton` and another export on x86.

See Microsoft's [`inet_addr`](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-inet_addr),
[`inet_pton`](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-inet_pton)
and [`inet_ntop`](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-inet_ntop)
contracts.
