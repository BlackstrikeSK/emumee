# Winsock byte-order helpers

The x86 and x64 guests submit `ws2_32.htonl`, `ws2_32.htons`,
`ws2_32.ntohl` and `ws2_32.ntohs` by name, and through ordinals 8, 9,
14 and 15 on the numbered route. Both thunk tables carry the ordinal
flag on the numbered route. The runtime reports those calls under the
canonical export name.

The 32-bit helpers reverse the four bytes of their `u_long` argument.
The 16-bit helpers reverse the two bytes of their `u_short` argument
and return the result zero-extended. Only the typed width is
significant. On x64, every argument carries the upper half
`0x517293B4`. On x86, the 16-bit helpers also receive values with bits
in the upper half of the stack slot. The helpers need no `WSAStartup`
and leave the guest's last error unchanged.

The native Winsock exports, called by name and by ordinal, matched all
88 typed-width vectors on the host, including the same upper bits. The
pinned callbacks use Python's `socket` helpers. Those raise
`OverflowError` when a value exceeds the typed width, so the frozen
runner fails on every x64 vector and on four x86 vectors. In-range
vectors match the model.

See the [Microsoft htonl contract](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-htonl)
and [htons contract](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-htons).
