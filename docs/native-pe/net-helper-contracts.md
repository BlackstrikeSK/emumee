# Network helper contracts

The x86 and x64 guests submit ntdll `RtlComputeCrc32` and
`RtlIpv4AddressToStringExW`, and iphlpapi `ConvertLengthToIpv4Mask`, by
name.

The installed x86 and x64 libraries were measured with one compiled
probe. Every control vector gives the same result on both
architectures. None of the three helpers touches the last error.

- `RtlComputeCrc32(PartialCrc, Buffer, Length)` continues the reflected
  IEEE CRC-32 (the zlib CRC) from `PartialCrc`. A zero length answers
  `PartialCrc` unchanged. A null buffer answers 0 for any length and
  reads nothing.
- `RtlIpv4AddressToStringExW(Address, Port, String, Length)` writes
  dotted decimal text, followed by `:` and the port when the port is
  nonzero. The port is in network order. A null address or a null
  length pointer fails with `STATUS_INVALID_PARAMETER` and writes
  nothing. Next, a capacity smaller than the text and its terminator
  stores the required length and fails, even when `String` is null.
  Only after that does a null `String` fail, without a write. Success
  writes the text and the required length.
- `ConvertLengthToIpv4Mask(MaskLength, Mask)` stores the mask in
  network order and answers 0 for lengths 0 to 32. A longer length
  stores `INADDR_NONE` and answers `ERROR_INVALID_PARAMETER` without
  setting the last error. A null `Mask` faults for every length.

On x64, only the typed width of the CRC seed and length, the 16-bit
port and the mask length is significant. The controls set the upper
register bits.

The pinned callbacks differ on every contract. The speakeasy CRC
ignores its seed and faults on a null buffer. The network-adapter hook
checks for a null string before the capacity, so it does not report
the required length then. It also answers `ERROR_INVALID_PARAMETER`
for a null mask instead of faulting, and it does not mask the length
to 32 bits on x64. All 6 contracts are accepted intentional changes.

See Microsoft's
[`RtlIpv4AddressToStringExW`](https://learn.microsoft.com/en-us/windows/win32/api/ip2string/nf-ip2string-rtlipv4addresstostringexw)
and [`ConvertLengthToIpv4Mask`](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-convertlengthtoipv4mask)
contracts.
