# ADVAPI32 SID helper contracts

The x86 and x64 guests submit the ten ADVAPI32 SID helpers by name. The
installed x86 and x64 libraries were measured with the same compiled
probe. They agree except for pointer-width wrapping.

- `AllocateAndInitializeSid` refuses more than eight sub-authorities
  with `ERROR_INVALID_SID` and leaves the output pointer unchanged. It
  checks the count before using either pointer. On success it stores a
  heap SID with the eight-byte header and the requested DWORD values.
- `InitializeSid` refuses more than 15 sub-authorities with
  `ERROR_INVALID_PARAMETER` and writes nothing. On success it writes
  only the eight-byte header.
- `FreeSid` returns null for a null or live SID.
- `GetLengthSid` clears the last error and returns `8 + 4 * count`
  from the count byte, without validating the SID.
- `CopySid` copies the bytes named by the source count without
  validating them. A shorter length fails with
  `ERROR_INSUFFICIENT_BUFFER`, even when the destination is null.
- `EqualSid` clears the last error. It compares the revision and count
  bytes, then the counted SID bytes, and accepts two equal invalid SIDs.
- `IsValidSid` accepts revision 1 with at most 15 sub-authorities.
  Otherwise, it fails with `ERROR_INVALID_SID`, including for null.
- `GetSidIdentifierAuthority`, `GetSidSubAuthorityCount` and
  `GetSidSubAuthority` clear the last error and return the address of
  the requested field. They read nothing, so a null SID or an index
  past the count still produces an address. On x86, an index of
  `0xFFFFFFFF` wraps at 32 bits.

Successful calls keep the caller's last error. Only the typed width of
BYTE counts, DWORD sub-authorities, DWORD lengths and DWORD indexes is
significant. The controls set the upper slot bits on both
architectures. Windows faults when a call dereferences a null pointer.
Eight fault controls per architecture end the contained run with an
access error at the same call.

The pinned callbacks allocate an unwritten 256-byte block, keep the last
error, compare ten fixed bytes and validate SIDs in the length, copy and
initialization helpers. Only `FreeSid` matches the native behavior on
every control. The other 18 contracts are accepted intentional changes.

See Microsoft's [SID function reference](https://learn.microsoft.com/en-us/windows/win32/secauthz/authorization-functions)
and the [`AllocateAndInitializeSid` contract](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-allocateandinitializesid).
