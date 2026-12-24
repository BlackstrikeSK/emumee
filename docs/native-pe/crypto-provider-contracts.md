# CryptoAPI provider contracts

The x86 and x64 guests submit these exports by name:

- ADVAPI32: `CryptAcquireContextA/W`, `CryptReleaseContext`,
  `CryptCreateHash`, `CryptHashData`, `CryptGetHashParam`,
  `CryptDestroyHash`, `CryptDeriveKey`, `CryptDecrypt`, `CryptGenRandom`
  and `SystemFunction036`;
- BCRYPTPRIMITIVES: `ProcessPrng`.

Before each call the guest sets the last error to a poison value. After
it the guest checks the result, the last error, the returned handle or
length and every output byte, with a guard behind each buffer.

## Reference

Every expected value comes from the installed Windows. Digests of the
modern algorithms are computed independently, and the other vectors were
measured on the installed providers. Each guest has a twin with
operating-system and subsystem version 6.0, a 1 MB stack and heap reserve
and an entry stub that passes the guest's result to `ExitProcess`. The
twins run on the installed x86 and x64 libraries and exit with 1. Every
qualification run and seal runs all twins again.

No guest creates a key container, because its native twin would write to
the profile of the user who runs it.

## Behavior

- The nine Microsoft providers are found by type and name, with their own
  hash and cipher sets, key lengths and salts.
- A context, hash or key handle is valid only while its provider is. Other
  handles fail with `ERROR_INVALID_PARAMETER`.
- Reading a hash value or deriving a key ends the hash. A size query and a
  short buffer do not.
- MD5 and SHA-1 are expanded before they fill a triple DES or AES key.
- Block ciphers run in CBC mode from a zero vector, and the final block's
  padding is checked and removed. A final call resets the key.
- The DSS and Diffie-Hellman providers come from another library. They
  check a hash's owner before the flags and before decrypting, use other
  error codes, accept an empty final block, refuse all decryption flags and
  leave the last error alone when they decrypt.
- The random exports fill exactly the requested bytes. A NULL buffer fails
  only in `CryptGenRandom`.

The frozen legacy runtime passes both `ProcessPrng` guests, so that export is
a verified model. The other rows are accepted intentional changes toward
Windows.

## Limitations

- Opening, creating and deleting named key containers follow the
  documentation. Only the errors for a missing container were checked on
  the host.
- On Windows the first hash of a process loads more libraries, which can
  clear the last error. The model leaves it alone. Every guest creates one
  hash first and does not check that call's last error.
- Keyed hashes, updates of an existing key and the smart card provider stop
  with an error.
- Random bytes come from the deterministic guest generator. The guests only
  check the length and that two draws differ.
