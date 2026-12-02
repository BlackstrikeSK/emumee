# COM and RPC GUID contracts

The bounded guest model emits distinct, repeatable synthetic GUIDs
through `ole32.CoCreateGuid` and `rpcrt4.UuidCreate`. The controls check
the two generated structures, error on a null destination, preserved
guard bytes and preserved last error. Synthetic identifiers have
process-local semantics and carry no global uniqueness promise.

`ole32.StringFromCLSID` writes a pointer to a braced, uppercase UTF-16
string. `rpcrt4.UuidToStringA` writes a pointer to a lowercase ASCII
string using little-endian Windows GUID fields. Both strings have their
terminators checked, and both routes preserve the source bytes and
leave the output unchanged when the source is null.

The frozen callbacks emit a constant or pseudorandom GUID. The frozen
COM formatter allocates output storage without populating it, and the
frozen RPC formatter writes inline bytes using a different byte order.
The eight contracts record the bounded model as an intentional change
on both guest architectures.

See Microsoft's [COM GUID contract](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-cocreateguid)
and [RPC string allocation contract](https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-uuidtostringa).
