# Native pointer and heap-information queries

The frozen `IsBadReadPtr` and `IsBadWritePtr` handlers ask whether the first
and last byte are mapped or reserved. They accept a range with a hole between
the endpoints and do not distinguish read-only, writable or inaccessible
pages. The retained Rust model checks permission across the whole range and
keeps the frozen null, zero-length and last-error behavior.

The frozen `HeapSetInformation` handler returns one without inspecting its
arguments. The retained Rust model checks the supplied heap, the supported
information class and the class-specific buffer shape. Successful requests
leave the modeled heap unchanged and clear last error. Invalid requests
return zero and set error 87.

The existing acceptance policy covers these documented improvements. The
qualifier executes the frozen callback bodies against a bounded mapping
model, then checks the x86 and x64 submitted guest calls against explicit
expectations for Rust. The six guests make 62 target calls, including mapped
endpoints around a gap, protected memory, a restored mapping, invalid heap
information and successful controls. The checker compares the input and
result binding, untouched 64 KiB memory artifact, last error and worker cleanup
for each guest.
