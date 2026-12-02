# Frozen CRT string unit contracts

The submitted x86 and x64 programs exercise 21 MSVCRT exports
through the cdecl bindings. They check lengths, comparisons,
character and substring searches, copies, concatenation, and
accepted or rejected character spans. Return pointers are checked
at guest pointer width. Buffer checks include untouched bytes
after the written range.

The pinned registry identifies which functions use the baseline
MSVCRT bodies and which use the installed CRT extension. The
reference executes those callbacks against the same input bytes.
The Rust profile keeps several deliberate improvements. Narrow
and wide length functions count bytes and UTF-16 units respectively.
Search returns the address of the matching byte or code unit.
Comparison uses the first differing unit and respects the supplied
count. Copy and concatenation retain guest bytes and isolated
UTF-16 surrogates. Counted copies pad short inputs and leave bytes
past the destination extent intact.

Every spelling has a denied-pointer control. The Rust worker
reports a terminal error without a guest return. The frozen
character searches and spans can return zero after a denied read.
The bounded copy model also refuses a zero count. The frozen
reader interprets that argument as unbounded and writes the
source string. The existing Rust behavior decision applies to
these observed differences.

The qualifier covers 42 x86/x64 binding rows, including 88
contained controls for successful and refused operations.
