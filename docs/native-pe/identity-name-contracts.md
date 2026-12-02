# Guest computer and user names

The controls use a configured computer name, DNS domain and user
name. Narrow queries use CP1252 and wide queries use UTF-16. The
computer-name calls report the copied count excluding NUL. The
user-name count includes NUL. The tests verify the exact bytes and
returned counts and distinguish small buffers, missing pointers and
inaccessible input or output.

The extended computer-name controls exercise all eight formats for a
domain and for a workgroup. The workgroup's DNS domain is empty.
Both kernel32 and the frozen system-information API set use the same
configured guest identity. None of the fixtures starts a network
operation.
