# Frozen version-condition mask packing

The Kernel32 and ntdll controls compare the full result against the
effective frozen CPU hook and its version-condition helper. The guest
checks EDX and EAX on x86 and RAX on x64. Existing mask bits are preserved,
the highest type bit selects the slot, and a valid slot sets the high-bit
marker even when the condition is zero.

The controls cover combined type bits, accumulated state, the slot at
bit 60, a type mask of zero and out-of-bounds slots. All calls preserve
last error. This family covers the four version-condition mask identities.
