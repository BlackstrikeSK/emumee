# Kernel32 MulDiv

The x86 and x64 guests submit the exact `kernel32.MulDiv` import.
The three signed operands have 32 bits each. The model calculates a
wide intermediate product, rounds to the nearest integer with ties
away from zero, and returns the signed result as a 32-bit value.
The controls include upper bits in x64 inputs, negative divisors,
ties, boundary products, a zero denominator and overflow.

The native compatibility sample also found that a nonzero product
using an `INT_MIN` multiplicand returns failure, even when the quotient
would fit. A zero multiplicand still produces zero with a nonzero
denominator. The revised helper matched 6,331 native vectors, including
these cases. The contained probes check the guest's last error remains
unchanged. The pinned callback truncates a floating quotient and returns
zero for a zero denominator.

See the [Microsoft MulDiv contract](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-muldiv).
