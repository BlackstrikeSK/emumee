# Frozen MSVCRT floating-point contracts

This proof qualifies `msvcrt.floor`, `msvcrt.pow` and `msvcrt.sin` for both
architectures. It reuses the existing independent 143-vector frozen reference
and the 22 submitted floating-point controls in the M2 ABI replay.

The comparison checks the exact argument and return bit patterns in the
contained reports. Each successful guest also checks its own floating return
through x87 on x86 or XMM0 on x64. The cases distinguish positive and negative
zero and retain the frozen handling of invalid domains, nonfinite floor inputs,
and numerical overflow. The proof binds all six contract identities to the
release, the source validation, the raw contained outputs and the frozen inputs.

The qualification receipts are under `output/rust-pe-math-psapi-20261126/`.
