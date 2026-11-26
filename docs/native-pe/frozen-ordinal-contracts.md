# Ordinal imports in generated guest DLLs

The generated user providers previously assigned ordinal slots in alphabetical
order. The existing IAT and `GetProcAddress` paths both read that generated
export directory. This made `msi32 #29` fail admission and resolved `sfc #2`
to `SfcIsFileProtected`, which has a different ABI from the frozen
`SfcTerminateWatcherThread` declaration. Raw synthetic guest runs reproduced
both problems on x86 and x64.

The provider and dispatcher now use the same pinned ordinal declarations from
the native API inventory. For modules with reviewed ordinals, other names go
above the reviewed range. Missing low slots stay empty. The existing layout
continues to apply to providers without reviewed ordinals, and submitted DLLs
retain their own PE export tables.

The source regression checks each reviewed ordinal against the corresponding
name and dispatcher binding on both architectures. The contained proof adds
eight controls for the frozen MSI and SFC return-only handlers. Each guest
imports the actual ordinal, preserves last error and an unchanged 64 KiB
allocation, and probes both the number and name with `GetProcAddress`.
Eight separate controls verify the existing explicit stop on adjacent unknown
ordinals. Neither handler implements installer or system-file-protection effects.

The four new claims cover these two placeholder ordinals across x86 and x64.
The other ordinal declarations gain loader routing coverage and retain their
existing semantic status.
