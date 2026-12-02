# Guest temporary path contracts

The temporary-path query resolves the current process's TMP, TEMP and
USERPROFILE values in that order. The fixture supplies all three and
checks the exact trailing separator, output bytes and character count.
Insufficient space leaves the output unchanged. A relative environment
path returns error 87 and allows the guest to continue.

The temporary-file-name query uses the first three prefix characters
and the low word of a supplied unique number. That form returns the
name without creating a file. A request for an automatically chosen
name creates an empty file in the existing guest directory. The
controls verify consecutive unique names, file visibility, and the
absence of a created file after a denied output write. The frozen
callback generated a name from host time and returned its length.

The tests pass ordinary, boundary and denied inputs through the
contained CLI on x86 and x64. They use synthetic environment overrides
and guest files inside the owned virtual filesystem.
