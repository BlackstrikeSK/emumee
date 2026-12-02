# Guest calendar and CRT service contracts

The UTC and local calendar queries write the Windows 16-byte SYSTEMTIME
layout. Both use the same guest clock as FILETIME, the performance counter
and tick count. The controls seed a UTC time just after midnight and
apply a negative offset that moves the local date to the previous day.
They check both tick widths across the 32-bit wrap and verify that the
counter and FILETIME stay within the modeled interval.

The ordinary and dynamic time-zone queries use the validated persona's
Windows time-zone label and fixed offset. The controls check every byte
of the 172-byte and 432-byte output and the guard immediately following
it. Both the kernel32 and API-set routes return the fixed-offset state
and distinguish a null output from an inaccessible one.

The frozen CompareFileTime callback casts both arguments through the
same mutable structure, which causes its comparisons to return equality.
The Rust contract compares the two original unsigned values.
FileTimeToSystemTime retains milliseconds and encodes Sunday as weekday
zero. It rejects a missing output. The two performance queries return
FALSE and ERROR_NOACCESS for inaccessible output.

The narrow and private API-set folded comparisons use ASCII case folding
over all requested bytes, including embedded NULs, and accept the frozen
32 MiB bound in 64 KiB chunks. The controls compare equal first chunks
and differing bytes in the next chunk. The two-argument wide tokenizer
keeps the continuation for the calling guest thread and resets it on a
failed scan. The single-byte conversion writes two output bytes for
invariant ASCII and reports failure for unsupported or inaccessible
input without publishing output.

The two CRT date and time functions derive their output from the local
guest clock. The frozen callbacks wrote constant text. Both locale
functions use the configured locale, keep category state in the guest
process, and return stable width-specific buffers. They accept the
modeled selectors and stop the guest on an unsupported explicit locale.

The x86 and x64 controls through the contained CLI cover 44 exact
function identities. Sixteen record intentional behavioral changes and
28 have matching bounded model observations. The sealed proof binds the
same-build package, configured persona, compiled test images, report
events, pinned frozen callbacks and guest-checked output bytes.
