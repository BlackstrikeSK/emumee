# UTC conversion and multimedia uptime

The calendar conversion uses the supplied UTC fields, ignores the
weekday field, and preserves milliseconds. Its calendar supports
1601 through 9999, matching the existing bounded date conversion.
The controls check the FILETIME epoch, a valid leap day, an invalid
century leap day, and inaccessible pointers. The frozen implementation
substituted host time for the supplied fields. See
[SystemTimeToFileTime](https://learn.microsoft.com/windows/win32/api/timezoneapi/nf-timezoneapi-systemtimetofiletime).

The three system accounting outputs retain the frozen synthetic tick
sequence. The runtime validates all requested ranges before changing
any bytes or advancing that counter. A caller can omit any output.

The multimedia counter returns the milliseconds elapsed on the guest
clock, with a DWORD wrap. A contained test crosses the wrap using
guest sleep. The frozen callback observed the host's monotonic clock.
See [timeGetTime](https://learn.microsoft.com/en-us/windows/win32/api/timeapi/nf-timeapi-timegettime).
