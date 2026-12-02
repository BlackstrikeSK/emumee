"""Compile bounded Windows calendar conversion and uptime controls."""

import datetime as dt
import struct

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed


PERSONA = {'clock_utc': '2025-03-04T05:06:07Z', 'utc_offset_minutes': -360, 'uptime_ms': 0xfffffff6}
EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
FILL = b'\xa5' * 16


def cases():
    for width, architecture in ((4, 'x86'), (8, 'x64')):
        for module, export in (('kernel32', 'SystemTimeToFileTime'), ('kernel32', 'GetSystemTimes'),
                               ('winmm', 'timeGetTime')):
            yield f'{architecture}-{export}', dict(width=width, architecture=architecture, module=module, export=export)


def program(case, header):
    export = case['export']
    helpers = ('SetLastError', 'GetLastError')
    if export == 'timeGetTime':
        helpers += ('Sleep',)
    probe = Probe(case, header, helpers=helpers)
    calls = []

    def check(arguments, result, error=POISON, memory=()):
        probe.call(0, [POISON])
        probe.call(len(helpers), arguments)
        probe.expect(result)
        probe.call(1, [])
        probe.expect(error)
        for address, data in memory:
            for offset in range(0, len(data), 4):
                read_dword(probe, address + offset, int.from_bytes(data[offset:offset + 4], 'little'))
        calls.append(dict(arguments=arguments, result=result, last_error=error,
                          memory=[(address, data.hex()) for address, data in memory]))

    def value(ticks):
        return packed(ticks, 8) + FILL[8:]

    if export == 'SystemTimeToFileTime':
        destination = probe.blob(FILL)
        epoch = probe.blob(struct.pack('<8H', 1601, 1, 65535, 1, 0, 0, 0, 0))
        leap = probe.blob(struct.pack('<8H', 2000, 2, 7, 29, 23, 59, 59, 999))
        invalid = probe.blob(struct.pack('<8H', 1900, 2, 1, 29, 0, 0, 0, 0))
        ticks = (dt.datetime(2000, 2, 29, 23, 59, 59, 999000, tzinfo=dt.timezone.utc)
                 - EPOCH) // dt.timedelta(microseconds=1) * 10
        check([epoch, destination], 1, memory=[(destination, value(0))])
        check([leap, destination], 1, memory=[(destination, value(ticks))])
        check([invalid, destination], 0, 87, [(destination, value(ticks))])
        check([0, destination], 0, 87, [(destination, value(ticks))])
        check([1, destination], 0, 998, [(destination, value(ticks))])
        check([epoch, 0], 0, 87)
        check([epoch, 1], 0, 998)
    elif export == 'GetSystemTimes':
        idle, kernel, user = [probe.blob(FILL) for _ in range(3)]
        check([idle, kernel, user], 1, memory=[(output, value(86_400_000)) for output in (idle, kernel, user)])
        check([0, 0, 0], 1)
        check([idle, 1, user], 0, 998, [(idle, value(86_400_000)), (user, value(86_400_000))])
        check([idle, 0, user], 1, memory=[(idle, value(106_400_000)), (user, value(106_400_000))])
    else:
        check([], PERSONA['uptime_ms'])
        probe.call(2, [24])
        check([], 14)
    return probe.finish(), calls
