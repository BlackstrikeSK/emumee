"""Compile harmless calendar and monotonic-clock tests for both Win32 ABIs."""

import datetime as dt
import struct

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed


TZ = 'api-ms-win-core-timezone-l1-1-0'
CLOCK = {'clock_utc': '2025-03-04T05:06:07Z', 'utc_offset_minutes': -360,
         'timezone': 'Fixture Standard Time', 'uptime_ms': 0x100000030}
UTC = dt.datetime.fromisoformat(CLOCK['clock_utc'])
EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
TICKS = (UTC - EPOCH) // dt.timedelta(microseconds=1) * 10
FILL = b'\xa5' * 4


def cases():
    for width, architecture in ((4, 'x86'), (8, 'x64')):
        for export in ('GetSystemTime', 'GetLocalTime', 'GetTimeZoneInformation', 'GetDynamicTimeZoneInformation',
                       'CompareFileTime', 'FileTimeToSystemTime', 'GetTickCount', 'GetTickCount64',
                       'GetSystemTimeAsFileTime', 'GetSystemTimePreciseAsFileTime',
                       'QueryPerformanceCounter', 'QueryPerformanceFrequency'):
            timezone = export.endswith('TimeZoneInformation')
            modules = ('kernel32', TZ) if timezone else ('kernel32',)
            profiles = ('layout', 'denied') if timezone else ('ordinary',)
            for module in modules:
                for profile in profiles:
                    yield f'{architecture}-{module}-{export}-{profile}', dict(
                        module=module, export=export, architecture=architecture, width=width, profile=profile)


def system_time(when):
    return struct.pack('<8H', when.year, when.month, (when.weekday() + 1) % 7, when.day,
                       when.hour, when.minute, when.second, when.microsecond // 1000)


def zone_layout(dynamic):
    data = bytearray(432 if dynamic else 172)
    struct.pack_into('<i', data, 0, -CLOCK['utc_offset_minutes'])
    label = CLOCK['timezone'].encode('utf-16-le')
    data[4:4 + len(label)] = label
    if dynamic:
        data[172:172 + len(label)] = label
        data[428] = 1
    return bytes(data)


def program(case, header):
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    export = case['export']
    calls = []

    def check(arguments, result, last_error=POISON, memory=(), range64=None):
        probe.call(0, [POISON])
        probe.call(2, arguments)
        if result is not None:
            full_width = export == 'GetTickCount64'
            probe.expect(result, pointer=full_width)
            if full_width and not probe.wide:
                probe.code += b'\x81\xfa' + packed(result >> 32, 4) + bytes.fromhex('7401cc')
        probe.call(1, [])
        probe.expect(last_error)
        for address, data in memory:
            for offset in range(0, len(data), 4):
                dword = int.from_bytes(data[offset:offset + 4], 'little')
                read_dword(probe, address + offset, dword)
        if range64:
            address, low, high = range64
            # The expected interval is far from a low-dword rollover.
            assert low >> 32 == high >> 32
            read_dword(probe, address + 4, low >> 32)
            probe.code += b'\xa1' + packed(address, probe.width)
            probe.code += b'\x3d' + packed(low, 4) + bytes.fromhex('7301cc')
            probe.code += b'\x3d' + packed(high, 4) + bytes.fromhex('7601cc')
        calls.append(dict(arguments=arguments, result=result, last_error=last_error,
                          memory=[(address, data.hex()) for address, data in memory], range64=range64))

    if export.endswith('TimeZoneInformation'):
        if case['profile'] == 'denied':
            check([0], 0xffffffff, 87)
            check([1], 0xffffffff, 998)
        else:
            data = zone_layout(export.startswith('GetDynamic'))
            destination = probe.base + 0x3600
            probe.write(0x3600, FILL * (len(data) // 4 + 1))
            check([destination], 0, 0, [(destination, data + FILL)])
    elif export in ('GetSystemTime', 'GetLocalTime'):
        destination = probe.blob(FILL * 5)
        when = UTC if export == 'GetSystemTime' else UTC + dt.timedelta(minutes=CLOCK['utc_offset_minutes'])
        check([destination], None, memory=[(destination, system_time(when) + FILL)])
        check([0], None)
    elif export in ('GetTickCount', 'GetTickCount64'):
        result = CLOCK['uptime_ms'] & ~15
        check([], result if export == 'GetTickCount64' else result & 0xffffffff)
    elif export == 'CompareFileTime':
        lower = probe.blob(packed(TICKS, 8))
        greater = probe.blob(packed(TICKS + 1, 8))
        check([lower, lower], 0)
        check([lower, greater], 0xffffffff)
        check([greater, lower], 1)
    elif export == 'FileTimeToSystemTime':
        destination = probe.blob(FILL * 5)
        source_time = UTC.replace(microsecond=456700)
        source = probe.blob(packed(TICKS + 4_567_000, 8))
        check([source, destination], 1, memory=[(destination, system_time(source_time) + FILL)])
        check([source, 0], 0, 87)
    else:
        destination = probe.blob(FILL * 3)
        if export == 'QueryPerformanceFrequency':
            check([destination], 1, memory=[(destination, packed(10_000_000, 8) + FILL)])
            check([0], 0, 998)
        elif export == 'QueryPerformanceCounter':
            start = CLOCK['uptime_ms'] * 10_000
            check([destination], 1, memory=[(destination + 8, FILL)],
                  range64=(destination, start + 10, start + 1000))
            check([0], 0, 998)
        else:
            check([destination], None, memory=[(destination + 8, FILL)],
                  range64=(destination, TICKS + 10, TICKS + 1000))
            check([0], None)
    return probe.finish(), calls
