"""Observe the pinned legacy fixed-clock and file-time callbacks."""

import ast
import datetime
from functools import cache
import hashlib
import json
import struct
from types import SimpleNamespace

from native_pe_clock_controls import CLOCK, cases, program
from native_pe_crt_string_reference import Guest, INVENTORY, ROOT, functions
from native_pe_semantic_winstrings import templates


CLOCK_SOURCE = 'src/emumee/clock.py'
KERNEL32 = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
CAST_SOURCES = {
    '.venv/Lib/site-packages/speakeasy/winenv/api/api.py':
        '20e27073f1601f44421c57fcfa56c8858716c440dc802359c2a65ea4e67076df',
    '.venv/Lib/site-packages/speakeasy/struct.py':
        '0feb866fdb6e75b0417a7dd71a4a1720b493f507d5a5dc310c20f877ec0bd7c5',
}
HOOKS = {
    'GetTickCount': 'tick',
    'GetTickCount64': 'tick64',
    'GetSystemTime': 'system_time',
    'GetLocalTime': 'local_time',
    'GetSystemTimeAsFileTime': 'file_time',
    'GetSystemTimePreciseAsFileTime': 'file_time',
    'GetTimeZoneInformation': 'time_zone',
    'GetDynamicTimeZoneInformation': 'dynamic_time_zone',
    'QueryPerformanceCounter': 'performance_counter',
    'QueryPerformanceFrequency': 'performance_frequency',
}


@cache
def callbacks():
    sources = json.loads(INVENTORY.read_bytes())['sources']
    for path, digest in CAST_SOURCES.items():
        assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest

    def read(name):
        source = (ROOT / name).read_bytes()
        assert hashlib.sha256(source).hexdigest() == sources[name]
        return source

    methods = {'__init__', '_write_systemtime', '_sync_shared_data', '_observe', 'advance_microseconds',
               '_time_zone_result', 'filetime_ticks', *HOOKS.values()}
    clock_class, = [node for node in ast.parse(read(CLOCK_SOURCE)).body
                    if isinstance(node, ast.ClassDef) and node.name == 'VirtualClock']
    clock_class.body = [node for node in clock_class.body if node.name in methods]
    assert {node.name for node in clock_class.body} == methods
    environment = {'dt': datetime, 'struct': struct}
    exec(compile(ast.Module(body=[clock_class], type_ignores=[]), CLOCK_SOURCE, 'exec'), environment)
    return environment['VirtualClock'], functions(
        KERNEL32, read(KERNEL32), {'CompareFileTime', 'FileTimeToSystemTime'}, {'datetime': datetime})


class SystemTime:
    def __init__(self, _):
        self.wMilliseconds = 0

    def get_bytes(self):
        return struct.pack('<8H', self.wYear, self.wMonth, self.wDayOfWeek, self.wDay,
                           self.wHour, self.wMinute, self.wSecond, self.wMilliseconds)


class FileTime:
    def __init__(self, _):
        self.dwLowDateTime = self.dwHighDateTime = 0


class ClockGuest(Guest):
    k32types = SimpleNamespace(SYSTEMTIME=SystemTime, FILETIME=FileTime)

    def __init__(self, case, image):
        super().__init__(case, image)
        self.pointer_width = case['width']
        self.last_error = 0

    def get_ptr_size(self):
        return self.pointer_width

    def mem_cast(self, result, address):
        # The pinned EmuStruct.cast mutates and returns this same instance.
        result.dwLowDateTime, result.dwHighDateTime = struct.unpack('<II', self.mem_read(address, 8))
        return result

    def set_last_error(self, error):
        self.last_error = error


def observations(root):
    clock, baseline = callbacks()
    headers = templates(root)
    for name, case in cases():
        image, expected = program(case, headers[case['width']])
        guest = ClockGuest(case, image)
        time = clock(CLOCK)
        actual = []
        export = case['export']
        for call in expected:
            guest.last_error = 0x12345678
            arguments = call['arguments']
            if export in HOOKS:
                result = getattr(time, HOOKS[export])(guest, export, None, arguments)
            else:
                result = baseline[export](guest, guest, arguments)
                result = int(result) & 0xffffffff
            memory = [(address, guest.mem_read(address, len(data) // 2).hex())
                      for address, data in call['memory']]
            captured = None if call['range64'] is None else int.from_bytes(
                guest.mem_read(call['range64'][0], 8), 'little')
            actual.append(dict(result=result, last_error=guest.last_error, memory=memory, range64=captured))
        yield dict(case=name, expected=expected, observed=actual)
