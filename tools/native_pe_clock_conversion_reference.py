"""Observe frozen clock conversions with literal host-clock dependencies."""

import ast
import datetime
from functools import cache
import hashlib
import json
import struct
from types import MethodType, SimpleNamespace

from native_pe_clock_conversion_controls import PERSONA, cases, program
from native_pe_crt_string_reference import Guest, INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_winstrings import templates


KERNEL32 = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
WINMM = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/winmm.py'


class FrozenDateTime:
    @staticmethod
    def now(zone):
        return datetime.datetime.fromisoformat(PERSONA['clock_utc']).astimezone(zone)


class FileTime:
    def __init__(self, _):
        self.dwLowDateTime = self.dwHighDateTime = 0

    def get_bytes(self):
        return struct.pack('<II', self.dwLowDateTime & 0xffffffff, self.dwHighDateTime & 0xffffffff)


@cache
def callbacks():
    inventory = json.loads(INVENTORY.read_bytes())['sources']

    def read(path):
        source = (ROOT / path).read_bytes()
        assert hashlib.sha256(source).hexdigest() == inventory[path]
        return source

    source = read(KERNEL32)
    kernel = functions(KERNEL32, source, {'GetSystemTimes', 'GetSystemTimeAsFileTime',
                                        'SystemTimeToFileTime'},
                       {'datetime': SimpleNamespace(datetime=FrozenDateTime, timezone=datetime.timezone)})
    constructor_value, = [
        ast.literal_eval(node.value) for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Attribute) and node.targets[0].attr == 'tick_counter'
    ]
    multimedia = functions(WINMM, read(WINMM), {'timeGetTime'},
                           {'time': SimpleNamespace(monotonic=lambda: 90210.125)})['timeGetTime']
    return kernel, constructor_value, multimedia


class ClockGuest(Guest):
    k32types = SimpleNamespace(FILETIME=FileTime)

    def __init__(self, case, image):
        super().__init__(case, image)
        kernel, self.tick_counter, _ = callbacks()
        self.GetSystemTimeAsFileTime = MethodType(kernel['GetSystemTimeAsFileTime'], self)
        self.width = case['width']

    def get_ptr_size(self):
        return self.width

    def get_bytes(self, obj):
        return obj.get_bytes()


def observations(root):
    headers = templates(root)
    kernel, _, multimedia = callbacks()
    for name, case in cases():
        image, expected = program(case, headers[case['width']])
        guest = ClockGuest(case, image)
        callback = kernel.get(case['export'], multimedia)
        observed = []
        for vector in expected:
            failure = None
            try:
                result = int(callback(guest, guest, vector['arguments'].copy()))
            except MemoryError:
                result, failure = None, 'inaccessible guest buffer'
            observed.append(dict(result=result, last_error=POISON, failure=failure,
                memory=[(address, guest.mem_read(address, len(raw) // 2).hex())
                        for address, raw in vector['memory']]))
        yield dict(case=name, expected=expected, observed=observed)
