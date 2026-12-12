"""Self-checking kernel32 NLS guests: MultiByteToWideChar, LCMapStringA/W/Ex and GetStringTypeA.

Each call writes into its own output region, which the image prefills with 'Q'. After the call the guest
checks the result, the last error and every byte of the region (the capacity plus a guard), so a call that
writes too much, too little or the wrong units fails. Full-table calls feed all 256 bytes of a code page, or
256 consecutive UTF-16 units, through one call.

Every expected value is what the installed Windows produces: native_pe_nls_measure.py measures each call and
pins the results below as EXPECTED, and the guests' native twins exit 1 on the installed x86 and x64
libraries. Some results depend on what ran earlier in the process (Windows loads its sort tables once), so
each guest's calls are measured in a process of their own. The contained profile's ANSI and OEM code pages
are 1252 and 437, so CP_ACP, CP_THREAD_ACP and the default locales see only ASCII text, CP_OEMCP sees only a
byte that 437 and the host's OEM code page agree on, and every other locale is one whose ANSI code page is
1252 on any Windows.
"""
import struct

from native_pe_format_scripts import FormatScript, twin  # noqa: F401  (the twin calls ExitProcess(eax))
from native_pe_script_guest import POISON
from native_pe_winstrings_guest import packed

EXPORTS = {
    'MultiByteToWideChar': dict(argc=6, parts=4),
    'LCMapStringA': dict(argc=6, parts=2),
    'LCMapStringW': dict(argc=6, parts=5),
    'LCMapStringEx': dict(argc=9, parts=3),
    'GetStringTypeA': dict(argc=5, parts=2),
}
IMPORTS = tuple(EXPORTS)

LOWERCASE, UPPERCASE = 0x100, 0x200
CP_UTF8, STRICT = 65001, 8
ALL_BYTES = bytes(range(256))


class Src:
    """Input bytes placed in the image."""

    def __init__(self, raw):
        self.raw = bytes(raw)


class Out:
    """An output region of `size` bytes plus a guard, prefilled with 'Q' and checked byte for byte."""

    def __init__(self, size):
        self.size = size


class InPlace:
    """An output region whose first bytes are the input; the call gets the region as source and destination."""

    def __init__(self, raw, size):
        self.raw, self.size = bytes(raw), size


def a(text):
    return Src(text.encode('latin-1') + b'\0')


def w(text):
    return Src(text.encode('utf-16-le') + b'\0\0')


def pairs(*values):
    return Src(struct.pack(f'<{len(values)}H', *values))


def units(first, count=256):
    return Src(b''.join(struct.pack('<H', first + index) for index in range(count)))


def region_size(size):
    """Region bytes: the capacity plus at least a four-byte guard, rounded to whole dwords."""
    return (size + 4 + 3) // 4 * 4


# Calls: (arguments...). Integers are passed as 32-bit values (a count or capacity of -1 is 0xFFFFFFFF).
def mb(page, flags, source, count, destination, capacity):
    return ('MultiByteToWideChar', page, flags, source, count, destination, capacity)


def lcmap(export, locale, flags, source, count, destination, capacity, *extra):
    return (export, locale, flags, source, count, destination, capacity, *extra)


def ex(name, flags, source, count, destination, capacity, version=0, reserved=0, handle=0):
    locale = None if name is None else w(name)
    return ('LCMapStringEx', locale, flags, source, count, destination, capacity, version, reserved, handle)


def ctype(locale, kind, source, count, destination):
    return ('GetStringTypeA', locale, kind, source, count, destination)


UTF8_SEQUENCES = (
    b'a\xc3\xa9\xe4\xb8\xad\xf0\x9f\x98\x80', b'\x80', b'\xc0\x80', b'\xc2\x41', b'\xe0\x80\x80', b'\xe0\xa0',
    b'\xe0\xa0\x80', b'\xed\xa0\x80', b'\xed\xa0', b'\xf0\x80\x80\x80', b'\xf0\x90\x80\x41', b'\xf4\x8f\xbf\xbf',
    b'\xf4\x90\x80\x80', b'\xf8\x88\x80\x80\x80', b'\xe1\x80\xc2\xa9', b'\xed\xa0\x80\xed\xb0\x80',
    b'\xc3\xa9\x80', b'\xef\xbf\xbf', b'a\xffb', b'a\xc3',
)

W_RANGES = {2: (0x0000, 0x0100, 0x0300, 0x0400), 3: (0x0500, 0x1000, 0x1e00, 0x1f00),
            4: (0x2100, 0x2c00, 0xff00, 0x0200), 5: (0x2400, 0xa600, 0xa700, 0xd800)}


def plan(export, part):
    """The calls of one guest, in order."""
    if export == 'MultiByteToWideChar':
        if part == 1:
            return [
                mb(0, 0, a('abc'), -1, Out(16), 8),
                mb(0, 0, a('abc'), 3, Out(16), 8),
                mb(0, 0, a('abc'), -1, None, 0),
                mb(0, 0, a('abc'), -1, Out(4), 2),
                mb(0, 0, a('abc'), 0, Out(16), 8),
                mb(0, 0, None, 3, Out(16), 8),
                mb(0, 0, a('abc'), -1, Out(16), -1),
                mb(0, 0, a('abc'), -2, Out(16), 8),
                mb(0, 0, a('abc'), 3, None, 4),
                mb(0, 0x100, a('abc'), 3, Out(16), 8),
                mb(0, 1, a('abc'), 3, Out(16), 8),
                mb(1252, 3, a('abc'), 3, Out(16), 8),
                mb(1252, STRICT, a('a\x81'), 2, Out(16), 8),
                mb(1252, 0, Src(b'a\0b'), 3, Out(16), 8),
                mb(1252, 0, a('\x80\xe9\x9f\x81'), 4, Out(16), 8),
                mb(437, 0, a('\x80\xe9\xff'), 3, Out(16), 8),
                mb(850, 0, a('\x80\xe9\xff'), 3, Out(16), 8),
                mb(1, 0, a('\x82'), 1, Out(16), 8),
                mb(3, 0, a('abc'), 3, Out(16), 8),
                mb(1252, 0, InPlace(b'abc', 16), 3, 'same', 8),
            ]
        if part == 2:
            return [mb(CP_UTF8, 0, Src(raw), len(raw), Out(32), 16) for raw in UTF8_SEQUENCES[:14]]
        if part == 3:
            calls = [mb(CP_UTF8, 0, Src(raw), len(raw), Out(32), 16) for raw in UTF8_SEQUENCES[14:]]
            return calls + [
                mb(CP_UTF8, 0, Src(UTF8_SEQUENCES[0] + b'\0'), -1, Out(32), 16),
                mb(CP_UTF8, STRICT, a('a\xffb'), 3, Out(16), 8),
                mb(CP_UTF8, STRICT, a('a\xffb'), 3, None, 0),
                mb(CP_UTF8, 0x80, a('abc'), 3, Out(16), 8),
                mb(CP_UTF8, 1, a('abc'), 3, Out(16), 8),
                mb(CP_UTF8, 2, a('abc'), 3, Out(16), 8),
                mb(CP_UTF8, 0, a('abc'), -1, Out(6), 3),
                mb(CP_UTF8, STRICT, a('\xc3\xa9'), 2, Out(16), 8),
            ]
        table = Src(ALL_BYTES)
        return [mb(1252, 0, table, 256, Out(512), 256), mb(437, 0, table, 256, Out(512), 256),
                mb(850, 0, table, 256, Out(512), 256), mb(1252, STRICT, table, 256, Out(512), 256)]
    if export == 'LCMapStringA':
        if part == 1:
            return [
                # Both case flags fail before the sort tables load, so the surrogate mapping loads them.
                lcmap(export, 0x409, LOWERCASE | UPPERCASE | 1, a('abc'), 3, Out(16), 16),
                lcmap('LCMapStringW', 0x409, UPPERCASE, pairs(0xd801, 0xdc28), 2, Out(16), 8),
                lcmap(export, 0x409, UPPERCASE, a('abC1\xe9\xff'), -1, Out(16), 16),
                lcmap(export, 0x409, LOWERCASE, a('ABc1\xc9\x8a'), 6, Out(16), 16),
                lcmap(export, 0x409, UPPERCASE, a('abc'), -1, None, 0),
                lcmap(export, 0x409, UPPERCASE, a('abc'), -1, Out(2), 2),
                lcmap(export, 0x409, 0, a('abc'), -1, Out(16), 16),
                lcmap(export, 0x409, UPPERCASE, a('abc'), 0, Out(16), 16),
                lcmap(export, 0x409, UPPERCASE, None, 3, Out(16), 16),
                lcmap(export, 0x409, UPPERCASE, a('abc'), -1, Out(16), -1),
                lcmap(export, 0x409, UPPERCASE, a('abc'), 3, None, 4),
                lcmap(export, 0x409, UPPERCASE, a('\x9a\x9c\xe0'), 3, Out(16), 16),
                lcmap(export, 0x409, LOWERCASE | UPPERCASE, a('abc'), 3, Out(16), 16),
                lcmap(export, 0x409, 1, a('abc'), 3, Out(16), 16),
                lcmap(export, 0x409, UPPERCASE | 1, a('abc'), 3, Out(16), 16),
                lcmap(export, 0x409, 0x80000000, a('abc'), 3, Out(16), 16),
                lcmap(export, 0x400, UPPERCASE, a('abc'), -1, Out(16), 16),
                lcmap(export, 0x800, LOWERCASE, a('ABC'), -1, Out(16), 16),
                lcmap(export, 0, UPPERCASE, a('abc'), -2, Out(16), 16),
                lcmap(export, 0x407, UPPERCASE, InPlace(b'abc', 16), 3, 'same', 16),
                # LCMapStringA clears the last error on success once it maps 129 bytes or more.
                lcmap(export, 0x409, UPPERCASE, Src(b'a' * 128), 128, Out(132), 132),
                lcmap(export, 0x409, UPPERCASE, Src(b'a' * 129), 129, Out(132), 132),
                lcmap(export, 0x409, LOWERCASE, a('A' * 127), -1, Out(132), 132),
                lcmap(export, 0x409, LOWERCASE, a('A' * 128), -1, Out(132), 132),
                lcmap(export, 0x409, UPPERCASE, Src(b'a' * 129), 129, None, 0),
                lcmap(export, 0x409, UPPERCASE, Src(b'a' * 129), 129, Out(8), 8),
            ]
        table = Src(ALL_BYTES)
        # A case flag with an invalid companion loads the sort tables before it fails.
        return [lcmap(export, 0x409, 0x80000200, a('abc'), 3, Out(16), 16),
                lcmap('LCMapStringW', 0x409, UPPERCASE, pairs(0xd801, 0xdc28), 2, Out(16), 8),
                lcmap(export, 0x409, UPPERCASE, table, 256, Out(256), 256),
                lcmap(export, 0x409, LOWERCASE, table, 256, Out(256), 256),
                lcmap(export, 0x40c, UPPERCASE, table, 256, Out(256), 256),
                lcmap(export, 0x7f, LOWERCASE, table, 256, Out(256), 256)]
    if export == 'LCMapStringW':
        if part == 1:
            return [
                # Flag sets without a case flag fail before the sort tables load; the first mapping that
                # meets a surrogate loads them and clears the last error, and later ones leave it alone.
                lcmap(export, 0x409, 1, pairs(0xd801, 0xdc00), 2, Out(32), 16),
                lcmap(export, 0x409, 0x80000000, pairs(0xd801, 0xdc00), 2, Out(32), 16),
                lcmap(export, 0x409, 0, pairs(0xd801, 0xdc00), 2, Out(32), 16),
                lcmap(export, 0x409, LOWERCASE, pairs(0xd801, 0xdc00, 0x41), 3, Out(32), 16),
                lcmap(export, 0x409, UPPERCASE, pairs(0xd801, 0xdc28, 0xdc00, 0x61, 0xd801), 5, Out(32), 16),
                lcmap(export, 0x409, UPPERCASE, pairs(0xd801, 0xdc4f, 0xd801, 0xdc50, 0xd83a, 0xdd22, 0), -1,
                      Out(32), 16),
                lcmap(export, 0x409, UPPERCASE, w('abC1\xe9'), -1, Out(32), 16),
                lcmap(export, 0x409, LOWERCASE, w('ABc1\xc9'), 5, Out(32), 16),
                lcmap(export, 0x409, UPPERCASE, w('abc'), -1, None, 0),
                lcmap(export, 0x409, UPPERCASE, w('abc'), -1, Out(4), 2),
                lcmap(export, 0x409, 0, w('abc'), -1, Out(32), 16),
                lcmap(export, 0x409, UPPERCASE, w('abc'), 0, Out(32), 16),
                lcmap(export, 0x409, UPPERCASE, None, 3, Out(32), 16),
                lcmap(export, 0x409, UPPERCASE, w('abc'), -1, Out(32), -1),
                lcmap(export, 0x409, UPPERCASE, w('abc'), 3, None, 4),
                lcmap(export, 0x7f, UPPERCASE, w('\xdfıǆ'), -1, Out(32), 16),
                lcmap(export, 0x409, LOWERCASE, w('İǄ'), -1, Out(32), 16),
                lcmap(export, 0x409, 0x80000000, w('abc'), -1, Out(32), 16),
                lcmap(export, 0x409, 1, w('aBc'), -1, Out(32), 16),
                lcmap(export, 0x409, UPPERCASE | 1, w('aBc'), -1, Out(32), 16),
                lcmap(export, 0x400, UPPERCASE, w('abc'), -1, Out(32), 16),
                lcmap(export, 0x800, UPPERCASE, w('abc'), -1, Out(32), 16),
                lcmap(export, 0x409, UPPERCASE, w('abc'), -2, Out(32), 16),
                lcmap(export, 0x409, UPPERCASE, InPlace('abc'.encode('utf-16-le'), 32), 3, 'same', 16),
            ]
        loader = {2: 0x80000100, 3: UPPERCASE | 1, 4: 0x80000300, 5: LOWERCASE | UPPERCASE | 1}[part]
        calls = [lcmap(export, 0x409, loader, w('abc'), -1, Out(32), 16),
                 lcmap(export, 0x409, UPPERCASE, pairs(0xd801, 0xdc28), 2, Out(32), 16)]
        for first in W_RANGES[part]:
            source = units(first)
            calls += [lcmap(export, 0x409, UPPERCASE, source, 256, Out(512), 256),
                      lcmap(export, 0x409, LOWERCASE, source, 256, Out(512), 256)]
        return calls
    if export == 'LCMapStringEx':
        if part == 1:
            return [
                ex('en-US', UPPERCASE, w('abC1\xe9'), -1, Out(32), 16),
                ex('en-US', LOWERCASE, w('ABc1\xc9'), 5, Out(32), 16),
                ex('', UPPERCASE, w('abc'), -1, Out(32), 16),
                ex(None, UPPERCASE, w('abc'), -1, Out(32), 16),
                ex('xx-YY', UPPERCASE, w('abc'), -1, Out(32), 16),
                ex('en-US', UPPERCASE, w('abc'), -1, Out(32), 16, reserved=1),
                ex('en-US', UPPERCASE, w('abc'), -1, Out(32), 16, handle=1),
                ex('en-US', UPPERCASE, w('abc'), -1, None, 0),
                ex('en-US', UPPERCASE, w('abc'), -1, Out(4), 2),
                ex('en-US', 0, w('abc'), -1, Out(32), 16),
                ex('en-US', UPPERCASE, w('abc'), 0, Out(32), 16),
                ex('en-US', UPPERCASE, None, 3, Out(32), 16),
                ex('en-US', UPPERCASE, w('abc'), -1, Out(32), -1),
                ex('en-US', 0x80000000, w('abc'), -1, Out(32), 16),
                ex('en-US', 1, w('abc'), -1, Out(32), 16),
                ex('fr-FR', UPPERCASE, w('\xdfıǆ\xe9'), -1, Out(32), 16),
                ex('de-DE', LOWERCASE, w('İǄK'), -1, Out(32), 16),
            ]
        if part == 3:
            # A short buffer still loads the sort tables, so the next surrogate leaves the last error alone.
            return [ex('en-US', LOWERCASE, pairs(0xd801, 0xdc00, 0xd801, 0xdc01), 4, Out(4), 2),
                    ex('en-US', LOWERCASE, pairs(0xd801, 0xdc00, 0xd801, 0xdc01), 4, Out(16), 8),
                    ex('en-US', UPPERCASE, pairs(0xd801, 0xdc27, 0xd801, 0xdc28), 4, Out(16), 8)]
        calls = [ex('en-US', LOWERCASE | 1, w('abc'), -1, Out(32), 16),
                 ex('en-US', LOWERCASE, pairs(0xd801, 0xdc00), 2, Out(32), 16)]
        for first in (0x0000, 0x0100, 0x0400, 0x1f00):
            source = units(first)
            calls += [ex('en-US', UPPERCASE, source, 256, Out(512), 256),
                      ex('en-US', LOWERCASE, source, 256, Out(512), 256)]
        return calls
    if export == 'GetStringTypeA':
        if part == 1:
            return [
                ctype(0x409, 1, a('aZ0 !\t\xe9\x80'), 8, Out(16)),
                ctype(0x409, 2, a('aZ0 !\t\xe9+'), 8, Out(16)),
                ctype(0x409, 4, a('aZ0 !\t\xe9+'), 8, Out(16)),
                ctype(0x409, 1, a('ab'), -1, Out(16)),
                ctype(0x409, 1, a('ab'), -2, Out(16)),
                ctype(0x409, 1, a('ab'), 0, Out(16)),
                ctype(0x409, 3, a('ab'), 2, Out(16)),
                ctype(0x409, 0, a('ab'), 2, Out(16)),
                ctype(0x409, 8, a('ab'), 2, Out(16)),
                ctype(0x409, 1, None, 2, Out(16)),
                ctype(0x409, 1, a('ab'), 2, None),
                ctype(0x409, 1, Src(b'a\0b'), 3, Out(16)),
                ctype(0x407, 2, a('\xe4\xdf'), 2, Out(16)),
                ctype(0x7f, 4, a('\xe4\xdf'), 2, Out(16)),
                ctype(0x400, 1, a('a1 '), 3, Out(16)),
            ]
        table = Src(ALL_BYTES)
        return [ctype(0x409, kind, table, 256, Out(512)) for kind in (1, 2, 4)]
    raise KeyError(export)


def key(export, part, index):
    return f'{export}/{part}/{index}'


class NlsScript(FormatScript):
    """Byte-exact region checks a dword at a time, so 512-byte tables stay inside the instruction budget."""

    def same(self, address, raw, label):
        assert len(raw) % 4 == 0, label
        expected = self.place(raw)
        save, restore, rep = bytes.fromhex('5657'), bytes.fromhex('5f5e'), bytes.fromhex('f3a7')
        if self.wide:
            load = bytes.fromhex('48be') + packed(address, 8) + bytes.fromhex('48bf') + packed(expected, 8)
        else:
            load = bytes.fromhex('be') + packed(address, 4) + bytes.fromhex('bf') + packed(expected, 4)
        code = save + load + bytes.fromhex('b9') + packed(len(raw) // 4, 4) + rep + restore
        self._branch(code, bytes.fromhex('74'), label)


def build(case, header):
    calls = plan(case['export'], case['part'])
    s = NlsScript(case, header, tuple(sorted({call[0] for call in calls} - {case['export']})))
    export, part = case['export'], case['part']
    placed = {}

    def source(value):
        if id(value) not in placed:
            placed[id(value)] = s.place(value.raw)
        return placed[id(value)]

    for index, call in enumerate(calls):
        result, error, image = EXPECTED[key(export, part, index)]
        arguments, region = [], None
        for value in call[1:]:
            if isinstance(value, Src):
                arguments.append(source(value))
            elif isinstance(value, Out):
                region = s.place(b'Q' * region_size(value.size))
                arguments.append(region)
            elif isinstance(value, InPlace):
                region = s.place(value.raw + b'Q' * (region_size(value.size) - len(value.raw)))
                arguments.append(region)
            elif value == 'same':
                arguments.append(region)
            elif value is None:
                arguments.append(0)
            else:
                arguments.append(value & 0xFFFFFFFF)
        s.call(call[0], arguments, result=result, error=error)
        if region is not None:
            s.same(region, bytes.fromhex(image), f'{len(s.calls) - 1}:{call[0]} output')
        else:
            assert image is None
    return s


# Measured on the installed Windows by native_pe_nls_measure.py: key -> (result, last error, region bytes as hex).
# BEGIN EXPECTED
EXPECTED = {
    'MultiByteToWideChar/1/0': (4, 305419896, '6100620063000000515151515151515151515151'),
    'MultiByteToWideChar/1/1': (3, 305419896, '6100620063005151515151515151515151515151'),
    'MultiByteToWideChar/1/2': (4, 305419896, None),
    'MultiByteToWideChar/1/3': (0, 122, '6100620051515151'),
    'MultiByteToWideChar/1/4': (0, 87, '5151515151515151515151515151515151515151'),
    'MultiByteToWideChar/1/5': (0, 87, '5151515151515151515151515151515151515151'),
    'MultiByteToWideChar/1/6': (0, 87, '5151515151515151515151515151515151515151'),
    'MultiByteToWideChar/1/7': (4, 305419896, '6100620063000000515151515151515151515151'),
    'MultiByteToWideChar/1/8': (0, 87, None),
    'MultiByteToWideChar/1/9': (0, 1004, '5151515151515151515151515151515151515151'),
    'MultiByteToWideChar/1/10': (3, 305419896, '6100620063005151515151515151515151515151'),
    'MultiByteToWideChar/1/11': (0, 1004, '5151515151515151515151515151515151515151'),
    'MultiByteToWideChar/1/12': (2, 305419896, '6100810051515151515151515151515151515151'),
    'MultiByteToWideChar/1/13': (3, 305419896, '6100000062005151515151515151515151515151'),
    'MultiByteToWideChar/1/14': (4, 305419896, 'ac20e90078018100515151515151515151515151'),
    'MultiByteToWideChar/1/15': (3, 305419896, 'c7009803a0005151515151515151515151515151'),
    'MultiByteToWideChar/1/16': (3, 305419896, 'c700da00a0005151515151515151515151515151'),
    'MultiByteToWideChar/1/17': (1, 305419896, 'e900515151515151515151515151515151515151'),
    'MultiByteToWideChar/1/18': (3, 305419896, '6100620063005151515151515151515151515151'),
    'MultiByteToWideChar/1/19': (0, 87, '6162635151515151515151515151515151515151'),
    'MultiByteToWideChar/2/0': (5, 305419896, '6100e9002d4e3dd800de5151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/1': (1, 305419896, 'fdff51515151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/2': (2, 305419896, 'fdfffdff5151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/3': (2, 305419896, 'fdff41005151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/4': (2, 305419896, 'fdfffdff5151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/5': (1, 305419896, 'fdff51515151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/6': (1, 305419896, '000851515151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/7': (2, 305419896, 'fdfffdff5151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/8': (1, 305419896, 'fdff51515151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/9': (3, 305419896, 'fdfffdfffdff515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/10': (2, 305419896, 'fdff41005151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/11': (2, 305419896, 'ffdbffdf5151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/12': (3, 305419896, 'fdfffdfffdff515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/2/13': (5, 305419896, 'fdfffdfffdfffdfffdff5151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/3/0': (2, 305419896, 'fdffa9005151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/3/1': (4, 305419896, 'fdfffdfffdfffdff51515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/3/2': (2, 305419896, 'e900fdff5151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/3/3': (1, 305419896, 'ffff51515151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/3/4': (3, 305419896, '6100fdff6200515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/3/5': (2, 305419896, '6100fdff5151515151515151515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/3/6': (6, 305419896, '6100e9002d4e3dd800de0000515151515151515151515151515151515151515151515151'),
    'MultiByteToWideChar/3/7': (0, 1113, '6100fdff62005151515151515151515151515151'),
    'MultiByteToWideChar/3/8': (0, 1113, None),
    'MultiByteToWideChar/3/9': (0, 1004, '5151515151515151515151515151515151515151'),
    'MultiByteToWideChar/3/10': (3, 305419896, '6100620063005151515151515151515151515151'),
    'MultiByteToWideChar/3/11': (3, 305419896, '6100620063005151515151515151515151515151'),
    'MultiByteToWideChar/3/12': (0, 122, '610062006300515151515151'),
    'MultiByteToWideChar/3/13': (1, 305419896, 'e900515151515151515151515151515151515151'),
    'MultiByteToWideChar/4/0': (256, 305419896, '00000100020003000400050006000700080009000a000b000c000d000e000f0010001100120013001400150016001700180019001a001b001c001d001e001f0020002100220023002400250026002700280029002a002b002c002d002e002f0030003100320033003400350036003700380039003a003b003c003d003e003f0040004100420043004400450046004700480049004a004b004c004d004e004f0050005100520053005400550056005700580059005a005b005c005d005e005f0060006100620063006400650066006700680069006a006b006c006d006e006f0070007100720073007400750076007700780079007a007b007c007d007e007f00ac2081001a2092011e20262020202120c60230206001392052018d007d018f009000182019201c201d20222013201420dc02222161013a2053019d007e017801a000a100a200a300a400a500a600a700a800a900aa00ab00ac00ad00ae00af00b000b100b200b300b400b500b600b700b800b900ba00bb00bc00bd00be00bf00c000c100c200c300c400c500c600c700c800c900ca00cb00cc00cd00ce00cf00d000d100d200d300d400d500d600d700d800d900da00db00dc00dd00de00df00e000e100e200e300e400e500e600e700e800e900ea00eb00ec00ed00ee00ef00f000f100f200f300f400f500f600f700f800f900fa00fb00fc00fd00fe00ff0051515151'),
    'MultiByteToWideChar/4/1': (256, 305419896, '00000100020003000400050006000700080009000a000b000c000d000e000f0010001100120013001400150016001700180019001a001b001c001d001e001f0020002100220023002400250026002700280029002a002b002c002d002e002f0030003100320033003400350036003700380039003a003b003c003d003e003f0040004100420043004400450046004700480049004a004b004c004d004e004f0050005100520053005400550056005700580059005a005b005c005d005e005f0060006100620063006400650066006700680069006a006b006c006d006e006f0070007100720073007400750076007700780079007a007b007c007d007e007f00c700fc00e900e200e400e000e500e700ea00eb00e800ef00ee00ec00c400c500c900e600c600f400f600f200fb00f900ff00d600dc00a200a300a500a7209201e100ed00f300fa00f100d100aa00ba00bf001023ac00bd00bc00a100ab00bb009125922593250225242561256225562555256325512557255d255c255b251025142534252c251c2500253c255e255f255a25542569256625602550256c25672568256425652559255825522553256b256a2518250c25882584258c2590258025b103df009303c003a303c303b500c403a6039803a903b4031e22c603b50329226122b1006522642220232123f7004822b0001922b7001a227f20b200a025a00051515151'),
    'MultiByteToWideChar/4/2': (256, 305419896, '00000100020003000400050006000700080009000a000b000c000d000e000f0010001100120013001400150016001700180019001a001b001c001d001e001f0020002100220023002400250026002700280029002a002b002c002d002e002f0030003100320033003400350036003700380039003a003b003c003d003e003f0040004100420043004400450046004700480049004a004b004c004d004e004f0050005100520053005400550056005700580059005a005b005c005d005e005f0060006100620063006400650066006700680069006a006b006c006d006e006f0070007100720073007400750076007700780079007a007b007c007d007e007f00c700fc00e900e200e400e000e500e700ea00eb00e800ef00ee00ec00c400c500c900e600c600f400f600f200fb00f900ff00d600dc00f800a300d800d7009201e100ed00f300fa00f100d100aa00ba00bf00ae00ac00bd00bc00a100ab00bb0091259225932502252425c100c200c000a9006325512557255d25a200a5001025142534252c251c2500253c25e300c3005a25542569256625602550256c25a400f000d000ca00cb00c8003101cd00ce00cf0018250c2588258425a600cc008025d300df00d400d200f500d500b500fe00de00da00db00d900fd00dd00af00b400ad00b1001720be00b600a700f700b800b000a800b700b900b300b200a025a00051515151'),
    'MultiByteToWideChar/4/3': (256, 305419896, '00000100020003000400050006000700080009000a000b000c000d000e000f0010001100120013001400150016001700180019001a001b001c001d001e001f0020002100220023002400250026002700280029002a002b002c002d002e002f0030003100320033003400350036003700380039003a003b003c003d003e003f0040004100420043004400450046004700480049004a004b004c004d004e004f0050005100520053005400550056005700580059005a005b005c005d005e005f0060006100620063006400650066006700680069006a006b006c006d006e006f0070007100720073007400750076007700780079007a007b007c007d007e007f00ac2081001a2092011e20262020202120c60230206001392052018d007d018f009000182019201c201d20222013201420dc02222161013a2053019d007e017801a000a100a200a300a400a500a600a700a800a900aa00ab00ac00ad00ae00af00b000b100b200b300b400b500b600b700b800b900ba00bb00bc00bd00be00bf00c000c100c200c300c400c500c600c700c800c900ca00cb00cc00cd00ce00cf00d000d100d200d300d400d500d600d700d800d900da00db00dc00dd00de00df00e000e100e200e300e400e500e600e700e800e900ea00eb00ec00ed00ee00ef00f000f100f200f300f400f500f600f700f800f900fa00fb00fc00fd00fe00ff0051515151'),
    'LCMapStringA/1/0': (0, 1004, '5151515151515151515151515151515151515151'),
    'LCMapStringA/1/1': (2, 0, '01d800dc51515151515151515151515151515151'),
    'LCMapStringA/1/2': (7, 305419896, '41424331c99f0051515151515151515151515151'),
    'LCMapStringA/1/3': (6, 305419896, '61626331e99a5151515151515151515151515151'),
    'LCMapStringA/1/4': (4, 305419896, None),
    'LCMapStringA/1/5': (0, 122, '4142515151515151'),
    'LCMapStringA/1/6': (0, 1004, '5151515151515151515151515151515151515151'),
    'LCMapStringA/1/7': (0, 87, '5151515151515151515151515151515151515151'),
    'LCMapStringA/1/8': (0, 87, '5151515151515151515151515151515151515151'),
    'LCMapStringA/1/9': (0, 87, '5151515151515151515151515151515151515151'),
    'LCMapStringA/1/10': (0, 87, None),
    'LCMapStringA/1/11': (3, 305419896, '8a8cc05151515151515151515151515151515151'),
    'LCMapStringA/1/12': (0, 1004, '5151515151515151515151515151515151515151'),
    'LCMapStringA/1/13': (0, 1004, '5151515151515151515151515151515151515151'),
    'LCMapStringA/1/14': (0, 1004, '5151515151515151515151515151515151515151'),
    'LCMapStringA/1/15': (0, 1004, '5151515151515151515151515151515151515151'),
    'LCMapStringA/1/16': (4, 305419896, '4142430051515151515151515151515151515151'),
    'LCMapStringA/1/17': (4, 305419896, '6162630051515151515151515151515151515151'),
    'LCMapStringA/1/18': (4, 305419896, '4142430051515151515151515151515151515151'),
    'LCMapStringA/1/19': (3, 305419896, '4142435151515151515151515151515151515151'),
    'LCMapStringA/1/20': (128, 305419896, '41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141415151515151515151'),
    'LCMapStringA/1/21': (129, 0, '41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414151515151515151'),
    'LCMapStringA/1/22': (128, 305419896, '61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161005151515151515151'),
    'LCMapStringA/1/23': (129, 0, '61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161610051515151515151'),
    'LCMapStringA/1/24': (129, 0, None),
    'LCMapStringA/1/25': (0, 122, '414141414141414151515151'),
    'LCMapStringA/2/0': (0, 1004, '5151515151515151515151515151515151515151'),
    'LCMapStringA/2/1': (2, 305419896, '01d800dc51515151515151515151515151515151'),
    'LCMapStringA/2/2': (256, 0, '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f604142434445464748494a4b4c4d4e4f505152535455565758595a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798998a9b8c9d8e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6f7d8d9dadbdcddde9f51515151'),
    'LCMapStringA/2/3': (256, 0, '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f406162636465666768696a6b6c6d6e6f707172737475767778797a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788899a8b9c8d9e8f909192939495969798999a9b9c9d9effa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6d7f8f9fafbfcfdfedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff51515151'),
    'LCMapStringA/2/4': (256, 0, '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f604142434445464748494a4b4c4d4e4f505152535455565758595a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798998a9b8c9d8e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6f7d8d9dadbdcddde9f51515151'),
    'LCMapStringA/2/5': (256, 0, '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f406162636465666768696a6b6c6d6e6f707172737475767778797a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788899a8b9c8d9e8f909192939495969798999a9b9c9d9effa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6d7f8f9fafbfcfdfedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff51515151'),
    'LCMapStringW/1/0': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/1': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/2': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/3': (3, 0, '01d828dc6100515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/4': (5, 305419896, '01d800dc00dc410001d85151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/5': (7, 305419896, '01d827dc01d850dc3ad822dd000051515151515151515151515151515151515151515151'),
    'LCMapStringW/1/6': (6, 305419896, '4100420043003100c9000000515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/7': (5, 305419896, '6100620063003100e9005151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/8': (4, 305419896, None),
    'LCMapStringW/1/9': (0, 122, '5151515151515151'),
    'LCMapStringW/1/10': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/11': (0, 87, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/12': (0, 87, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/13': (0, 87, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/14': (0, 87, None),
    'LCMapStringW/1/15': (4, 305419896, 'df003101c401000051515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/16': (3, 305419896, '3001c6010000515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/17': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/18': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/19': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/20': (4, 305419896, '410042004300000051515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/21': (4, 305419896, '410042004300000051515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/22': (4, 305419896, '410042004300000051515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/1/23': (3, 305419896, '410042004300515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/2/0': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/2/1': (2, 305419896, '01d800dc5151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/2/2': (256, 305419896, '00000100020003000400050006000700080009000a000b000c000d000e000f0010001100120013001400150016001700180019001a001b001c001d001e001f0020002100220023002400250026002700280029002a002b002c002d002e002f0030003100320033003400350036003700380039003a003b003c003d003e003f0040004100420043004400450046004700480049004a004b004c004d004e004f0050005100520053005400550056005700580059005a005b005c005d005e005f0060004100420043004400450046004700480049004a004b004c004d004e004f0050005100520053005400550056005700580059005a007b007c007d007e007f0080008100820083008400850086008700880089008a008b008c008d008e008f0090009100920093009400950096009700980099009a009b009c009d009e009f00a000a100a200a300a400a500a600a700a800a900aa00ab00ac00ad00ae00af00b000b100b200b300b400b500b600b700b800b900ba00bb00bc00bd00be00bf00c000c100c200c300c400c500c600c700c800c900ca00cb00cc00cd00ce00cf00d000d100d200d300d400d500d600d700d800d900da00db00dc00dd00de00df00c000c100c200c300c400c500c600c700c800c900ca00cb00cc00cd00ce00cf00d000d100d200d300d400d500d600f700d800d900da00db00dc00dd00de00780151515151'),
    'LCMapStringW/2/3': (256, 305419896, '00000100020003000400050006000700080009000a000b000c000d000e000f0010001100120013001400150016001700180019001a001b001c001d001e001f0020002100220023002400250026002700280029002a002b002c002d002e002f0030003100320033003400350036003700380039003a003b003c003d003e003f0040006100620063006400650066006700680069006a006b006c006d006e006f0070007100720073007400750076007700780079007a005b005c005d005e005f0060006100620063006400650066006700680069006a006b006c006d006e006f0070007100720073007400750076007700780079007a007b007c007d007e007f0080008100820083008400850086008700880089008a008b008c008d008e008f0090009100920093009400950096009700980099009a009b009c009d009e009f00a000a100a200a300a400a500a600a700a800a900aa00ab00ac00ad00ae00af00b000b100b200b300b400b500b600b700b800b900ba00bb00bc00bd00be00bf00e000e100e200e300e400e500e600e700e800e900ea00eb00ec00ed00ee00ef00f000f100f200f300f400f500f600d700f800f900fa00fb00fc00fd00fe00df00e000e100e200e300e400e500e600e700e800e900ea00eb00ec00ed00ee00ef00f000f100f200f300f400f500f600f700f800f900fa00fb00fc00fd00fe00ff0051515151'),
    'LCMapStringW/2/4': (256, 305419896, '00010001020102010401040106010601080108010a010a010c010c010e010e0110011001120112011401140116011601180118011a011a011c011c011e011e0120012001220122012401240126012601280128012a012a012c012c012e012e01300131013201320134013401360136013801390139013b013b013d013d013f013f014101410143014301450145014701470149014a014a014c014c014e014e0150015001520152015401540156015601580158015a015a015c015c015e015e0160016001620162016401640166016601680168016a016a016c016c016e016e01700170017201720174017401760176017801790179017b017b017d017d017f0143028101820182018401840186018701870189018a018b018b018d018e018f0190019101910193019401f60196019701980198013d029b019c019d0120029f01a001a001a201a201a401a401a601a701a701a901aa01ab01ac01ac01ae01af01af01b101b201b301b301b501b501b701b801b801ba01bb01bc01bc01be01f701c001c101c201c301c401c501c401c701c801c701ca01cb01ca01cd01cd01cf01cf01d101d101d301d301d501d501d701d701d901d901db01db018e01de01de01e001e001e201e201e401e401e601e601e801e801ea01ea01ec01ec01ee01ee01f001f101f201f101f401f401f601f701f801f801fa01fa01fc01fc01fe01fe0151515151'),
    'LCMapStringW/2/5': (256, 305419896, '01010101030103010501050107010701090109010b010b010d010d010f010f0111011101130113011501150117011701190119011b011b011d011d011f011f0121012101230123012501250127012701290129012b012b012d012d012f012f013001310133013301350135013701370138013a013a013c013c013e013e01400140014201420144014401460146014801480149014b014b014d014d014f014f0151015101530153015501550157015701590159015b015b015d015d015f015f0161016101630163016501650167016701690169016b016b016d016d016f016f0171017101730173017501750177017701ff007a017a017c017c017e017e017f01800153028301830185018501540288018801560257028c018c018d01dd0159025b029201920160026302950169026802990199019a019b016f0272029e017502a101a101a301a301a501a5018002a801a8018302aa01ab01ad01ad018802b001b0018a028b02b401b401b601b6019202b901b901ba01bb01bd01bd01be01bf01c001c101c201c301c601c501c601c901c801c901cc01cb01cc01ce01ce01d001d001d201d201d401d401d601d601d801d801da01da01dc01dc01dd01df01df01e101e101e301e301e501e501e701e701e901e901eb01eb01ed01ed01ef01ef01f001f301f201f301f501f5019501bf01f901f901fb01fb01fd01fd01ff01ff0151515151'),
    'LCMapStringW/2/6': (256, 305419896, '00030103020303030403050306030703080309030a030b030c030d030e030f0310031103120313031403150316031703180319031a031b031c031d031e031f0320032103220323032403250326032703280329032a032b032c032d032e032f0330033103320333033403350336033703380339033a033b033c033d033e033f0340034103420343034403450346034703480349034a034b034c034d034e034f0350035103520353035403550356035703580359035a035b035c035d035e035f0360036103620363036403650366036703680369036a036b036c036d036e036f0370037003720372037403750376037603780379037a03fd03fe03ff037e037f0380038103820383038403850386038703880389038a038b038c038d038e038f0390039103920393039403950396039703980399039a039b039c039d039e039f03a003a103a203a303a403a503a603a703a803a903aa03ab038603880389038a03b0039103920393039403950396039703980399039a039b039c039d039e039f03a003a103c203a303a403a503a603a703a803a903aa03ab038c038e038f03cf03d003d103d203d303d403d503d603cf03d803d803da03da03dc03dc03de03de03e003e003e203e203e403e403e603e603e803e803ea03ea03ec03ec03ee03ee03f003f103f903f303f403f503f603f703f703f903fa03fa03fc03fd03fe03ff0351515151'),
    'LCMapStringW/2/7': (256, 305419896, '00030103020303030403050306030703080309030a030b030c030d030e030f0310031103120313031403150316031703180319031a031b031c031d031e031f0320032103220323032403250326032703280329032a032b032c032d032e032f0330033103320333033403350336033703380339033a033b033c033d033e033f0340034103420343034403450346034703480349034a034b034c034d034e034f0350035103520353035403550356035703580359035a035b035c035d035e035f0360036103620363036403650366036703680369036a036b036c036d036e036f0371037103730373037403750377037703780379037a037b037c037d037e037f03800381038203830384038503ac038703ad03ae03af038b03cc038d03cd03ce039003b103b203b303b403b503b603b703b803b903ba03bb03bc03bd03be03bf03c003c103a203c303c403c503c603c703c803c903ca03cb03ac03ad03ae03af03b003b103b203b303b403b503b603b703b803b903ba03bb03bc03bd03be03bf03c003c103c203c303c403c503c603c703c803c903ca03cb03cc03cd03ce03d703d003d103d203d303d403d503d603d703d903d903db03db03dd03dd03df03df03e103e103e303e303e503e503e703e703e903e903eb03eb03ed03ed03ef03ef03f003f103f203f303f403f503f603f803f803f203fb03fb03fc037b037c037d0351515151'),
    'LCMapStringW/2/8': (256, 305419896, '00040104020403040404050406040704080409040a040b040c040d040e040f0410041104120413041404150416041704180419041a041b041c041d041e041f0420042104220423042404250426042704280429042a042b042c042d042e042f0410041104120413041404150416041704180419041a041b041c041d041e041f0420042104220423042404250426042704280429042a042b042c042d042e042f0400040104020403040404050406040704080409040a040b040c040d040e040f0460046004620462046404640466046604680468046a046a046c046c046e046e0470047004720472047404740476047604780478047a047a047c047c047e047e0480048004820483048404850486048704880489048a048a048c048c048e048e0490049004920492049404940496049604980498049a049a049c049c049e049e04a004a004a204a204a404a404a604a604a804a804aa04aa04ac04ac04ae04ae04b004b004b204b204b404b404b604b604b804b804ba04ba04bc04bc04be04be04c004c104c104c304c304c504c504c704c704c904c904cb04cb04cd04cd04c004d004d004d204d204d404d404d604d604d804d804da04da04dc04dc04de04de04e004e004e204e204e404e404e604e604e804e804ea04ea04ec04ec04ee04ee04f004f004f204f204f404f404f604f604f804f804fa04fa04fc04fc04fe04fe0451515151'),
    'LCMapStringW/2/9': (256, 305419896, '50045104520453045404550456045704580459045a045b045c045d045e045f0430043104320433043404350436043704380439043a043b043c043d043e043f0440044104420443044404450446044704480449044a044b044c044d044e044f0430043104320433043404350436043704380439043a043b043c043d043e043f0440044104420443044404450446044704480449044a044b044c044d044e044f0450045104520453045404550456045704580459045a045b045c045d045e045f0461046104630463046504650467046704690469046b046b046d046d046f046f0471047104730473047504750477047704790479047b047b047d047d047f047f0481048104820483048404850486048704880489048b048b048d048d048f048f0491049104930493049504950497049704990499049b049b049d049d049f049f04a104a104a304a304a504a504a704a704a904a904ab04ab04ad04ad04af04af04b104b104b304b304b504b504b704b704b904b904bb04bb04bd04bd04bf04bf04cf04c204c204c404c404c604c604c804c804ca04ca04cc04cc04ce04ce04cf04d104d104d304d304d504d504d704d704d904d904db04db04dd04dd04df04df04e104e104e304e304e504e504e704e704e904e904eb04eb04ed04ed04ef04ef04f104f104f304f304f504f504f704f704f904f904fb04fb04fd04fd04ff04ff0451515151'),
    'LCMapStringW/3/0': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/3/1': (2, 305419896, '01d800dc5151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/3/2': (256, 305419896, '00050005020502050405040506050605080508050a050a050c050c050e050e0510051005120512051405140516051605180518051a051a051c051c051e051e0520052005220522052405250526052705280529052a052b052c052d052e052f0530053105320533053405350536053705380539053a053b053c053d053e053f0540054105420543054405450546054705480549054a054b054c054d054e054f0550055105520553055405550556055705580559055a055b055c055d055e055f0560053105320533053405350536053705380539053a053b053c053d053e053f0540054105420543054405450546054705480549054a054b054c054d054e054f0550055105520553055405550556058705880589058a058b058c058d058e058f0590059105920593059405950596059705980599059a059b059c059d059e059f05a005a105a205a305a405a505a605a705a805a905aa05ab05ac05ad05ae05af05b005b105b205b305b405b505b605b705b805b905ba05bb05bc05bd05be05bf05c005c105c205c305c405c505c605c705c805c905ca05cb05cc05cd05ce05cf05d005d105d205d305d405d505d605d705d805d905da05db05dc05dd05de05df05e005e105e205e305e405e505e605e705e805e905ea05eb05ec05ed05ee05ef05f005f105f205f305f405f505f605f705f805f905fa05fb05fc05fd05fe05ff0551515151'),
    'LCMapStringW/3/3': (256, 305419896, '01050105030503050505050507050705090509050b050b050d050d050f050f0511051105130513051505150517051705190519051b051b051d051d051f051f0521052105230523052405250526052705280529052a052b052c052d052e052f0530056105620563056405650566056705680569056a056b056c056d056e056f0570057105720573057405750576057705780579057a057b057c057d057e057f0580058105820583058405850586055705580559055a055b055c055d055e055f0560056105620563056405650566056705680569056a056b056c056d056e056f0570057105720573057405750576057705780579057a057b057c057d057e057f0580058105820583058405850586058705880589058a058b058c058d058e058f0590059105920593059405950596059705980599059a059b059c059d059e059f05a005a105a205a305a405a505a605a705a805a905aa05ab05ac05ad05ae05af05b005b105b205b305b405b505b605b705b805b905ba05bb05bc05bd05be05bf05c005c105c205c305c405c505c605c705c805c905ca05cb05cc05cd05ce05cf05d005d105d205d305d405d505d605d705d805d905da05db05dc05dd05de05df05e005e105e205e305e405e505e605e705e805e905ea05eb05ec05ed05ee05ef05f005f105f205f305f405f505f605f705f805f905fa05fb05fc05fd05fe05ff0551515151'),
    'LCMapStringW/3/4': (256, 305419896, '00100110021003100410051006100710081009100a100b100c100d100e100f1010101110121013101410151016101710181019101a101b101c101d101e101f1020102110221023102410251026102710281029102a102b102c102d102e102f1030103110321033103410351036103710381039103a103b103c103d103e103f1040104110421043104410451046104710481049104a104b104c104d104e104f1050105110521053105410551056105710581059105a105b105c105d105e105f1060106110621063106410651066106710681069106a106b106c106d106e106f1070107110721073107410751076107710781079107a107b107c107d107e107f1080108110821083108410851086108710881089108a108b108c108d108e108f1090109110921093109410951096109710981099109a109b109c109d109e109f10a010a110a210a310a410a510a610a710a810a910aa10ab10ac10ad10ae10af10b010b110b210b310b410b510b610b710b810b910ba10bb10bc10bd10be10bf10c010c110c210c310c410c510c610c710c810c910ca10cb10cc10cd10ce10cf10d010d110d210d310d410d510d610d710d810d910da10db10dc10dd10de10df10e010e110e210e310e410e510e610e710e810e910ea10eb10ec10ed10ee10ef10f010f110f210f310f410f510f610f710f810f910fa10fb10fc10fd10fe10ff1051515151'),
    'LCMapStringW/3/5': (256, 305419896, '00100110021003100410051006100710081009100a100b100c100d100e100f1010101110121013101410151016101710181019101a101b101c101d101e101f1020102110221023102410251026102710281029102a102b102c102d102e102f1030103110321033103410351036103710381039103a103b103c103d103e103f1040104110421043104410451046104710481049104a104b104c104d104e104f1050105110521053105410551056105710581059105a105b105c105d105e105f1060106110621063106410651066106710681069106a106b106c106d106e106f1070107110721073107410751076107710781079107a107b107c107d107e107f1080108110821083108410851086108710881089108a108b108c108d108e108f1090109110921093109410951096109710981099109a109b109c109d109e109f10002d012d022d032d042d052d062d072d082d092d0a2d0b2d0c2d0d2d0e2d0f2d102d112d122d132d142d152d162d172d182d192d1a2d1b2d1c2d1d2d1e2d1f2d202d212d222d232d242d252dc610c710c810c910ca10cb10cc10cd10ce10cf10d010d110d210d310d410d510d610d710d810d910da10db10dc10dd10de10df10e010e110e210e310e410e510e610e710e810e910ea10eb10ec10ed10ee10ef10f010f110f210f310f410f510f610f710f810f910fa10fb10fc10fd10fe10ff1051515151'),
    'LCMapStringW/3/6': (256, 305419896, '001e001e021e021e041e041e061e061e081e081e0a1e0a1e0c1e0c1e0e1e0e1e101e101e121e121e141e141e161e161e181e181e1a1e1a1e1c1e1c1e1e1e1e1e201e201e221e221e241e241e261e261e281e281e2a1e2a1e2c1e2c1e2e1e2e1e301e301e321e321e341e341e361e361e381e381e3a1e3a1e3c1e3c1e3e1e3e1e401e401e421e421e441e441e461e461e481e481e4a1e4a1e4c1e4c1e4e1e4e1e501e501e521e521e541e541e561e561e581e581e5a1e5a1e5c1e5c1e5e1e5e1e601e601e621e621e641e641e661e661e681e681e6a1e6a1e6c1e6c1e6e1e6e1e701e701e721e721e741e741e761e761e781e781e7a1e7a1e7c1e7c1e7e1e7e1e801e801e821e821e841e841e861e861e881e881e8a1e8a1e8c1e8c1e8e1e8e1e901e901e921e921e941e941e961e971e981e991e9a1e9b1e9c1e9d1e9e1e9f1ea01ea01ea21ea21ea41ea41ea61ea61ea81ea81eaa1eaa1eac1eac1eae1eae1eb01eb01eb21eb21eb41eb41eb61eb61eb81eb81eba1eba1ebc1ebc1ebe1ebe1ec01ec01ec21ec21ec41ec41ec61ec61ec81ec81eca1eca1ecc1ecc1ece1ece1ed01ed01ed21ed21ed41ed41ed61ed61ed81ed81eda1eda1edc1edc1ede1ede1ee01ee01ee21ee21ee41ee41ee61ee61ee81ee81eea1eea1eec1eec1eee1eee1ef01ef01ef21ef21ef41ef41ef61ef61ef81ef81efa1efa1efc1efc1efe1efe1e51515151'),
    'LCMapStringW/3/7': (256, 305419896, '011e011e031e031e051e051e071e071e091e091e0b1e0b1e0d1e0d1e0f1e0f1e111e111e131e131e151e151e171e171e191e191e1b1e1b1e1d1e1d1e1f1e1f1e211e211e231e231e251e251e271e271e291e291e2b1e2b1e2d1e2d1e2f1e2f1e311e311e331e331e351e351e371e371e391e391e3b1e3b1e3d1e3d1e3f1e3f1e411e411e431e431e451e451e471e471e491e491e4b1e4b1e4d1e4d1e4f1e4f1e511e511e531e531e551e551e571e571e591e591e5b1e5b1e5d1e5d1e5f1e5f1e611e611e631e631e651e651e671e671e691e691e6b1e6b1e6d1e6d1e6f1e6f1e711e711e731e731e751e751e771e771e791e791e7b1e7b1e7d1e7d1e7f1e7f1e811e811e831e831e851e851e871e871e891e891e8b1e8b1e8d1e8d1e8f1e8f1e911e911e931e931e951e951e961e971e981e991e9a1e9b1e9c1e9d1e9e1e9f1ea11ea11ea31ea31ea51ea51ea71ea71ea91ea91eab1eab1ead1ead1eaf1eaf1eb11eb11eb31eb31eb51eb51eb71eb71eb91eb91ebb1ebb1ebd1ebd1ebf1ebf1ec11ec11ec31ec31ec51ec51ec71ec71ec91ec91ecb1ecb1ecd1ecd1ecf1ecf1ed11ed11ed31ed31ed51ed51ed71ed71ed91ed91edb1edb1edd1edd1edf1edf1ee11ee11ee31ee31ee51ee51ee71ee71ee91ee91eeb1eeb1eed1eed1eef1eef1ef11ef11ef31ef31ef51ef51ef71ef71ef91ef91efb1efb1efd1efd1eff1eff1e51515151'),
    'LCMapStringW/3/8': (256, 305419896, '081f091f0a1f0b1f0c1f0d1f0e1f0f1f081f091f0a1f0b1f0c1f0d1f0e1f0f1f181f191f1a1f1b1f1c1f1d1f161f171f181f191f1a1f1b1f1c1f1d1f1e1f1f1f281f291f2a1f2b1f2c1f2d1f2e1f2f1f281f291f2a1f2b1f2c1f2d1f2e1f2f1f381f391f3a1f3b1f3c1f3d1f3e1f3f1f381f391f3a1f3b1f3c1f3d1f3e1f3f1f481f491f4a1f4b1f4c1f4d1f461f471f481f491f4a1f4b1f4c1f4d1f4e1f4f1f501f591f521f5b1f541f5d1f561f5f1f581f591f5a1f5b1f5c1f5d1f5e1f5f1f681f691f6a1f6b1f6c1f6d1f6e1f6f1f681f691f6a1f6b1f6c1f6d1f6e1f6f1fba1fbb1fc81fc91fca1fcb1fda1fdb1ff81ff91fea1feb1ffa1ffb1f7e1f7f1f881f891f8a1f8b1f8c1f8d1f8e1f8f1f881f891f8a1f8b1f8c1f8d1f8e1f8f1f981f991f9a1f9b1f9c1f9d1f9e1f9f1f981f991f9a1f9b1f9c1f9d1f9e1f9f1fa81fa91faa1fab1fac1fad1fae1faf1fa81fa91faa1fab1fac1fad1fae1faf1fb81fb91fb21fbc1fb41fb51fb61fb71fb81fb91fba1fbb1fbc1fbd1fbe1fbf1fc01fc11fc21fcc1fc41fc51fc61fc71fc81fc91fca1fcb1fcc1fcd1fce1fcf1fd81fd91fd21fd31fd41fd51fd61fd71fd81fd91fda1fdb1fdc1fdd1fde1fdf1fe81fe91fe21fe31fe41fec1fe61fe71fe81fe91fea1feb1fec1fed1fee1fef1ff01ff11ff21ffc1ff41ff51ff61ff71ff81ff91ffa1ffb1ffc1ffd1ffe1fff1f51515151'),
    'LCMapStringW/3/9': (256, 305419896, '001f011f021f031f041f051f061f071f001f011f021f031f041f051f061f071f101f111f121f131f141f151f161f171f101f111f121f131f141f151f1e1f1f1f201f211f221f231f241f251f261f271f201f211f221f231f241f251f261f271f301f311f321f331f341f351f361f371f301f311f321f331f341f351f361f371f401f411f421f431f441f451f461f471f401f411f421f431f441f451f4e1f4f1f501f511f521f531f541f551f561f571f581f511f5a1f531f5c1f551f5e1f571f601f611f621f631f641f651f661f671f601f611f621f631f641f651f661f671f701f711f721f731f741f751f761f771f781f791f7a1f7b1f7c1f7d1f7e1f7f1f801f811f821f831f841f851f861f871f801f811f821f831f841f851f861f871f901f911f921f931f941f951f961f971f901f911f921f931f941f951f961f971fa01fa11fa21fa31fa41fa51fa61fa71fa01fa11fa21fa31fa41fa51fa61fa71fb01fb11fb21fb31fb41fb51fb61fb71fb01fb11f701f711fb31fbd1fbe1fbf1fc01fc11fc21fc31fc41fc51fc61fc71f721f731f741f751fc31fcd1fce1fcf1fd01fd11fd21fd31fd41fd51fd61fd71fd01fd11f761f771fdc1fdd1fde1fdf1fe01fe11fe21fe31fe41fe51fe61fe71fe01fe11f7a1f7b1fe51fed1fee1fef1ff01ff11ff21ff31ff41ff51ff61ff71f781f791f7c1f7d1ff31ffd1ffe1fff1f51515151'),
    'LCMapStringW/4/0': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/4/1': (2, 305419896, '01d800dc5151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/4/2': (256, 305419896, '00210121022103210421052106210721082109210a210b210c210d210e210f2110211121122113211421152116211721182119211a211b211c211d211e211f2120212121222123212421252126212721282129212a212b212c212d212e212f2130213121322133213421352136213721382139213a213b213c213d213e213f2140214121422143214421452146214721482149214a214b214c214d2132214f2150215121522153215421552156215721582159215a215b215c215d215e215f2160216121622163216421652166216721682169216a216b216c216d216e216f2160216121622163216421652166216721682169216a216b216c216d216e216f2180218121822183218321852186218721882189218a218b218c218d218e218f2190219121922193219421952196219721982199219a219b219c219d219e219f21a021a121a221a321a421a521a621a721a821a921aa21ab21ac21ad21ae21af21b021b121b221b321b421b521b621b721b821b921ba21bb21bc21bd21be21bf21c021c121c221c321c421c521c621c721c821c921ca21cb21cc21cd21ce21cf21d021d121d221d321d421d521d621d721d821d921da21db21dc21dd21de21df21e021e121e221e321e421e521e621e721e821e921ea21eb21ec21ed21ee21ef21f021f121f221f321f421f521f621f721f821f921fa21fb21fc21fd21fe21ff2151515151'),
    'LCMapStringW/4/3': (256, 305419896, '00210121022103210421052106210721082109210a210b210c210d210e210f2110211121122113211421152116211721182119211a211b211c211d211e211f2120212121222123212421252126212721282129212a212b212c212d212e212f21302131214e2133213421352136213721382139213a213b213c213d213e213f2140214121422143214421452146214721482149214a214b214c214d214e214f2150215121522153215421552156215721582159215a215b215c215d215e215f2170217121722173217421752176217721782179217a217b217c217d217e217f2170217121722173217421752176217721782179217a217b217c217d217e217f2180218121822184218421852186218721882189218a218b218c218d218e218f2190219121922193219421952196219721982199219a219b219c219d219e219f21a021a121a221a321a421a521a621a721a821a921aa21ab21ac21ad21ae21af21b021b121b221b321b421b521b621b721b821b921ba21bb21bc21bd21be21bf21c021c121c221c321c421c521c621c721c821c921ca21cb21cc21cd21ce21cf21d021d121d221d321d421d521d621d721d821d921da21db21dc21dd21de21df21e021e121e221e321e421e521e621e721e821e921ea21eb21ec21ed21ee21ef21f021f121f221f321f421f521f621f721f821f921fa21fb21fc21fd21fe21ff2151515151'),
    'LCMapStringW/4/4': (256, 305419896, '002c012c022c032c042c052c062c072c082c092c0a2c0b2c0c2c0d2c0e2c0f2c102c112c122c132c142c152c162c172c182c192c1a2c1b2c1c2c1d2c1e2c1f2c202c212c222c232c242c252c262c272c282c292c2a2c2b2c2c2c2d2c2e2c2f2c002c012c022c032c042c052c062c072c082c092c0a2c0b2c0c2c0d2c0e2c0f2c102c112c122c132c142c152c162c172c182c192c1a2c1b2c1c2c1d2c1e2c1f2c202c212c222c232c242c252c262c272c282c292c2a2c2b2c2c2c2d2c2e2c5f2c602c602c622c632c642c3a023e02672c672c692c692c6b2c6b2c6d2c6e2c6f2c702c712c722c722c742c752c752c772c782c792c7a2c7b2c7c2c7d2c7e2c7f2c802c802c822c822c842c842c862c862c882c882c8a2c8a2c8c2c8c2c8e2c8e2c902c902c922c922c942c942c962c962c982c982c9a2c9a2c9c2c9c2c9e2c9e2ca02ca02ca22ca22ca42ca42ca62ca62ca82ca82caa2caa2cac2cac2cae2cae2cb02cb02cb22cb22cb42cb42cb62cb62cb82cb82cba2cba2cbc2cbc2cbe2cbe2cc02cc02cc22cc22cc42cc42cc62cc62cc82cc82cca2cca2ccc2ccc2cce2cce2cd02cd02cd22cd22cd42cd42cd62cd62cd82cd82cda2cda2cdc2cdc2cde2cde2ce02ce02ce22ce22ce42ce52ce62ce72ce82ce92cea2ceb2cec2ced2cee2cef2cf02cf12cf22cf32cf42cf52cf62cf72cf82cf92cfa2cfb2cfc2cfd2cfe2cff2c51515151'),
    'LCMapStringW/4/5': (256, 305419896, '302c312c322c332c342c352c362c372c382c392c3a2c3b2c3c2c3d2c3e2c3f2c402c412c422c432c442c452c462c472c482c492c4a2c4b2c4c2c4d2c4e2c4f2c502c512c522c532c542c552c562c572c582c592c5a2c5b2c5c2c5d2c5e2c2f2c302c312c322c332c342c352c362c372c382c392c3a2c3b2c3c2c3d2c3e2c3f2c402c412c422c432c442c452c462c472c482c492c4a2c4b2c4c2c4d2c4e2c4f2c502c512c522c532c542c552c562c572c582c592c5a2c5b2c5c2c5d2c5e2c5f2c612c612c6b027d1d7d02652c662c682c682c6a2c6a2c6c2c6c2c510271025002702c712c732c732c742c762c762c772c782c792c7a2c7b2c7c2c7d2c7e2c7f2c812c812c832c832c852c852c872c872c892c892c8b2c8b2c8d2c8d2c8f2c8f2c912c912c932c932c952c952c972c972c992c992c9b2c9b2c9d2c9d2c9f2c9f2ca12ca12ca32ca32ca52ca52ca72ca72ca92ca92cab2cab2cad2cad2caf2caf2cb12cb12cb32cb32cb52cb52cb72cb72cb92cb92cbb2cbb2cbd2cbd2cbf2cbf2cc12cc12cc32cc32cc52cc52cc72cc72cc92cc92ccb2ccb2ccd2ccd2ccf2ccf2cd12cd12cd32cd32cd52cd52cd72cd72cd92cd92cdb2cdb2cdd2cdd2cdf2cdf2ce12ce12ce32ce32ce42ce52ce62ce72ce82ce92cea2ceb2cec2ced2cee2cef2cf02cf12cf22cf32cf42cf52cf62cf72cf82cf92cfa2cfb2cfc2cfd2cfe2cff2c51515151'),
    'LCMapStringW/4/6': (256, 305419896, '00ff01ff02ff03ff04ff05ff06ff07ff08ff09ff0aff0bff0cff0dff0eff0fff10ff11ff12ff13ff14ff15ff16ff17ff18ff19ff1aff1bff1cff1dff1eff1fff20ff21ff22ff23ff24ff25ff26ff27ff28ff29ff2aff2bff2cff2dff2eff2fff30ff31ff32ff33ff34ff35ff36ff37ff38ff39ff3aff3bff3cff3dff3eff3fff40ff21ff22ff23ff24ff25ff26ff27ff28ff29ff2aff2bff2cff2dff2eff2fff30ff31ff32ff33ff34ff35ff36ff37ff38ff39ff3aff5bff5cff5dff5eff5fff60ff61ff62ff63ff64ff65ff66ff67ff68ff69ff6aff6bff6cff6dff6eff6fff70ff71ff72ff73ff74ff75ff76ff77ff78ff79ff7aff7bff7cff7dff7eff7fff80ff81ff82ff83ff84ff85ff86ff87ff88ff89ff8aff8bff8cff8dff8eff8fff90ff91ff92ff93ff94ff95ff96ff97ff98ff99ff9aff9bff9cff9dff9eff9fffa0ffa1ffa2ffa3ffa4ffa5ffa6ffa7ffa8ffa9ffaaffabffacffadffaeffafffb0ffb1ffb2ffb3ffb4ffb5ffb6ffb7ffb8ffb9ffbaffbbffbcffbdffbeffbfffc0ffc1ffc2ffc3ffc4ffc5ffc6ffc7ffc8ffc9ffcaffcbffccffcdffceffcfffd0ffd1ffd2ffd3ffd4ffd5ffd6ffd7ffd8ffd9ffdaffdbffdcffddffdeffdfffe0ffe1ffe2ffe3ffe4ffe5ffe6ffe7ffe8ffe9ffeaffebffecffedffeeffeffff0fff1fff2fff3fff4fff5fff6fff7fff8fff9fffafffbfffcfffdfffeffffff51515151'),
    'LCMapStringW/4/7': (256, 305419896, '00ff01ff02ff03ff04ff05ff06ff07ff08ff09ff0aff0bff0cff0dff0eff0fff10ff11ff12ff13ff14ff15ff16ff17ff18ff19ff1aff1bff1cff1dff1eff1fff20ff41ff42ff43ff44ff45ff46ff47ff48ff49ff4aff4bff4cff4dff4eff4fff50ff51ff52ff53ff54ff55ff56ff57ff58ff59ff5aff3bff3cff3dff3eff3fff40ff41ff42ff43ff44ff45ff46ff47ff48ff49ff4aff4bff4cff4dff4eff4fff50ff51ff52ff53ff54ff55ff56ff57ff58ff59ff5aff5bff5cff5dff5eff5fff60ff61ff62ff63ff64ff65ff66ff67ff68ff69ff6aff6bff6cff6dff6eff6fff70ff71ff72ff73ff74ff75ff76ff77ff78ff79ff7aff7bff7cff7dff7eff7fff80ff81ff82ff83ff84ff85ff86ff87ff88ff89ff8aff8bff8cff8dff8eff8fff90ff91ff92ff93ff94ff95ff96ff97ff98ff99ff9aff9bff9cff9dff9eff9fffa0ffa1ffa2ffa3ffa4ffa5ffa6ffa7ffa8ffa9ffaaffabffacffadffaeffafffb0ffb1ffb2ffb3ffb4ffb5ffb6ffb7ffb8ffb9ffbaffbbffbcffbdffbeffbfffc0ffc1ffc2ffc3ffc4ffc5ffc6ffc7ffc8ffc9ffcaffcbffccffcdffceffcfffd0ffd1ffd2ffd3ffd4ffd5ffd6ffd7ffd8ffd9ffdaffdbffdcffddffdeffdfffe0ffe1ffe2ffe3ffe4ffe5ffe6ffe7ffe8ffe9ffeaffebffecffedffeeffeffff0fff1fff2fff3fff4fff5fff6fff7fff8fff9fffafffbfffcfffdfffeffffff51515151'),
    'LCMapStringW/4/8': (256, 305419896, '00020002020202020402040206020602080208020a020a020c020c020e020e0210021002120212021402140216021602180218021a021a021c021c021e021e0220022102220222022402240226022602280228022a022a022c022c022e022e0230023002320232023402350236023702380239023a023b023b023d023e023f0240024102410243024402450246024602480248024a024a024c024c024e024e026f2c6d2c520281018601550289018a0158028f015a0290015c025d025e025f0293016102620294016402650266026702970196016a02622c6c026d026e029c0170026e2c9d01730274029f0176027702780279027a027b027c02642c7e027f02a60181028202a9018402850286028702ae014402b101b20145028d028e028f0290029102b70193029402950296029702980299029a029b029c029d029e029f02a002a102a202a302a402a502a602a702a802a902aa02ab02ac02ad02ae02af02b002b102b202b302b402b502b602b702b802b902ba02bb02bc02bd02be02bf02c002c102c202c302c402c502c602c702c802c902ca02cb02cc02cd02ce02cf02d002d102d202d302d402d502d602d702d802d902da02db02dc02dd02de02df02e002e102e202e302e402e502e602e702e802e902ea02eb02ec02ed02ee02ef02f002f102f202f302f402f502f602f702f802f902fa02fb02fc02fd02fe02ff0251515151'),
    'LCMapStringW/4/9': (256, 305419896, '01020102030203020502050207020702090209020b020b020d020d020f020f0211021102130213021502150217021702190219021b021b021d021d021f021f029e012102230223022502250227022702290229022b022b022d022d022f022f023102310233023302340235023602370238023902652c3c023c029a01662c3f02400242024202800189028c0247024702490249024b024b024d024d024f024f0250025102520253025402550256025702580259025a025b025c025d025e025f0260026102620263026402650266026702680269026a026b026c026d026e026f0270027102720273027402750276027702780279027a027b027c027d027e027f0280028102820283028402850286028702880289028a028b028c028d028e028f0290029102920293029402950296029702980299029a029b029c029d029e029f02a002a102a202a302a402a502a602a702a802a902aa02ab02ac02ad02ae02af02b002b102b202b302b402b502b602b702b802b902ba02bb02bc02bd02be02bf02c002c102c202c302c402c502c602c702c802c902ca02cb02cc02cd02ce02cf02d002d102d202d302d402d502d602d702d802d902da02db02dc02dd02de02df02e002e102e202e302e402e502e602e702e802e902ea02eb02ec02ed02ee02ef02f002f102f202f302f402f502f602f702f802f902fa02fb02fc02fd02fe02ff0251515151'),
    'LCMapStringW/5/0': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/5/1': (2, 305419896, '01d800dc5151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringW/5/2': (256, 305419896, '00240124022403240424052406240724082409240a240b240c240d240e240f2410241124122413241424152416241724182419241a241b241c241d241e241f2420242124222423242424252426242724282429242a242b242c242d242e242f2430243124322433243424352436243724382439243a243b243c243d243e243f2440244124422443244424452446244724482449244a244b244c244d244e244f2450245124522453245424552456245724582459245a245b245c245d245e245f2460246124622463246424652466246724682469246a246b246c246d246e246f2470247124722473247424752476247724782479247a247b247c247d247e247f2480248124822483248424852486248724882489248a248b248c248d248e248f2490249124922493249424952496249724982499249a249b249c249d249e249f24a024a124a224a324a424a524a624a724a824a924aa24ab24ac24ad24ae24af24b024b124b224b324b424b524b624b724b824b924ba24bb24bc24bd24be24bf24c024c124c224c324c424c524c624c724c824c924ca24cb24cc24cd24ce24cf24b624b724b824b924ba24bb24bc24bd24be24bf24c024c124c224c324c424c524c624c724c824c924ca24cb24cc24cd24ce24cf24ea24eb24ec24ed24ee24ef24f024f124f224f324f424f524f624f724f824f924fa24fb24fc24fd24fe24ff2451515151'),
    'LCMapStringW/5/3': (256, 305419896, '00240124022403240424052406240724082409240a240b240c240d240e240f2410241124122413241424152416241724182419241a241b241c241d241e241f2420242124222423242424252426242724282429242a242b242c242d242e242f2430243124322433243424352436243724382439243a243b243c243d243e243f2440244124422443244424452446244724482449244a244b244c244d244e244f2450245124522453245424552456245724582459245a245b245c245d245e245f2460246124622463246424652466246724682469246a246b246c246d246e246f2470247124722473247424752476247724782479247a247b247c247d247e247f2480248124822483248424852486248724882489248a248b248c248d248e248f2490249124922493249424952496249724982499249a249b249c249d249e249f24a024a124a224a324a424a524a624a724a824a924aa24ab24ac24ad24ae24af24b024b124b224b324b424b524d024d124d224d324d424d524d624d724d824d924da24db24dc24dd24de24df24e024e124e224e324e424e524e624e724e824e924d024d124d224d324d424d524d624d724d824d924da24db24dc24dd24de24df24e024e124e224e324e424e524e624e724e824e924ea24eb24ec24ed24ee24ef24f024f124f224f324f424f524f624f724f824f924fa24fb24fc24fd24fe24ff2451515151'),
    'LCMapStringW/5/4': (256, 305419896, '00a601a602a603a604a605a606a607a608a609a60aa60ba60ca60da60ea60fa610a611a612a613a614a615a616a617a618a619a61aa61ba61ca61da61ea61fa620a621a622a623a624a625a626a627a628a629a62aa62ba62ca62da62ea62fa630a631a632a633a634a635a636a637a638a639a63aa63ba63ca63da63ea63fa640a640a642a642a644a644a646a646a648a648a64aa64aa64ca64ca64ea64ea650a650a652a652a654a654a656a656a658a658a65aa65aa65ca65ca65ea65ea660a661a662a662a664a664a666a666a668a668a66aa66aa66ca66ca66ea66fa670a671a672a673a674a675a676a677a678a679a67aa67ba67ca67da67ea67fa680a680a682a682a684a684a686a686a688a688a68aa68aa68ca68ca68ea68ea690a690a692a692a694a694a696a696a698a699a69aa69ba69ca69da69ea69fa6a0a6a1a6a2a6a3a6a4a6a5a6a6a6a7a6a8a6a9a6aaa6aba6aca6ada6aea6afa6b0a6b1a6b2a6b3a6b4a6b5a6b6a6b7a6b8a6b9a6baa6bba6bca6bda6bea6bfa6c0a6c1a6c2a6c3a6c4a6c5a6c6a6c7a6c8a6c9a6caa6cba6cca6cda6cea6cfa6d0a6d1a6d2a6d3a6d4a6d5a6d6a6d7a6d8a6d9a6daa6dba6dca6dda6dea6dfa6e0a6e1a6e2a6e3a6e4a6e5a6e6a6e7a6e8a6e9a6eaa6eba6eca6eda6eea6efa6f0a6f1a6f2a6f3a6f4a6f5a6f6a6f7a6f8a6f9a6faa6fba6fca6fda6fea6ffa651515151'),
    'LCMapStringW/5/5': (256, 305419896, '00a601a602a603a604a605a606a607a608a609a60aa60ba60ca60da60ea60fa610a611a612a613a614a615a616a617a618a619a61aa61ba61ca61da61ea61fa620a621a622a623a624a625a626a627a628a629a62aa62ba62ca62da62ea62fa630a631a632a633a634a635a636a637a638a639a63aa63ba63ca63da63ea63fa641a641a643a643a645a645a647a647a649a649a64ba64ba64da64da64fa64fa651a651a653a653a655a655a657a657a659a659a65ba65ba65da65da65fa65fa660a661a663a663a665a665a667a667a669a669a66ba66ba66da66da66ea66fa670a671a672a673a674a675a676a677a678a679a67aa67ba67ca67da67ea67fa681a681a683a683a685a685a687a687a689a689a68ba68ba68da68da68fa68fa691a691a693a693a695a695a697a697a698a699a69aa69ba69ca69da69ea69fa6a0a6a1a6a2a6a3a6a4a6a5a6a6a6a7a6a8a6a9a6aaa6aba6aca6ada6aea6afa6b0a6b1a6b2a6b3a6b4a6b5a6b6a6b7a6b8a6b9a6baa6bba6bca6bda6bea6bfa6c0a6c1a6c2a6c3a6c4a6c5a6c6a6c7a6c8a6c9a6caa6cba6cca6cda6cea6cfa6d0a6d1a6d2a6d3a6d4a6d5a6d6a6d7a6d8a6d9a6daa6dba6dca6dda6dea6dfa6e0a6e1a6e2a6e3a6e4a6e5a6e6a6e7a6e8a6e9a6eaa6eba6eca6eda6eea6efa6f0a6f1a6f2a6f3a6f4a6f5a6f6a6f7a6f8a6f9a6faa6fba6fca6fda6fea6ffa651515151'),
    'LCMapStringW/5/6': (256, 305419896, '00a701a702a703a704a705a706a707a708a709a70aa70ba70ca70da70ea70fa710a711a712a713a714a715a716a717a718a719a71aa71ba71ca71da71ea71fa720a721a722a722a724a724a726a726a728a728a72aa72aa72ca72ca72ea72ea730a731a732a732a734a734a736a736a738a738a73aa73aa73ca73ca73ea73ea740a740a742a742a744a744a746a746a748a748a74aa74aa74ca74ca74ea74ea750a750a752a752a754a754a756a756a758a758a75aa75aa75ca75ca75ea75ea760a760a762a762a764a764a766a766a768a768a76aa76aa76ca76ca76ea76ea770a771a772a773a774a775a776a777a778a779a779a77ba77ba77da77ea77ea780a780a782a782a784a784a786a786a788a789a78aa78ba78ba78da78ea78fa790a791a792a793a794a795a796a797a798a799a79aa79ba79ca79da79ea79fa7a0a7a1a7a2a7a3a7a4a7a5a7a6a7a7a7a8a7a9a7aaa7aba7aca7ada7aea7afa7b0a7b1a7b2a7b3a7b4a7b5a7b6a7b7a7b8a7b9a7baa7bba7bca7bda7bea7bfa7c0a7c1a7c2a7c3a7c4a7c5a7c6a7c7a7c8a7c9a7caa7cba7cca7cda7cea7cfa7d0a7d1a7d2a7d3a7d4a7d5a7d6a7d7a7d8a7d9a7daa7dba7dca7dda7dea7dfa7e0a7e1a7e2a7e3a7e4a7e5a7e6a7e7a7e8a7e9a7eaa7eba7eca7eda7eea7efa7f0a7f1a7f2a7f3a7f4a7f5a7f6a7f7a7f8a7f9a7faa7fba7fca7fda7fea7ffa751515151'),
    'LCMapStringW/5/7': (256, 305419896, '00a701a702a703a704a705a706a707a708a709a70aa70ba70ca70da70ea70fa710a711a712a713a714a715a716a717a718a719a71aa71ba71ca71da71ea71fa720a721a723a723a725a725a727a727a729a729a72ba72ba72da72da72fa72fa730a731a733a733a735a735a737a737a739a739a73ba73ba73da73da73fa73fa741a741a743a743a745a745a747a747a749a749a74ba74ba74da74da74fa74fa751a751a753a753a755a755a757a757a759a759a75ba75ba75da75da75fa75fa761a761a763a763a765a765a767a767a769a769a76ba76ba76da76da76fa76fa770a771a772a773a774a775a776a777a778a77aa77aa77ca77ca7791d7fa77fa781a781a783a783a785a785a787a787a788a789a78aa78ca78ca78da78ea78fa790a791a792a793a794a795a796a797a798a799a79aa79ba79ca79da79ea79fa7a0a7a1a7a2a7a3a7a4a7a5a7a6a7a7a7a8a7a9a7aaa7aba7aca7ada7aea7afa7b0a7b1a7b2a7b3a7b4a7b5a7b6a7b7a7b8a7b9a7baa7bba7bca7bda7bea7bfa7c0a7c1a7c2a7c3a7c4a7c5a7c6a7c7a7c8a7c9a7caa7cba7cca7cda7cea7cfa7d0a7d1a7d2a7d3a7d4a7d5a7d6a7d7a7d8a7d9a7daa7dba7dca7dda7dea7dfa7e0a7e1a7e2a7e3a7e4a7e5a7e6a7e7a7e8a7e9a7eaa7eba7eca7eda7eea7efa7f0a7f1a7f2a7f3a7f4a7f5a7f6a7f7a7f8a7f9a7faa7fba7fca7fda7fea7ffa751515151'),
    'LCMapStringW/5/8': (256, 305419896, '00d801d802d803d804d805d806d807d808d809d80ad80bd80cd80dd80ed80fd810d811d812d813d814d815d816d817d818d819d81ad81bd81cd81dd81ed81fd820d821d822d823d824d825d826d827d828d829d82ad82bd82cd82dd82ed82fd830d831d832d833d834d835d836d837d838d839d83ad83bd83cd83dd83ed83fd840d841d842d843d844d845d846d847d848d849d84ad84bd84cd84dd84ed84fd850d851d852d853d854d855d856d857d858d859d85ad85bd85cd85dd85ed85fd860d861d862d863d864d865d866d867d868d869d86ad86bd86cd86dd86ed86fd870d871d872d873d874d875d876d877d878d879d87ad87bd87cd87dd87ed87fd880d881d882d883d884d885d886d887d888d889d88ad88bd88cd88dd88ed88fd890d891d892d893d894d895d896d897d898d899d89ad89bd89cd89dd89ed89fd8a0d8a1d8a2d8a3d8a4d8a5d8a6d8a7d8a8d8a9d8aad8abd8acd8add8aed8afd8b0d8b1d8b2d8b3d8b4d8b5d8b6d8b7d8b8d8b9d8bad8bbd8bcd8bdd8bed8bfd8c0d8c1d8c2d8c3d8c4d8c5d8c6d8c7d8c8d8c9d8cad8cbd8ccd8cdd8ced8cfd8d0d8d1d8d2d8d3d8d4d8d5d8d6d8d7d8d8d8d9d8dad8dbd8dcd8ddd8ded8dfd8e0d8e1d8e2d8e3d8e4d8e5d8e6d8e7d8e8d8e9d8ead8ebd8ecd8edd8eed8efd8f0d8f1d8f2d8f3d8f4d8f5d8f6d8f7d8f8d8f9d8fad8fbd8fcd8fdd8fed8ffd851515151'),
    'LCMapStringW/5/9': (256, 305419896, '00d801d802d803d804d805d806d807d808d809d80ad80bd80cd80dd80ed80fd810d811d812d813d814d815d816d817d818d819d81ad81bd81cd81dd81ed81fd820d821d822d823d824d825d826d827d828d829d82ad82bd82cd82dd82ed82fd830d831d832d833d834d835d836d837d838d839d83ad83bd83cd83dd83ed83fd840d841d842d843d844d845d846d847d848d849d84ad84bd84cd84dd84ed84fd850d851d852d853d854d855d856d857d858d859d85ad85bd85cd85dd85ed85fd860d861d862d863d864d865d866d867d868d869d86ad86bd86cd86dd86ed86fd870d871d872d873d874d875d876d877d878d879d87ad87bd87cd87dd87ed87fd880d881d882d883d884d885d886d887d888d889d88ad88bd88cd88dd88ed88fd890d891d892d893d894d895d896d897d898d899d89ad89bd89cd89dd89ed89fd8a0d8a1d8a2d8a3d8a4d8a5d8a6d8a7d8a8d8a9d8aad8abd8acd8add8aed8afd8b0d8b1d8b2d8b3d8b4d8b5d8b6d8b7d8b8d8b9d8bad8bbd8bcd8bdd8bed8bfd8c0d8c1d8c2d8c3d8c4d8c5d8c6d8c7d8c8d8c9d8cad8cbd8ccd8cdd8ced8cfd8d0d8d1d8d2d8d3d8d4d8d5d8d6d8d7d8d8d8d9d8dad8dbd8dcd8ddd8ded8dfd8e0d8e1d8e2d8e3d8e4d8e5d8e6d8e7d8e8d8e9d8ead8ebd8ecd8edd8eed8efd8f0d8f1d8f2d8f3d8f4d8f5d8f6d8f7d8f8d8f9d8fad8fbd8fcd8fdd8fed8ffd851515151'),
    'LCMapStringEx/1/0': (6, 305419896, '4100420043003100c9000000515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/1': (5, 305419896, '6100620063003100e9005151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/2': (4, 305419896, '410042004300000051515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/3': (4, 305419896, '410042004300000051515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/4': (4, 305419896, '410042004300000051515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/5': (4, 305419896, '410042004300000051515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/6': (0, 87, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/7': (4, 305419896, None),
    'LCMapStringEx/1/8': (0, 122, '5151515151515151'),
    'LCMapStringEx/1/9': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/10': (0, 87, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/11': (0, 87, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/12': (0, 87, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/13': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/14': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/15': (5, 305419896, 'df003101c401c90000005151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/1/16': (4, 305419896, '3001c6012a21000051515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/2/0': (0, 1004, '515151515151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/2/1': (2, 305419896, '01d828dc5151515151515151515151515151515151515151515151515151515151515151'),
    'LCMapStringEx/2/2': (256, 305419896, '00000100020003000400050006000700080009000a000b000c000d000e000f0010001100120013001400150016001700180019001a001b001c001d001e001f0020002100220023002400250026002700280029002a002b002c002d002e002f0030003100320033003400350036003700380039003a003b003c003d003e003f0040004100420043004400450046004700480049004a004b004c004d004e004f0050005100520053005400550056005700580059005a005b005c005d005e005f0060004100420043004400450046004700480049004a004b004c004d004e004f0050005100520053005400550056005700580059005a007b007c007d007e007f0080008100820083008400850086008700880089008a008b008c008d008e008f0090009100920093009400950096009700980099009a009b009c009d009e009f00a000a100a200a300a400a500a600a700a800a900aa00ab00ac00ad00ae00af00b000b100b200b300b400b500b600b700b800b900ba00bb00bc00bd00be00bf00c000c100c200c300c400c500c600c700c800c900ca00cb00cc00cd00ce00cf00d000d100d200d300d400d500d600d700d800d900da00db00dc00dd00de00df00c000c100c200c300c400c500c600c700c800c900ca00cb00cc00cd00ce00cf00d000d100d200d300d400d500d600f700d800d900da00db00dc00dd00de00780151515151'),
    'LCMapStringEx/2/3': (256, 305419896, '00000100020003000400050006000700080009000a000b000c000d000e000f0010001100120013001400150016001700180019001a001b001c001d001e001f0020002100220023002400250026002700280029002a002b002c002d002e002f0030003100320033003400350036003700380039003a003b003c003d003e003f0040006100620063006400650066006700680069006a006b006c006d006e006f0070007100720073007400750076007700780079007a005b005c005d005e005f0060006100620063006400650066006700680069006a006b006c006d006e006f0070007100720073007400750076007700780079007a007b007c007d007e007f0080008100820083008400850086008700880089008a008b008c008d008e008f0090009100920093009400950096009700980099009a009b009c009d009e009f00a000a100a200a300a400a500a600a700a800a900aa00ab00ac00ad00ae00af00b000b100b200b300b400b500b600b700b800b900ba00bb00bc00bd00be00bf00e000e100e200e300e400e500e600e700e800e900ea00eb00ec00ed00ee00ef00f000f100f200f300f400f500f600d700f800f900fa00fb00fc00fd00fe00df00e000e100e200e300e400e500e600e700e800e900ea00eb00ec00ed00ee00ef00f000f100f200f300f400f500f600f700f800f900fa00fb00fc00fd00fe00ff0051515151'),
    'LCMapStringEx/2/4': (256, 305419896, '00010001020102010401040106010601080108010a010a010c010c010e010e0110011001120112011401140116011601180118011a011a011c011c011e011e0120012001220122012401240126012601280128012a012a012c012c012e012e01300131013201320134013401360136013801390139013b013b013d013d013f013f014101410143014301450145014701470149014a014a014c014c014e014e0150015001520152015401540156015601580158015a015a015c015c015e015e0160016001620162016401640166016601680168016a016a016c016c016e016e01700170017201720174017401760176017801790179017b017b017d017d017f0143028101820182018401840186018701870189018a018b018b018d018e018f0190019101910193019401f60196019701980198013d029b019c019d0120029f01a001a001a201a201a401a401a601a701a701a901aa01ab01ac01ac01ae01af01af01b101b201b301b301b501b501b701b801b801ba01bb01bc01bc01be01f701c001c101c201c301c401c501c401c701c801c701ca01cb01ca01cd01cd01cf01cf01d101d101d301d301d501d501d701d701d901d901db01db018e01de01de01e001e001e201e201e401e401e601e601e801e801ea01ea01ec01ec01ee01ee01f001f101f201f101f401f401f601f701f801f801fa01fa01fc01fc01fe01fe0151515151'),
    'LCMapStringEx/2/5': (256, 305419896, '01010101030103010501050107010701090109010b010b010d010d010f010f0111011101130113011501150117011701190119011b011b011d011d011f011f0121012101230123012501250127012701290129012b012b012d012d012f012f013001310133013301350135013701370138013a013a013c013c013e013e01400140014201420144014401460146014801480149014b014b014d014d014f014f0151015101530153015501550157015701590159015b015b015d015d015f015f0161016101630163016501650167016701690169016b016b016d016d016f016f0171017101730173017501750177017701ff007a017a017c017c017e017e017f01800153028301830185018501540288018801560257028c018c018d01dd0159025b029201920160026302950169026802990199019a019b016f0272029e017502a101a101a301a301a501a5018002a801a8018302aa01ab01ad01ad018802b001b0018a028b02b401b401b601b6019202b901b901ba01bb01bd01bd01be01bf01c001c101c201c301c601c501c601c901c801c901cc01cb01cc01ce01ce01d001d001d201d201d401d401d601d601d801d801da01da01dc01dc01dd01df01df01e101e101e301e301e501e501e701e701e901e901eb01eb01ed01ed01ef01ef01f001f301f201f301f501f5019501bf01f901f901fb01fb01fd01fd01ff01ff0151515151'),
    'LCMapStringEx/2/6': (256, 305419896, '00040104020403040404050406040704080409040a040b040c040d040e040f0410041104120413041404150416041704180419041a041b041c041d041e041f0420042104220423042404250426042704280429042a042b042c042d042e042f0410041104120413041404150416041704180419041a041b041c041d041e041f0420042104220423042404250426042704280429042a042b042c042d042e042f0400040104020403040404050406040704080409040a040b040c040d040e040f0460046004620462046404640466046604680468046a046a046c046c046e046e0470047004720472047404740476047604780478047a047a047c047c047e047e0480048004820483048404850486048704880489048a048a048c048c048e048e0490049004920492049404940496049604980498049a049a049c049c049e049e04a004a004a204a204a404a404a604a604a804a804aa04aa04ac04ac04ae04ae04b004b004b204b204b404b404b604b604b804b804ba04ba04bc04bc04be04be04c004c104c104c304c304c504c504c704c704c904c904cb04cb04cd04cd04c004d004d004d204d204d404d404d604d604d804d804da04da04dc04dc04de04de04e004e004e204e204e404e404e604e604e804e804ea04ea04ec04ec04ee04ee04f004f004f204f204f404f404f604f604f804f804fa04fa04fc04fc04fe04fe0451515151'),
    'LCMapStringEx/2/7': (256, 305419896, '50045104520453045404550456045704580459045a045b045c045d045e045f0430043104320433043404350436043704380439043a043b043c043d043e043f0440044104420443044404450446044704480449044a044b044c044d044e044f0430043104320433043404350436043704380439043a043b043c043d043e043f0440044104420443044404450446044704480449044a044b044c044d044e044f0450045104520453045404550456045704580459045a045b045c045d045e045f0461046104630463046504650467046704690469046b046b046d046d046f046f0471047104730473047504750477047704790479047b047b047d047d047f047f0481048104820483048404850486048704880489048b048b048d048d048f048f0491049104930493049504950497049704990499049b049b049d049d049f049f04a104a104a304a304a504a504a704a704a904a904ab04ab04ad04ad04af04af04b104b104b304b304b504b504b704b704b904b904bb04bb04bd04bd04bf04bf04cf04c204c204c404c404c604c604c804c804ca04ca04cc04cc04ce04ce04cf04d104d104d304d304d504d504d704d704d904d904db04db04dd04dd04df04df04e104e104e304e304e504e504e704e704e904e904eb04eb04ed04ed04ef04ef04f104f104f304f304f504f504f704f704f904f904fb04fb04fd04fd04ff04ff0451515151'),
    'LCMapStringEx/2/8': (256, 305419896, '081f091f0a1f0b1f0c1f0d1f0e1f0f1f081f091f0a1f0b1f0c1f0d1f0e1f0f1f181f191f1a1f1b1f1c1f1d1f161f171f181f191f1a1f1b1f1c1f1d1f1e1f1f1f281f291f2a1f2b1f2c1f2d1f2e1f2f1f281f291f2a1f2b1f2c1f2d1f2e1f2f1f381f391f3a1f3b1f3c1f3d1f3e1f3f1f381f391f3a1f3b1f3c1f3d1f3e1f3f1f481f491f4a1f4b1f4c1f4d1f461f471f481f491f4a1f4b1f4c1f4d1f4e1f4f1f501f591f521f5b1f541f5d1f561f5f1f581f591f5a1f5b1f5c1f5d1f5e1f5f1f681f691f6a1f6b1f6c1f6d1f6e1f6f1f681f691f6a1f6b1f6c1f6d1f6e1f6f1fba1fbb1fc81fc91fca1fcb1fda1fdb1ff81ff91fea1feb1ffa1ffb1f7e1f7f1f881f891f8a1f8b1f8c1f8d1f8e1f8f1f881f891f8a1f8b1f8c1f8d1f8e1f8f1f981f991f9a1f9b1f9c1f9d1f9e1f9f1f981f991f9a1f9b1f9c1f9d1f9e1f9f1fa81fa91faa1fab1fac1fad1fae1faf1fa81fa91faa1fab1fac1fad1fae1faf1fb81fb91fb21fbc1fb41fb51fb61fb71fb81fb91fba1fbb1fbc1fbd1fbe1fbf1fc01fc11fc21fcc1fc41fc51fc61fc71fc81fc91fca1fcb1fcc1fcd1fce1fcf1fd81fd91fd21fd31fd41fd51fd61fd71fd81fd91fda1fdb1fdc1fdd1fde1fdf1fe81fe91fe21fe31fe41fec1fe61fe71fe81fe91fea1feb1fec1fed1fee1fef1ff01ff11ff21ffc1ff41ff51ff61ff71ff81ff91ffa1ffb1ffc1ffd1ffe1fff1f51515151'),
    'LCMapStringEx/2/9': (256, 305419896, '001f011f021f031f041f051f061f071f001f011f021f031f041f051f061f071f101f111f121f131f141f151f161f171f101f111f121f131f141f151f1e1f1f1f201f211f221f231f241f251f261f271f201f211f221f231f241f251f261f271f301f311f321f331f341f351f361f371f301f311f321f331f341f351f361f371f401f411f421f431f441f451f461f471f401f411f421f431f441f451f4e1f4f1f501f511f521f531f541f551f561f571f581f511f5a1f531f5c1f551f5e1f571f601f611f621f631f641f651f661f671f601f611f621f631f641f651f661f671f701f711f721f731f741f751f761f771f781f791f7a1f7b1f7c1f7d1f7e1f7f1f801f811f821f831f841f851f861f871f801f811f821f831f841f851f861f871f901f911f921f931f941f951f961f971f901f911f921f931f941f951f961f971fa01fa11fa21fa31fa41fa51fa61fa71fa01fa11fa21fa31fa41fa51fa61fa71fb01fb11fb21fb31fb41fb51fb61fb71fb01fb11f701f711fb31fbd1fbe1fbf1fc01fc11fc21fc31fc41fc51fc61fc71f721f731f741f751fc31fcd1fce1fcf1fd01fd11fd21fd31fd41fd51fd61fd71fd01fd11f761f771fdc1fdd1fde1fdf1fe01fe11fe21fe31fe41fe51fe61fe71fe01fe11f7a1f7b1fe51fed1fee1fef1ff01ff11ff21ff31ff41ff51ff61ff71f781f791f7c1f7d1ff31ffd1ffe1fff1f51515151'),
    'LCMapStringEx/3/0': (0, 122, '5151515151515151'),
    'LCMapStringEx/3/1': (4, 305419896, '01d828dc01d829dc515151515151515151515151'),
    'LCMapStringEx/3/2': (4, 305419896, '01d827dc01d800dc515151515151515151515151'),
    'GetStringTypeA/1/0': (1, 305419896, '8203010384024802100268020203000251515151'),
    'GetStringTypeA/1/1': (1, 305419896, '0100010003000a000b0009000100040051515151'),
    'GetStringTypeA/1/2': (1, 305419896, '4080408040004800480008000380480051515151'),
    'GetStringTypeA/1/3': (1, 305419896, '8203820320025151515151515151515151515151'),
    'GetStringTypeA/1/4': (1, 305419896, '8203820320025151515151515151515151515151'),
    'GetStringTypeA/1/5': (0, 87, '5151515151515151515151515151515151515151'),
    'GetStringTypeA/1/6': (0, 1004, '5151515151515151515151515151515151515151'),
    'GetStringTypeA/1/7': (0, 1004, '5151515151515151515151515151515151515151'),
    'GetStringTypeA/1/8': (0, 1004, '5151515151515151515151515151515151515151'),
    'GetStringTypeA/1/9': (0, 87, '5151515151515151515151515151515151515151'),
    'GetStringTypeA/1/10': (0, 87, None),
    'GetStringTypeA/1/11': (1, 305419896, '8203200282035151515151515151515151515151'),
    'GetStringTypeA/1/12': (1, 305419896, '0100010051515151515151515151515151515151'),
    'GetStringTypeA/1/13': (1, 305419896, '0380008051515151515151515151515151515151'),
    'GetStringTypeA/1/14': (1, 305419896, '8203840248025151515151515151515151515151'),
    'GetStringTypeA/2/0': (1, 305419896, '200220022002200220022002200220022002680228022802280228022002200220022002200220022002200220022002200220022002200220022002200220024802100210021002100210021002100210021002100210021002100210021002840284028402840284028402840284028402840210021002100210021002100210028103810381038103810381030103010301030103010301030103010301030103010301030103010301030103010301030103010310021002100210021002100282038203820382038203820302030203020302030203020302030203020302030203020302030203020302030203020302030203100210021002100220020002200210020203100210021002100200021002010310020103200201032002200210021002100210021002100210020002000202031002020320020203010348021002100210021002100210021002100210021203100210023002100210021002100214021402100212031002100210021402120310021002100210021002010301030103010301030103010301030103010301030103010301030103010301030103010301030103010301031002010301030103010301030103010302030203020302030203020302030203020302030203020302030203020302030203020302030203020302030203020310020203020302030203020302030203020351515151'),
    'GetStringTypeA/2/1': (1, 305419896, '0000000000000000000000000000000000000900080009000a0008000000000000000000000000000000000000000000000000000000000008000800080009000a000b000b000500050005000b000b000b000b000b0004000700040007000700030003000300030003000300030003000300030007000b000b000b000b000b000b00010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000b000b000b000b000b000b00010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000b000b000b000b000000050000000b0001000b000b000b000b000b00050001000b00010000000100000000000b000b000b000b000b000b000b000b000b0001000b00010000000100010007000b0005000500050005000b000b000b000b0001000b000b0000000b000b0005000500030003000b0001000b000b000b00030001000b000b000b000b000b00010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000b0001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000b000100010001000100010001000100010051515151'),
    'GetStringTypeA/2/2': (1, 305419896, '00000000000000000000000000000000000008000800080008000800000000000000000000000000000000000000000000000000000000000000000000000000480048004804480048044800480040044800480048004800480040044800480440004000400040004000400040004000400040004800480048004804480048004804408040804080408040804080408040804080408040804080408040804080408040804080408040804080408040804080408040804800480448004a0448044a044080408040804080408040804080408040804080408040804080408040804080408040804080408040804080408040804080408048004800480048040000080000000000008000000000000000000a000000028000000080000002800000000080008000800080000000000400040a040800028000000080000002800280080008004800480008004800480008000a040800008408004800080408004a0408000800000000000a04088008000a000a040000008408000000000000000800038003800380038003800380008003800380038003800380038003800380038000800380038003800380038003800800038003800380038003800380008000800380038003800380038003800080038003800380038003800380038003800380008003800380038003800380038008000380038003800380038003800080038051515151'),
}
# END EXPECTED
