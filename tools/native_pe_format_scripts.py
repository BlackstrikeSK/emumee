"""Self-checking printf guests for msvcrt, ucrtbase, user32 and shlwapi buffer formatters.

Each call formats into its own output region, which the image prefills with 'Q'. After the call the guest
checks the result, the last error and the region's bytes up to two units past the last byte the call should
write. Every expected value is what the installed Windows produces; the guests' native twins exit 1 on it.
"""
import struct

from native_pe_probe_scripts import ProbeScript
from native_pe_script_guest import BUFFERS, POISON, twin as base_twin
from native_pe_winstrings_guest import packed

UCRT, PRIVATE = 'ucrtbase', 'api-ms-win-crt-private-l1-1-0'
COMMON = ('__stdio_common_vswprintf', '_o___stdio_common_vswprintf')
EXPORTS = {
    'sprintf': dict(argc=2, modules=('msvcrt',), convention='cdecl'),
    '_snprintf': dict(argc=3, modules=('msvcrt',), convention='cdecl'),
    '_vsnprintf': dict(argc=4, modules=('msvcrt',), convention='cdecl'),
    '_snwprintf': dict(argc=3, modules=('msvcrt',), convention='cdecl'),
    '_vsnwprintf': dict(argc=4, modules=('msvcrt',), convention='cdecl'),
    'swprintf_s': dict(argc=3, modules=('msvcrt',), convention='cdecl'),
    '_snwprintf_s': dict(argc=4, modules=('msvcrt',), convention='cdecl'),
    'wsprintfA': dict(argc=2, modules=('user32',), convention='cdecl'),
    'wsprintfW': dict(argc=2, modules=('user32',), convention='cdecl'),
    'wvsprintfA': dict(argc=3, modules=('user32',)),
    'wvsprintfW': dict(argc=3, modules=('user32',)),
    'wnsprintfA': dict(argc=3, modules=('shlwapi',), convention='cdecl'),
    'wnsprintfW': dict(argc=3, modules=('shlwapi',), convention='cdecl'),
    'wvnsprintfA': dict(argc=4, modules=('shlwapi',)),
    # x86 passes the 64-bit ucrt options in two slots.
    **{name: dict(argc={'x86': 7, 'x64': 6}, modules=(UCRT, PRIVATE), convention='cdecl') for name in COMMON},
}

# Shapes: (dialect, wide, va_list, bound).
SHAPES = {
    'sprintf': ('msvcrt', False, False, 'unbounded'),
    '_snprintf': ('msvcrt', False, False, 'legacy'),
    '_vsnprintf': ('msvcrt', False, True, 'legacy'),
    '_snwprintf': ('msvcrt', True, False, 'legacy'),
    '_vsnwprintf': ('msvcrt', True, True, 'legacy'),
    'swprintf_s': ('secure', True, False, 'secure'),
    '_snwprintf_s': ('secure', True, False, 'secure-counted'),
    'wsprintfA': ('user32', False, False, 'user32'),
    'wsprintfW': ('user32', True, False, 'user32'),
    'wvsprintfA': ('user32', False, True, 'user32'),
    'wvsprintfW': ('user32', True, True, 'user32'),
    'wnsprintfA': ('shlwapi', False, False, 'shlwapi'),
    'wnsprintfW': ('shlwapi', True, False, 'shlwapi'),
    'wvnsprintfA': ('shlwapi', False, True, 'shlwapi'),
    '__stdio_common_vswprintf': ('ucrt', True, True, 'ucrt'),
    '_o___stdio_common_vswprintf': ('ucrt', True, True, 'ucrt'),
}
for _name, _spec in EXPORTS.items():
    _spec['parts'] = 3 if SHAPES[_name][3] == 'ucrt' else 2


class Narrow(str):
    """A narrow string argument."""


class Wide(str):
    """A wide string argument."""


class Text(str):
    """A string argument of the width a plain %s reads in this dialect."""


class Quad(int):
    """A 64-bit integer argument (two slots on x86)."""


BIG = -1234567890123
# (format, arguments, msvcrt text, user32 text or None for the same). The texts were measured on the
# installed msvcrt.dll and user32.dll (probes/fmt.c); shlwapi and ucrt render as msvcrt does.
CASES = [
    ('%d|%i|%u|%u', [-5, 7, -1, 3000000000], '-5|7|4294967295|3000000000', None),
    ('%x|%X|%o|%#x|%#X|%#o', [255, 255, 8, 255, 255, 8], 'ff|FF|10|0xff|0XFF|010', 'ff|FF|o|0x8|0XFF|o'),
    ('%5d|%-5d|%05d|%+d|% d|%.3d', [42] * 6, '   42|42   |00042|+42| 42|042', '   42|42   |00042|+d| d|042'),
    ('%8.3d|%-08d|%05d|%+05d|% 5d', [42, 42, -42, 42, 42], '     042|42      |-0042|+0042|   42',
     '     042|42      |-0042|+05d| 5d'),
    ('[%.0d|%5.0d|%.0x|%#.0x]', [0] * 4, '[|     ||]', '[0|    0|0|0x0]'),
    ('%#x|%#o|%#5x|%#05x|%#.3x', [0, 0, 10, 10, 10], '0|0|  0xa|0x00a|0x00a', '0x0|o|    0x0|0x0000a|0x00a'),
    ('%s|%5s|%-5s|%.2s|%5.1s', [Text('abc')] * 5, 'abc|  abc|abc  |ab|    a', None),
    ('%c|%3c|%-3c|%%|%05s', [65, 66, 67, Text('ab')], 'A|  B|C  |%|000ab', None),
    ('%hd|%hu|%hx|%ld|%lx', [0x12345, 0x1fffe, 0x12345, -2, 0xabcdef], '9029|65534|2345|-2|abcdef',
     '9029|131070|12345|-2|abcdef'),
    ('%I64d|%I64x', [Quad(BIG), Quad(BIG)], '-1234567890123|fffffee08e04fb35', None),
    ('%lld|%llu', [Quad(BIG), Quad(BIG)], '-1234567890123|18446742839141661493', 'ld|lu'),
    ('%I64u|%I64X', [Quad(0x123456789abcdef0)] * 2, '1311768467463790320|123456789ABCDEF0', None),
    ('%p|%p', [0x1234, 0], None, None),
    ('%*d|%-*d|%.*d|%*.*d', [5, 1, 5, 2, 4, 3, 6, 2, 4], '    1|2    |0003|    04', '*d|*d|*d|*.*d'),
    ('%*d|%.*d|%.*s', [-4, 7, -2, 9, 1, Text('xyz')], '7   |9|x', '*d|*d|*s'),
    ('%hs|%ls|%hc|%lc', [Narrow('na'), Wide('wi'), 104, 76], 'na|wi|h|L', None),
    ('%s|%.3s', [0, 0], '(null)|(nu', '|'),
    ('%u%%|%%%d|%5%|%-5%|', [1, 2], '1%|%2|%|%|', None),
    ('%q|%y|%', [1, 2], 'q|y|', None),
    ('%X|%x|%lu|%li|%lX', [0xDEADBEEF, 0xDEADBEEF, 4000000000, -3, 0xabcd], 'DEADBEEF|deadbeef|4000000000|-3|ABCD',
     None),
]
# A secure formatter refuses these after writing the prefix shown.
SECURE_REFUSALS = {'%u%%|%%%d|%5%|%-5%|': '1%|%2|', '%q|%y|%': ''}
LONG = 'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH%d'


def wide_text(dialect, wide, options):
    """Whether a plain %s reads a wide string."""
    if dialect == 'ucrt':
        return bool(options & 4)
    return wide


def rendered(case, dialect, width):
    """(text, refused) for one case in one dialect."""
    fmt, arguments, text, user32 = case
    if fmt == '%p|%p':
        digits = 2 * width
        return f'{0x1234:0{digits}X}|{0:0{digits}X}', False
    if dialect == 'user32' and user32 is not None:
        return user32, False
    if dialect == 'secure' and fmt in SECURE_REFUSALS:
        return SECURE_REFUSALS[fmt], True
    return text, False


def planned(text, refused, bound, count=None, size=None, options=0):
    """The units the call writes, an extra terminator offset (or None) and the result, as measured."""
    n = len(text)
    units = [ord(c) for c in text]
    if bound in ('unbounded', 'user32'):
        if refused:
            return units + [0], None, -1
        shown = min(n, 1024) if bound == 'user32' else n
        return units[:shown] + [0], None, shown
    if bound == 'legacy':
        if refused:
            return (units + [0])[:count], None, -1
        if n < count:
            return units + [0], None, n
        if n == count:
            return units, None, n
        return units[:count], None, -1
    if bound == 'shlwapi':
        if count <= 0:
            return ([0] if count < 0 else []), None, -1
        if n < count:
            return units + [0], None, n
        return units[:count - 1] + [0], None, -1
    if bound in ('secure', 'secure-counted'):
        truncate = count == 'truncate'
        counted = bound == 'secure-counted' and not truncate and count < size
        capacity = count + 1 if counted else size
        last = capacity - 1
        if refused:
            prefix = units[:capacity - 1] or [0]
            prefix[0] = 0
            return prefix, last, -1
        if n < capacity:
            return units + [0], last, n
        out = units[:capacity - 1]
        if not counted and not truncate:
            out = out[:] or [0]
            out[0] = 0
        return out, last, -1
    if bound == 'ucrt':
        legacy, standard = options & 1, options & 2
        if count == 0:
            return [], None, (n if standard else -1)
        if n < count:
            return units + [0], None, n
        if legacy:
            return units[:count], None, (n if n == count else -1)
        return units[:count - 1] + [0], None, (n if standard else -2)
    raise ValueError(bound)


# The native twin enters here: the stub calls the guest entry and passes its result to ExitProcess. A process
# whose main thread merely returns ends with the exit code of its last thread, and the loader's worker
# threads (started for msvcrt, ucrtbase, user32 and shlwapi) can outlive the main thread with code 0.
STUB = 0x1FE0


def twin(image, width):
    data = bytearray(base_twin(image, width))
    optional = struct.unpack_from('<I', data, 0x3c)[0] + 24
    struct.pack_into('<I', data, optional + 16, STUB)
    return bytes(data)


class FormatScript(ProbeScript):
    """Adds data placement in the scratch area, byte-exact region checks and the twin's exit stub."""

    FIRST = 8  # Buffers 0..7 stay free for slots-style scratch use.

    def __init__(self, case, header, imports):
        super().__init__(case, header, (*imports, 'ExitProcess'))
        self.cursor = self.FIRST

    def place(self, raw):
        """Write `raw` into consecutive scratch buffers and return its address."""
        blocks = (len(raw) + 0x3f) // 0x40 or 1
        index = self.cursor
        self.cursor += blocks
        assert BUFFERS + self.cursor * 0x40 <= 0x7000, 'scratch area exhausted'
        self.fill(index, raw)
        return self.buffer(index)

    def same(self, address, raw, label):
        """Check that the guest bytes at `address` equal `raw`."""
        expected = self.place(raw)
        save, restore, rep = bytes.fromhex('5657'), bytes.fromhex('5f5e'), bytes.fromhex('f3a6')
        if self.wide:
            load = (bytes.fromhex('48be') + packed(address, 8) + bytes.fromhex('48bf') + packed(expected, 8))
        else:
            load = bytes.fromhex('be') + packed(address, 4) + bytes.fromhex('bf') + packed(expected, 4)
        code = save + load + bytes.fromhex('b9') + packed(len(raw), 4) + rep + restore
        self._branch(code, bytes.fromhex('74'), label)

    def finish(self):
        image = bytearray(super().finish())
        g = self.guest
        assert 0x1000 + len(g.code) <= STUB, 'guest code reaches the exit stub'
        thunk = 0x2080 + g.slots[self.names.index('ExitProcess')] * self.width
        call = bytes.fromhex('e8')
        indirect = bytes.fromhex('ff15')
        if self.wide:
            stub = bytes.fromhex('4883ec28') + call + struct.pack('<i', 0x1000 - (STUB + 9))
            stub += bytes.fromhex('89c1') + indirect + struct.pack('<i', thunk - (STUB + 17))
        else:
            stub = call + struct.pack('<i', 0x1000 - (STUB + 5))
            stub += bytes.fromhex('50') + indirect + packed(g.base + thunk, 4)
        offset = 0x200 + STUB - 0x1000
        image[offset:offset + len(stub)] = stub
        return bytes(image)


def encode(text, wide):
    return text.encode('utf-16-le' if wide else 'latin-1')


def build(case, header):
    s = FormatScript(case, header, ())
    export, width = case['export'], case['width']
    dialect, wide, listed, bound = SHAPES[export]
    unit = 2 if wide else 1
    part = case['part']
    cdecl = EXPORTS[export].get('convention') == 'cdecl'

    def string(value, options):
        if isinstance(value, Narrow):
            return s.place(encode(value, False) + b'\0')
        if isinstance(value, Wide):
            return s.place(encode(value, True) + b'\0\0')
        as_wide = wide_text(dialect, wide, options)
        return s.place(encode(value, as_wide) + (b'\0\0' if as_wide else b'\0'))

    def slots(arguments, options):
        """Variadic slot values in order (x86 splits a Quad into two slots)."""
        values = []
        for value in arguments:
            if isinstance(value, str):
                values.append(string(value, options))
            elif isinstance(value, Quad):
                quad = value & ((1 << 64) - 1)
                values.extend([quad & 0xffffffff, quad >> 32] if width == 4 else [quad])
            else:
                values.append(value & ((1 << (8 * width)) - 1))
        return values

    def one(fmt, arguments, text, refused, *, count=None, size=None, options=0):
        counted = count if isinstance(count, int) else 0
        region_size = max(len(text) + 8, (size or 0) + 4, counted + 4, 16) * unit
        region = s.place(b'Q' * region_size)
        units, last, result = planned(text, refused, bound, count=count, size=size, options=options)
        image = bytearray(b'Q' * region_size)
        for position, value in enumerate(units):
            image[position * unit:(position + 1) * unit] = value.to_bytes(unit, 'little')
        end = len(units) * unit
        if last is not None:
            image[last * unit:(last + 1) * unit] = bytes(unit)
            end = max(end, (last + 1) * unit)
        checked = min(region_size, end + 2 * unit)
        format_address = s.place(encode(fmt, wide) + bytes(unit))
        values = slots(arguments, options)
        if listed:
            variadic = [s.place(b''.join(packed(v, width) for v in values) or bytes(width))]
        else:
            variadic = values
        if bound in ('unbounded', 'user32'):
            fixed = [region, format_address]
        elif bound in ('legacy', 'shlwapi'):
            fixed = [region, count & 0xffffffff if bound == 'shlwapi' else count, format_address]
        elif bound == 'secure':
            fixed = [region, size, format_address]
        elif bound == 'secure-counted':
            most = (1 << (8 * width)) - 1
            fixed = [region, size, most if count == 'truncate' else count, format_address]
        else:
            option_slots = [options, 0] if width == 4 else [options]
            fixed = [*option_slots, region, count, format_address, 0]
        s.call(export, [*fixed, *variadic], result=result & 0xffffffff, error=POISON, cdecl=cdecl)
        s.same(region, bytes(image[:checked]), f'{len(s.calls) - 1}:{export} output')

    def everything(options=0):
        for entry in CASES:
            text, refused = rendered(entry, dialect, width)
            kwargs = dict(options=options)
            if bound in ('legacy', 'shlwapi', 'ucrt'):
                kwargs['count'] = 64
            elif bound == 'secure':
                kwargs['size'] = 64
            elif bound == 'secure-counted':
                kwargs.update(size=64, count='truncate')
            one(entry[0], entry[1], text, refused, **kwargs)

    def bounds():
        short = 'ab7c'
        if bound == 'legacy':
            for count in (0, 1, 4, 5):
                one('ab%dc', [7], short, False, count=count)
            one(LONG, [1], LONG.replace('%d', '1'), False, count=40)
            one('%n|%d', [0, 1], '', True, count=64)
        elif bound == 'shlwapi':
            for count in (0, 1, 4, 5, -1):
                one('ab%dc', [7], short, False, count=count)
            one(LONG, [1], LONG.replace('%d', '1'), False, count=40)
            one('%n|%d|%e', [0, 1], 'n|0|e', False, count=64)
        elif bound == 'secure':
            for size in (1, 4, 5, 6):
                one('ab%dc', [7], short, False, size=size)
            one('x%ny', [0], 'x', True, size=20)
        elif bound == 'secure-counted':
            for size, count in ((1, 3), (4, 4), (5, 3), (6, 4), (4, 'truncate'), (6, 'truncate'), (1, 'truncate')):
                one('ab%dc', [7], short, False, size=size, count=count)
        elif bound == 'ucrt':
            for options in (0, 1, 2, 4):
                for count in (0, 1, 4, 5):
                    one('ab%dc', [7], short, False, count=count, options=options)
        elif bound == 'unbounded':
            one('ab%dc', [7], short, False)
            one('%n|%d', [0, 1], '', True)
        elif bound == 'user32':
            one('ab%dc', [7], short, False)
            one('%n|%d|%e|%f', [0, 1], 'n|0|e|f', False)

    def other_width():
        """%S and %C read the other width in the msvcrt, user32 and shlwapi dialects."""
        arguments, text = ([Narrow('na'), ord('z')], 'na|z') if wide else ([Wide('wi'), ord('z')], 'wi|z')
        if bound in ('legacy', 'shlwapi'):
            one('%S|%C', arguments, text, False, count=64)
        elif bound == 'secure-counted':
            one('%S|%C', arguments, text, False, size=64, count='truncate')
        elif bound == 'secure':
            one('%S|%C', arguments, text, False, size=64)
        else:
            one('%S|%C', arguments, text, False)

    if part == 1:
        everything()
    elif bound == 'ucrt' and part == 3:
        # The legacy wide specifiers option makes %s read wide strings and %S narrow ones.
        one('%s|%S|%hs', [Wide('wi'), Narrow('na'), Narrow('hs')], 'wi|na|hs', False, count=64, options=4)
        one('%s|%S|%hs', [Narrow('na'), Wide('wi'), Narrow('hs')], 'na|wi|hs', False, count=64, options=0)
        one('%c|%C', [ord('a'), ord('b')], 'a|b', False, count=64, options=0)
    else:
        bounds()
        if bound != 'ucrt':
            other_width()
    return s
