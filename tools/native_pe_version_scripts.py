"""Self-checking guests for the version.dll exports.

A guest asks for the version resource of its own image, which it finds with GetModuleFileName, so the native twin
and the contained run read the same resource from their own files. VerQueryValue guests also query blocks placed
in guest memory. Every expected value is what the installed Windows does.

Narrow text stays in the characters that code pages 1250 and 1252 share, because the host's ANSI code page differs
from the contained profile's.
"""
import struct

from native_pe_format_scripts import encode, twin
from native_pe_resource_scripts import RESOURCES, ImageScript, compile_tree
from native_pe_script_guest import NONZERO, POISON

__all__ = ['EXPORTS', 'build', 'twin']

SIZE_PARTS = ('normal', 'padded', 'names', 'languages', 'short', 'long', 'unsigned', 'empty', 'other', 'bare')
INFO_PARTS = ('normal', 'padded', 'small', 'tiny', 'short', 'long', 'unsigned', 'other', 'bare')
QUERY_PARTS = ('found', 'missing', 'text', 'plain', 'broken')
EXPORTS = {}
for _suffix in 'AW':
    for _name, _argc, _parts in (('GetFileVersionInfoSize', 2, SIZE_PARTS), ('GetFileVersionInfoSizeEx', 3, SIZE_PARTS),
                                 ('GetFileVersionInfo', 4, INFO_PARTS), ('GetFileVersionInfoEx', 5, INFO_PARTS),
                                 ('VerQueryValue', 4, QUERY_PARTS)):
        EXPORTS[_name + _suffix] = dict(argc=_argc, modules=('version',), parts=len(_parts))
FILE_NOT_FOUND, INVALID_DATA, INSUFFICIENT_BUFFER, NO_DATA, NO_TYPE = 2, 13, 122, 1812, 1813
RT_VERSION, NEUTRAL, US, GERMANY = 16, 0, 0x409, 0x407
MARKER = b'FE2X'


def align(value):
    return value + 3 & ~3


def node(key, value=b'', *, length=None, text=0, children=()):
    """One version node; `length` counts characters when `text` is set."""
    raw = bytes(6) + (key + '\0').encode('utf-16-le')
    raw += bytes(-len(raw) % 4) + value
    for child in children:
        raw += bytes(-len(raw) % 4) + child
    return struct.pack('<HHH', len(raw), len(value) if length is None else length, text) + raw[6:]


def string(key, value):
    raw = (value + '\0').encode('utf-16-le')
    return node(key, raw, length=len(raw) // 2, text=1)


def block(company='Acme \u00e9 Co', signature=0xFEEF04BD, name='VS_VERSION_INFO', extra=()):
    fixed = struct.pack('<13I', signature, 0x10000, 0x10002, 0x30004, 0x10002, 0x30004, 0x3F, 0, 0x40004, 1, 0, 0, 0)
    table = node('040904b0', text=1, children=[string('CompanyName', company), string('Empty', ''),
                                               string('Version', '1.2.3')])
    translation = node('Translation', struct.pack('<HH', 0x409, 0x4B0))
    return node(name, fixed, children=[node('StringFileInfo', text=1, children=[table]),
                                       node('VarFileInfo', text=1, children=[translation]), *extra])


BLOCK = block()
OTHER = block(company='Other')


def resized(raw, total):
    return struct.pack('<H', total) + raw[2:]


TREES = {
    'normal': {RT_VERSION: {1: {US: BLOCK}}},
    # The resource may be longer than the block, whose own length counts.
    'padded': {RT_VERSION: {1: {US: BLOCK + b'\xCC' * 10}}},
    'languages': {RT_VERSION: {1: {GERMANY: OTHER, NEUTRAL: BLOCK, US: OTHER}, 2: {NEUTRAL: OTHER}}},
    'short': {RT_VERSION: {1: {US: resized(BLOCK, 91)[:91]}}},
    'long': {RT_VERSION: {1: {US: resized(BLOCK, len(BLOCK) + 1)}}},
    'unsigned': {RT_VERSION: {1: {US: block(signature=0xFEEF04BC)}}},
    'empty': {RT_VERSION: {1: {US: resized(BLOCK, 0)}}},
    'other': {RT_VERSION: {2: {US: BLOCK}, 'NAMED': {US: BLOCK}}, 10: {1: {US: BLOCK}}},
    'bare': None,
}


def reported(raw):
    """The size GetFileVersionInfoSize asks for."""
    total = struct.unpack_from('<H', raw)[0]
    return 2 * align(total) + 4 if total else 0


def copied(raw, capacity, extended=False):
    """What GetFileVersionInfo leaves in a 'Q'-filled buffer; the Ex forms do not restore the fixed information."""
    total = struct.unpack_from('<H', raw)[0]
    kept = min(align(total), (capacity - 4) // 2 & ~3)
    image = bytearray(b'Q' * capacity)
    image[:min(total, kept)] = raw[:min(total, kept)]
    image[kept:kept + 4] = MARKER
    image[:2] = struct.pack('<H', kept)
    if capacity >= 96 and not extended:
        image[40:92] = raw[40:92]
    return bytes(image)


class VersionScript(ImageScript):
    def __init__(self, case, header):
        self.companions = frozenset({'VerQueryValueW'})
        self.export = case['export']
        self.unicode = self.export.endswith('W')
        self.finder = 'GetModuleFileNameW' if self.unicode else 'GetModuleFileNameA'
        super().__init__(case, header, (self.finder, 'VerQueryValueW'))
        self.texts = {}
        self.own = None

    def image(self, name):
        tree = TREES.get(name, TREES['normal'])
        if tree:
            self.resources = compile_tree(tree, RESOURCES)[0]
        return tree and tree.get(RT_VERSION, {}).get(1)

    def text(self, value):
        if value not in self.texts:
            self.texts[value] = self.place(encode(value + '\0', self.unicode))
        return self.texts[value]

    def path(self):
        """The guest's own file."""
        if self.own is None:
            self.own = self.place(bytes(520 * (2 if self.unicode else 1)))
            self.call(self.finder, [0, self.own, 520], result=NONZERO)
        return self.own


def measure(s, part):
    export = s.export

    def ask(name, result, error=0, *, flags=1):
        handle = s.place(b'QQQQQQQQ')
        s.call(export, [*([flags] if 'Ex' in export else []), name, handle], result=result, error=error)
        s.same(handle, bytes(4) + b'QQQQ', 'handle')

    languages = s.image(part)
    own = s.path()
    if part == 'names':
        missing = 'C:\\emumee-missing'
        for name, error in ((0, NO_DATA), ('', NO_DATA), ('C:\\', NO_DATA), ('.', NO_DATA),
                            (f'{missing}.dll', FILE_NOT_FOUND), (missing, FILE_NOT_FOUND),
                            (f'{missing}\\file.dll', FILE_NOT_FOUND), ('emumee-missing.dll', FILE_NOT_FOUND),
                            ('emumee-missing', FILE_NOT_FOUND), ('C:\\emumee-*.dll', FILE_NOT_FOUND)):
            ask(name if name == 0 else s.text(name), 0, error)
        ask(own, reported(BLOCK))
        s.call(export, [*([0] if 'Ex' in export else []), own, 0], result=reported(BLOCK), error=0)
        s.call(export, [*([0] if 'Ex' in export else []), 0, 0], result=0, error=NO_DATA)
    elif part in ('short', 'long', 'unsigned'):
        ask(own, 0, INVALID_DATA)
    elif not languages:
        ask(own, 0, NO_TYPE)
    else:
        size = reported(languages.get(NEUTRAL, languages.get(US)))
        for flags in (0, 1, 2, 4) if 'Ex' in export else (0,):
            ask(own, size, flags=flags)


def load(s, part):
    export = s.export
    extended = 'Ex' in export

    def ask(capacity, expected, error=0, *, name=None, handle=0, flags=1):
        region = s.output(len(expected) + 4)
        s.call(export, [*([flags] if 'Ex' in export else []), s.path() if name is None else name, handle, capacity,
                        region], result=0 if error else 1, error=error)
        s.same(region, expected + b'QQQQ', f'block with capacity {capacity}')
        return region

    languages = s.image(part)
    s.path()
    if part == 'normal':
        size = reported(BLOCK)
        region = ask(size, copied(BLOCK, size), handle=0x1234)
        out, length = s.place(b'Q' * 8), s.place(b'Q' * 8)
        s.call('VerQueryValueW', [region, s.place(encode('\\VarFileInfo\\Translation\0', True)), out, length],
               result=1, error=0)
        s.memory(out, region + BLOCK.index(struct.pack('<HH', 0x409, 0x4B0)), pointer=True)
        s.memory(length, 4)
        ask(size + 9, copied(BLOCK, size + 9))
    elif part == 'padded':
        size = reported(BLOCK)
        ask(size, copied(BLOCK, size))
    elif part == 'small':
        for capacity in (reported(BLOCK) - 1, 200, 97, 96):
            ask(capacity, copied(BLOCK, capacity, extended))
    elif part == 'tiny':
        for capacity in (92, 95):
            ask(capacity, copied(BLOCK, capacity), 0 if extended else INVALID_DATA)
        for capacity in (91, 1, 0):
            ask(capacity, b'Q' * capacity, INSUFFICIENT_BUFFER)
        # Below 72 bytes the name is not read.
        ask(71, b'', INSUFFICIENT_BUFFER, name=0)
        ask(72, b'', NO_DATA, name=0)
        ask(72, b'', FILE_NOT_FOUND, name=s.text('C:\\emumee-missing.dll'))
        ask(92, b'', NO_DATA, name=s.text('C:\\'))
    elif part in ('short', 'long'):
        ask(400, b'', INVALID_DATA)
    elif part == 'unsigned':
        raw = languages[US]  # Only the size query checks the signature.
        ask(reported(raw), copied(raw, reported(raw)))
    else:
        ask(400, b'', NO_TYPE)


COMPANY = '\\StringFileInfo\\040904b0\\CompanyName'


def query(s, part):
    export, wide = s.export, s.unicode

    def ask(at, path, offset, length, *, error=0, text=None):
        """`offset` is from the block, or None when the pointer stays as it was."""
        out, size = s.place(b'Q' * 8), s.place(b'Q' * 8)
        s.call(export, [at, s.text(path) if isinstance(path, str) else path, out, size],
               result=0 if error else 1, error=error)
        kept = int.from_bytes(b'Q' * s.width, 'little')
        s.memory(out, kept if offset is None else at + offset, pointer=True)
        s.memory(size, length)
        if text is not None:
            s.same(at + offset, text, f'{path} text')

    def place(raw, marked=True):
        total = struct.unpack_from('<H', raw)[0]
        room = raw + bytes(align(total) - len(raw)) if len(raw) < align(total) else raw
        return s.place(room + (MARKER if marked else b'QQQQ') + b'Q' * align(total))

    def value(raw, text):
        """Offset and length of a stored string."""
        return raw.index((text + '\0').encode('utf-16-le')), len(text) + 1

    def string_at(raw, text, marked=True):
        """(offset, length, bytes) as this export returns a string."""
        offset, length = value(raw, text)
        if wide:
            return offset, length, (text + '\0').encode('utf-16-le')
        total = align(len(raw))
        return (total + 4 + offset if marked else total + offset // 2), length, text.encode('cp1252') + b'\0'

    fixed = 40
    if part == 'found':
        at = place(BLOCK)
        for path in ('', '\\', '\\\\'):
            ask(at, path, fixed, 52)
        offset, length, text = string_at(BLOCK, 'Acme \u00e9 Co')
        for path in (COMPANY, COMPANY[1:], COMPANY.upper(), COMPANY.replace('\\', '\\\\') + '\\'):
            ask(at, path, offset, length, text=text)
        offset, length, text = string_at(BLOCK, '1.2.3')
        ask(at, '\\StringFileInfo\\040904B0\\Version', offset, length, text=text)
        translation = BLOCK.index(struct.pack('<HH', 0x409, 0x4B0))
        ask(at, '\\VarFileInfo\\Translation', translation, 4, text=struct.pack('<HH', 0x409, 0x4B0))
        # A node without a value answers with its key's terminator.
        key = 'StringFileInfo'.encode('utf-16-le')
        ask(at, '\\StringFileInfo', BLOCK.index(key) + len(key), 0)
        if not wide:
            ask(at, 0, fixed, 52)  # A NULL name is the root.
    elif part == 'missing':
        at = place(BLOCK)
        for path in ('\\Nope', '\\StringFileInfo\\040904b1', '\\StringFileInfo\\040904b0\\Nope', '\\CompanyName',
                     '/StringFileInfo', '\\StringFileInf', '\\StringFileInfo ', '\\VarFileInfo\\Translation\\x',
                     'VS_VERSION_INFO', COMPANY + '\\x'):
            ask(at, path, None, 0, error=NO_TYPE)
    elif part == 'text':
        # An empty string, one unit long, is reported at its key's terminator.
        at = place(BLOCK)
        key = 'Empty'.encode('utf-16-le')
        end = BLOCK.index(key) + len(key)
        if wide:
            ask(at, '\\StringFileInfo\\040904b0\\Empty', end, 1)
        else:
            ask(at, '\\StringFileInfo\\040904b0\\Empty', align(len(BLOCK)) + 4 + end, 1, text=b'\0')
        # A string without its terminator: the narrow form still ends its copy.
        raw = 'abcd'.encode('utf-16-le')
        custom = block(extra=[node('Custom', raw, length=4, text=1), node('Bytes', b'\x01\x02\x03', text=0)])
        at = place(custom)
        offset = custom.index(raw)
        if wide:
            ask(at, '\\Custom', offset, 4, text=raw)
        else:
            ask(at, '\\Custom', align(len(custom)) + 4 + offset, 4, text=b'abc\0')
        ask(at, '\\Bytes', custom.index(b'\x01\x02\x03'), 3)
    elif part == 'plain':
        # Without the marker the narrow text goes behind the block at half its offset.
        at = place(BLOCK, marked=False)
        ask(at, '\\', fixed, 52)
        for name, stored in (('CompanyName', 'Acme \u00e9 Co'), ('Version', '1.2.3')):
            offset, length, text = string_at(BLOCK, stored, marked=False)
            ask(at, f'\\StringFileInfo\\040904b0\\{name}', offset, length, text=text)
        named = block(name='ANY')
        ask(place(named), '\\', align(6 + 8), 52)
    else:
        for total, error in ((0, INVALID_DATA), (7, INVALID_DATA), (8, NO_TYPE), (39, NO_TYPE), (91, NO_TYPE)):
            ask(place(resized(BLOCK, total)), '\\', None, 0, error=error)
        for kind in (b'\1\0', b'V\0'):  # The root must be binary.
            ask(place(BLOCK[:4] + kind + BLOCK[6:]), '\\', None, 0, error=POISON)
        # A child that does not fit ends the search, for the nodes behind it too.
        broken = bytearray(BLOCK)
        child = BLOCK.index('StringFileInfo'.encode('utf-16-le')) - 6
        broken[child:child + 2] = struct.pack('<H', 0xFFF0)
        at = place(bytes(broken))
        ask(at, '\\', fixed, 52)
        for path in ('\\StringFileInfo', '\\VarFileInfo'):
            ask(at, path, None, 0, error=NO_TYPE)


def build(case, header):
    s = VersionScript(case, header)
    export, part = case['export'], case['part'] - 1
    if export.startswith('VerQueryValue'):
        query(s, QUERY_PARTS[part])
    elif 'Size' in export:
        measure(s, SIZE_PARTS[part])
    else:
        load(s, INFO_PARTS[part])
    return s
