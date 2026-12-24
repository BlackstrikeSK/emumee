"""Self-checking guests for the PE resource exports and LoadString.

Each guest carries its own resource directory, built here, and its image never relocates. So every resource
handle, resource address and size is a constant the guest checks exactly. The last part of a lookup export runs in
an image without a resource directory. Every expected value is what the installed Windows does; the guests'
native twins exit 1 on it.

The host's UI language and ANSI code page differ from the contained profile's. No case here depends on them:
neutral requests only reach resources where both resolve alike, and LoadStringA text stays in the characters
that code pages 1250 and 1252 share.
"""
import struct

from native_pe_format_scripts import FormatScript, encode, twin
from native_pe_script_guest import BUFFERS, POISON, ZERO

__all__ = ['EXPORTS', 'build', 'twin']

LIBRARYLOADER = 'api-ms-win-core-libraryloader-l1-2-0'
EXPORTS = {
    'FindResourceA': dict(argc=3, returns='pointer', parts=3),
    'FindResourceW': dict(argc=3, returns='pointer', parts=3),
    'FindResourceExA': dict(argc=4, returns='pointer', parts=4),
    'FindResourceExW': dict(argc=4, returns='pointer', parts=4),
    'LoadResource': dict(argc=2, returns='pointer', parts=2),
    'LockResource': dict(argc=1, returns='pointer'),
    'SizeofResource': dict(argc=2, parts=2),
    'FreeResource': dict(argc=1),
    'LoadStringA': dict(argc=4, modules=('user32',), parts=4),
    'LoadStringW': dict(argc=4, modules=('user32', LIBRARYLOADER), parts=4),
}
BARE = {export: spec.get('parts') for export, spec in EXPORTS.items()}  # The part without resources, if any.
IMPORTS = ('FindResourceW', 'LoadResource', 'LockResource', 'SizeofResource', 'FreeResource')
RCDATA, STRING = 10, 6
NEUTRAL, ENGLISH, US, UK, GERMAN, GERMANY, AUSTRIA, FRANCE = 0, 9, 0x409, 0x809, 7, 0x407, 0xC07, 0x40C
JAPAN = 0x411
DATA, TYPE, NAME, LANG, PARAMETER = 1812, 1813, 1814, 1815, 87
RESOURCES = 0x6000  # The directory's RVA; it may fill the page that ends the image.
NOT_A_MODULE = 0x10000


def bundle(strings):
    """One string-table bundle: 16 counted UTF-16 strings."""
    raw = b''
    for index in range(16):
        text = strings.get(index, '').encode('utf-16-le')
        raw += struct.pack('<H', len(text) // 2) + text
    return raw


TREE = {
    RCDATA: {
        'NAMED': {NEUTRAL: b'beta!\0'},
        101: {NEUTRAL: b'alpha\0\0'},
        103: {US: b'en only\0'},
        104: {NEUTRAL: b'neutral of three\0', GERMANY: b'de of three\0', US: b'en of three\0'},
        106: {GERMANY: b'de only\0'},
        108: {ENGLISH: b'en neutral\0', GERMANY: b'de with en neutral\0'},
        110: {GERMAN: b'de neutral\0', GERMANY: b'de with neutral de\0', UK: b'en-gb\0'},
    },
    'CUSTOM': {
        'NAMED': {NEUTRAL: b'delta-delta\0'},
        102: {NEUTRAL: b'gamma\0'},
    },
    300: {200: {NEUTRAL: b'int type'}},
    STRING: {
        1: {NEUTRAL: bundle({1: 'one', 2: 'second string', 3: 'caf\u00e9 \u4e2d', 15: 'fifteen'})},
        2: {NEUTRAL: bundle({0: 'sixteen'})},
        257: {NEUTRAL: bundle({0: 'big'})},
    },
}


def ordered(level):
    """Directory order: names first, then ids, each ascending."""
    return sorted(level.items(), key=lambda item: (isinstance(item[0], int), item[0]))


def compile_tree(tree, rva):
    """(raw directory, {(type, name, language): (data entry offset, data RVA, size)})."""
    directories = [((), tree)]
    for path, level in directories:
        if len(path) < 2:
            directories.extend((path + (key,), child) for key, child in ordered(level))
    offsets, cursor = {}, 0
    for path, level in directories:
        offsets[path] = cursor
        cursor += 16 + 8 * len(level)
    leaves = [(path + (language,), data) for path, level in directories if len(path) == 2
              for language, data in ordered(level)]
    entries = {}
    for path, _ in leaves:
        entries[path] = cursor
        cursor += 16
    names = {}
    for _, level in directories:
        for key in level:
            if isinstance(key, str) and key not in names:
                names[key] = cursor
                cursor += 2 + 2 * len(key)
    raw = bytearray()
    for path, level in directories:
        named = sum(isinstance(key, str) for key in level)
        raw += struct.pack('<IIHHHH', 0, 0, 4, 0, named, len(level) - named)
        for key, _ in ordered(level):
            child = path + (key,)
            target = entries[child] if len(path) == 2 else offsets[child] | 0x80000000
            raw += struct.pack('<II', names[key] | 0x80000000 if isinstance(key, str) else key, target)
    placed, blob = {}, bytearray()
    start = (cursor + 7) & ~7
    for path, data in leaves:
        blob += bytes(-len(blob) % 8)
        placed[path] = (entries[path], rva + start + len(blob), len(data))
        blob += data
    for path, _ in leaves:
        _, at, size = placed[path]
        raw += struct.pack('<IIII', at, size, 0, 0)
    for name in names:
        raw += struct.pack('<H', len(name)) + name.encode('utf-16-le')
    assert len(raw) == cursor
    return bytes(raw + bytes(start - cursor) + blob), placed


DIRECTORY, PLACED = compile_tree(TREE, RESOURCES)


class ImageScript(FormatScript):
    """A guest whose image carries `resources`, a compiled directory for RVA 0x6000, if there is one."""

    resources = b''

    def output(self, size):
        """A fresh 'Q'-filled output region."""
        return self.place(b'Q' * size)

    def finish(self):
        assert BUFFERS + self.cursor * 0x40 <= RESOURCES, 'scratch area reaches the resources'
        image = bytearray(super().finish())
        if self.resources:
            optional = struct.unpack_from('<I', image, 0x3c)[0] + 24
            directory = optional + (112 if self.wide else 96) + 2 * 8
            assert struct.unpack_from('<I', image, directory - 2 * 8 - 4)[0] >= 3
            struct.pack_into('<II', image, directory, RESOURCES, len(self.resources))
            raw = RESOURCES - 0xe00
            assert raw + len(self.resources) <= len(image) and not any(image[raw:raw + len(self.resources)])
            image[raw:raw + len(self.resources)] = self.resources
        return bytes(image)


class ResourceScript(ImageScript):
    def __init__(self, case, header):
        super().__init__(case, header, IMPORTS)
        self.bare = case['part'] == BARE[case['export']]
        self.resources = b'' if self.bare else DIRECTORY

    def entry(self, *path):
        return self.address(RESOURCES + PLACED[path][0])

    def data_of(self, *path):
        return self.address(PLACED[path][1])


def find(s, export, part):
    extended, wide = 'Ex' in export, export.endswith('W')

    def selector(value):
        return s.place(encode(value + '\0', wide)) if isinstance(value, str) else value

    def lookup(kind, name, language=NEUTRAL, *, found=None, error=POISON, module=0):
        """`found` names the resource (type, name, language) the call must return."""
        arguments = [module, selector(kind), selector(name), language] if extended else \
            [module, selector(name), selector(kind)]
        s.call(export, arguments, result=ZERO if found is None else s.entry(*found), error=error, pointer=True)

    alpha, gamma, delta = (RCDATA, 101, NEUTRAL), ('CUSTOM', 102, NEUTRAL), ('CUSTOM', 'NAMED', NEUTRAL)
    if s.bare:
        lookup(RCDATA, 101, error=DATA)
        lookup('CUSTOM', 'NAMED', error=DATA)
        lookup(RCDATA, '#65536', error=PARAMETER)  # The selectors are read before the module.
        lookup(RCDATA, 101, error=DATA, module=s.address(0))
    elif part == 1:
        lookup(RCDATA, 101, found=alpha)
        lookup(RCDATA, 101, found=alpha, module=s.address(0))
        lookup(RCDATA, 'NAMED', found=(RCDATA, 'NAMED', NEUTRAL))
        lookup(RCDATA, 'named', found=(RCDATA, 'NAMED', NEUTRAL))
        lookup('CUSTOM', 102, found=gamma)
        lookup('custom', '#102', found=gamma)
        lookup('Custom', 'Named', found=delta)
        lookup(300, 200, found=(300, 200, NEUTRAL))
        for name in ('#101', '#0101', '#101x', '# 101'):
            lookup(RCDATA, name, found=alpha)
        lookup('#10', '#101', found=alpha)
        for name in ('#65536', '#-1', '#99999'):
            lookup(RCDATA, name, error=PARAMETER)
        lookup('#65536', 101, error=PARAMETER)
        lookup('NOPE', '#65536', error=PARAMETER)
        lookup(RCDATA, '#', error=PARAMETER if wide else NAME)  # The narrow exports read a lone # as id 0.
        lookup('#', 101, error=PARAMETER if wide else TYPE)
        lookup(-0x10000, 101, error=PARAMETER)  # A selector in kernel space is unreadable.
        lookup(RCDATA, -0x10000, error=PARAMETER)
    elif part == 2:
        for name in (999, 0, 'NOPE', '', '#abc', '#0x65', '#65535', '"NAMED"'):
            lookup(RCDATA, name, error=NAME)
        for kind in (999, 0, 'NOPE', ''):
            lookup(kind, 101, error=TYPE)
        lookup('NOPE', 'NOPE', error=TYPE)
        lookup(RCDATA, 101, error=DATA, module=NOT_A_MODULE)
        # Without a match a neutral request takes the first language stored.
        for name, found in ((103, US), (106, GERMANY), (104, NEUTRAL)):
            lookup(RCDATA, name, found=(RCDATA, name, found))
    else:
        # (name, requested language, language found)
        cases = [(103, US, US), (103, UK, None), (103, ENGLISH, None), (103, GERMANY, None),
                 (104, US, US), (104, GERMANY, GERMANY), (104, FRANCE, NEUTRAL), (104, AUSTRIA, NEUTRAL),
                 (106, GERMANY, GERMANY), (106, GERMAN, None), (106, JAPAN, None),
                 (108, UK, ENGLISH), (108, ENGLISH, ENGLISH), (108, AUSTRIA, None),
                 (110, AUSTRIA, GERMAN), (110, UK, UK), (110, US, None),
                 (101, JAPAN, NEUTRAL), (101, 0xFFFF, NEUTRAL)]
        for name, language, found in cases:
            if found is None:
                lookup(RCDATA, name, language, error=LANG)
            else:
                lookup(RCDATA, name, language, found=(RCDATA, name, found))


RESOURCE_SAMPLES = ((RCDATA, 101, NEUTRAL), (RCDATA, 104, GERMANY), ('CUSTOM', 'NAMED', NEUTRAL),
                    (300, 200, NEUTRAL), (STRING, 1, NEUTRAL))


def use(s, export):
    """LoadResource, SizeofResource, LockResource and FreeResource."""
    pointer = export != 'SizeofResource' and export != 'FreeResource'
    if s.bare:
        s.call(export, [0, 0], result=ZERO, error=PARAMETER, pointer=pointer)
        # A data entry of its own does not help a module without resources.
        fake = s.place(struct.pack('<IIII', 0x3800, 4, 0, 0))
        s.call(export, [0, fake], result=ZERO, error=DATA, pointer=pointer)
        return
    s.call('FindResourceW', [0, 101, RCDATA], result=s.entry(RCDATA, 101, NEUTRAL), error=POISON, pointer=True)
    for path in RESOURCE_SAMPLES:
        kind, name, language = path
        data = TREE[kind][name][language]
        if export == 'LoadResource':
            for module in (0, s.address(0)):
                s.call(export, [module, s.entry(*path)], result=s.data_of(*path), error=POISON, pointer=True)
            s.same(s.data_of(*path), data, f'{path} bytes')
        elif export == 'SizeofResource':
            for module in (0, s.address(0)):
                s.call(export, [module, s.entry(*path)], result=len(data), error=POISON)
        elif export == 'LockResource':
            s.call(export, [s.data_of(*path)], result=s.data_of(*path), error=POISON, pointer=True)
            s.same(s.data_of(*path), data, f'{path} bytes')
        else:
            s.call(export, [s.data_of(*path)], result=0, error=POISON)
            s.same(s.data_of(*path), data, f'{path} bytes')
    if export in ('LoadResource', 'SizeofResource'):
        s.call(export, [0, 0], result=ZERO, error=PARAMETER, pointer=pointer)
        s.call(export, [NOT_A_MODULE, 0], result=ZERO, error=PARAMETER, pointer=pointer)
        s.call(export, [NOT_A_MODULE, s.entry(RCDATA, 101, NEUTRAL)], result=ZERO, error=DATA, pointer=pointer)
    else:
        for value in (0, 5):
            s.call(export, [value], result=value if export == 'LockResource' else 0, error=POISON, pointer=pointer)


STRINGS = {1: 'one', 2: 'second string', 3: 'caf\u00e9 \u4e2d', 15: 'fifteen', 16: 'sixteen', 0: '', 4: '', 17: '',
           4096: 'big', 65537: 'one', 0x10000: '', 0xFFFF0010: 'sixteen'}


def string_address(s, identifier):
    """The guest address of a string's first unit inside its bundle."""
    number = (identifier & 0xFFFF) >> 4
    strings = TREE[STRING][number + 1][NEUTRAL]
    offset = 2
    for _ in range(identifier & 0xF):
        offset += 2 + 2 * struct.unpack_from('<H', strings, offset - 2)[0]
    return s.data_of(STRING, number + 1, NEUTRAL) + offset


def load_string(s, export, part):
    wide = export == 'LoadStringW'
    unit = 2 if wide else 1

    def text(value):
        return value.encode('utf-16-le') if wide else value.encode('cp1252', 'replace')

    def load(identifier, capacity, written, result, *, error=POISON, module=0):
        """`written` must open an otherwise untouched output region."""
        size = len(written) + 8
        region = s.output(size)
        s.call(export, [module, identifier, region, capacity], result=result, error=error)
        s.same(region, written.ljust(size, b'Q'), f'string {identifier:#x} capacity {capacity}')

    terminator = bytes(unit)
    if s.bare:
        load(1, 8, terminator, 0, error=DATA)
        load(1, 0, b'', 0, error=DATA)
        return
    if part == 1:
        for identifier, value in STRINGS.items():
            load(identifier, 64, text(value) + terminator, len(value))
        return
    if part == 2:
        for identifier in (2, 3):
            value = STRINGS[identifier]
            for capacity in (1, 2, 6, len(value), len(value) + 1):
                shown = value[:capacity - 1]
                load(identifier, capacity, text(shown) + terminator, len(shown))
        return
    load(1, 64, text('one') + terminator, 3, module=s.address(0))
    for identifier in (5000, 0xFFFF, 0xFFFFFFFF):
        load(identifier, 64, terminator, 0, error=NAME)
        load(identifier, 0, b'', 0, error=NAME)
    load(1, 9, terminator, 0, error=DATA, module=NOT_A_MODULE)
    for identifier in (1, 16, 4):
        value = STRINGS[identifier]
        if wide:  # A zero capacity asks for a pointer into the resource.
            load(identifier, 0, string_address(s, identifier).to_bytes(s.width, 'little'), len(value))
        else:
            load(identifier, 0, b'', -1 if value else 0)
    if wide:
        for identifier, capacity in ((1, 10), (1, 0), (5000, 10)):
            s.call(export, [0, identifier, 0, capacity], result=0, error=PARAMETER)
    else:
        s.call(export, [0, 1, 0, 0], result=-1, error=POISON)


def build(case, header):
    s = ResourceScript(case, header)
    export = case['export']
    if export.startswith('FindResource'):
        find(s, export, case['part'])
    elif export.startswith('LoadString'):
        load_string(s, export, case['part'])
    else:
        use(s, export)
    return s
