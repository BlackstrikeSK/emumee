"""Build cdecl fixtures for scalar CRT conversion and case operations."""

from native_pe_crt_secure_string_controls import FILL
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe


COMPARE = ('_strcmpi', '_stricmp', '_strnicmp', '_wcsicmp', '_wcsnicmp')
BOUNDED = ('_strnicmp', '_wcsnicmp')
IN_PLACE = ('_strlwr', '_strupr', '_wcsupr')
SCALAR = ('tolower', 'toupper', 'towupper', 'isdigit', 'atoi')
RADIX = ('_itoa', '_ltoa', '_itow', '_ultow')


def controls():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export in COMPARE + IN_PLACE + SCALAR + RADIX:
            group = next(name for name, names in (
                ('compare', COMPARE), ('in_place', IN_PLACE), ('scalar', SCALAR), ('radix', RADIX),
            ) if export in names)
            argc = 3 if export in BOUNDED or export in RADIX else 2 if export in COMPARE else 1
            for profile in ('ordinary', 'boundary'):
                yield f'{arch}-{export}-{profile}', dict(
                    module='msvcrt', export=export, architecture=arch, width=width,
                    profile=profile, group=group, argc=argc,
                )


def program(case, template):
    probe = Probe(case, template, helpers=('SetLastError', 'GetLastError'))
    export, group = case['export'], case['group']
    wide = export.startswith('_wcs') or export.endswith('tow')
    boundary = case['profile'] == 'boundary'
    calls = []

    def encode(value):
        if isinstance(value, bytes):
            return value
        return value.encode('utf-16le', errors='surrogatepass') if wide else value.encode('cp1252')

    terminator = bytes(2 if wide else 1)

    def c_string(value):
        return probe.blob(encode(value) + terminator)

    def check(args, status, destination=None, memory=None):
        probe.call(0, [POISON])
        probe.call(2, args, cdecl=True)
        pointer_return = group in ('radix', 'in_place')
        result_bits = case['width'] * 8 if pointer_return else 32
        normalized = None if status is None else status % (1 << result_bits)
        if normalized is not None:
            probe.expect(normalized, pointer=pointer_return)
            probe.call(1, [])
            probe.expect(POISON)
        if memory is not None:
            for offset in range(0, len(memory), 4):
                value = int.from_bytes(memory[offset:offset + 4], 'little')
                read_dword(probe, destination + offset, value)
        calls.append(dict(arguments=args, result=normalized, destination=destination,
                          memory=None if memory is None else memory.hex()))

    if group == 'compare':
        bounded = export in BOUNDED
        if boundary:
            if bounded:
                check([0, 0, 0], 0)
                check([c_string('XyZ'), c_string('xYb'), 2], 0)
            check([1, c_string('a')] + ([2] if bounded else []), None)
        else:
            for a, b, result in (('ab', 'AB', 0), ('A', 'Z', -25), ('Z', 'a', 25), ('x', 'xZ', -122)):
                check([c_string(a), c_string(b)] + ([9] if bounded else []), result)
    elif group == 'in_place':
        if boundary:
            check([1], None)
        else:
            values = {
                '_strlwr': [('AéŸŠZ', 'aéÿšz'), (b'\x81A', b'\x81a')],
                '_strupr': [('aéÿšß', 'AÉŸŠß'), (b'\x81z', b'\x81Z')],
                '_wcsupr': [('aéß\ud800', 'AÉß\ud800'), ('', '')],
            }[export]
            for original, expected in values:
                address = probe.blob((encode(original) + terminator).ljust(16, b'\xa5'))
                check([address], address, address, (encode(expected) + terminator).ljust(16, b'\xa5'))
    elif group == 'radix':
        vectors = ((0, 0, None), (9, 37, None)) if boundary else (
            (35, 36, 'z'), (0, 2, '0'), (0xffffffff, 16, 'ffffffff'),
            (0x80000000, 10, '2147483648' if export == '_ultow' else '-2147483648'),
        )
        for value, radix, text in vectors:
            address = probe.blob(FILL + FILL)
            data = FILL + FILL if text is None else (encode(text) + terminator).ljust(32, b'\xa5')
            check([value, address, radix], 0 if text is None else address, address, data)
    elif export == 'atoi':
        if boundary:
            check([c_string('9999999999999999999999')], 2147483647)
            check([c_string('-9999999999999999999999')], -2147483648)
            check([1], None)
        else:
            for text, value in (('12', 12), (' \v-34suffix', -34), ('+42!', 42), ('two', 0)):
                check([c_string(text)], value)
    else:
        vectors = {
            'tolower': (((ord('A'), ord('a')), (ord('@'), ord('@'))), ((0xffffffff, 0xffffffff), (0xc9, 0xc9))),
            'toupper': (((ord('z'), ord('Z')), (ord('!'), ord('!'))), ((0xffffffff, 0xffffffff), (0xe9, 0xe9))),
            'towupper': (((ord('é'), ord('É')), (ord('z'), ord('Z'))), ((0xd800, 0xd800), (ord('ß'), ord('ß')))),
            'isdigit': (((ord('0'), 1), (ord('9'), 1), (ord('a'), 0)), ((0x10031, 0), (0xffffffff, 0))),
        }[export]
        for value, expected in vectors[boundary]:
            check([value], expected)
    return probe.finish(), calls
