"""Bounded cdecl controls for CRT locale, clock and text services."""

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed


FILL = b'\xa5' * 16
PRIVATE_CRT = 'api-ms-win-crt-private-l1-1-0'
CLOCK = {'clock_utc': '2025-03-04T05:06:07Z', 'utc_offset_minutes': -360, 'locale': 'fr-FR'}
LEFT = 0x60000000
RIGHT = 0x60100000
BLOCK = 0x20000
BOUNDARY = 0x10000


def cases():
    profiles = {
        '_memicmp': ('folded-bytes', 'chunk-boundary'),
        '_o__memicmp': ('folded-bytes', 'chunk-boundary'),
        '_strdate': ('clock',),
        '_strtime': ('clock',),
        'mbtowc': ('byte-values', 'denied'),
        'wcstok': ('continuation', 'denied'),
        'setlocale': ('categories', 'unsupported'),
        '_wsetlocale': ('categories', 'unsupported'),
    }
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export, names in profiles.items():
            for profile in names:
                module = PRIVATE_CRT if export == '_o__memicmp' else 'msvcrt'
                yield f'{arch}-{export}-{profile}', dict(
                    module=module, export=export, architecture=arch, width=width, profile=profile,
                )


def program(case, header):
    export, profile = (case[key] for key in ('export', 'profile'))
    helpers = ('SetLastError', 'GetLastError')
    if profile == 'chunk-boundary':
        helpers += ('VirtualAlloc',)
    probe = Probe(case, header, helpers=helpers)
    calls = []

    def check(args, result, memory=(), locale=None):
        probe.call(0, [POISON])
        probe.call(len(helpers), args, cdecl=True)
        if locale is not None:
            for offset, byte in enumerate(locale):
                # cmp byte ptr [eax/rax+disp32], imm8; int3 on a mismatch.
                probe.code += b'\x80\xb8' + offset.to_bytes(4, 'little') + bytes((byte, 0x74, 1, 0xcc))
        elif result is not None:
            probe.expect(result, pointer=export in ('wcstok', '_strdate', '_strtime'))
        if locale is not None or result is not None:
            probe.call(1, [])
            probe.expect(POISON)
            for address, raw in memory:
                for offset in range(0, len(raw), 4):
                    read_dword(probe, address + offset, int.from_bytes(raw[offset:offset + 4], 'little'))
        calls.append(dict(arguments=args, result=result, locale=None if locale is None else locale.hex(),
                          memory=[(address, raw.hex()) for address, raw in memory]))

    def output(prefix):
        return (prefix + FILL)[:16]

    if export.endswith('memicmp'):
        if profile == 'chunk-boundary':
            for address, value in ((LEFT, ord('Z')), (RIGHT, ord('a'))):
                probe.call(2, [address, BLOCK, 0x3000, 4])
                probe.expect(address, pointer=True)
                prefix = b'\x48' if probe.wide else b''
                probe.code += prefix + b'\xb8' + packed(address + BOUNDARY, probe.width)
                probe.code += bytes((0xc6, 0x00, value))
            check([LEFT, RIGHT, BOUNDARY], 0)
            check([LEFT, RIGHT, BOUNDARY + 1], 25)
            return probe.finish(), calls
        left = probe.blob(b'Ab\0C\xc9')
        right = probe.blob(b'aB\0c\xe9')
        check([0, 0, 0], 0)
        check([left, right, 4], 0)
        check([left, right, 5], 0xffffffe0)
        check([right, left, 5], 32)
    elif export in ('_strdate', '_strtime'):
        destination = probe.blob(FILL)
        prefix = b'03/03/25\0' if export == '_strdate' else b'23:06:07\0'
        check([0], 0)
        check([destination], destination, [(destination, output(prefix))])
    elif export == 'mbtowc':
        destination = probe.blob(FILL)
        if profile == 'byte-values':
            source = probe.blob(b'Q\0')
            check([destination, 0, 1], 0, [(destination, FILL)])
            check([destination, source, 0], 0xffffffff, [(destination, FILL)])
            check([0, source, 1], 1)
            check([destination, source, 1], 1, [(destination, output(b'Q\0'))])
            check([destination, source + 1, 1], 0, [(destination, output(bytes(2)))])
        else:
            check([destination, probe.blob(b'\xe9'), 1], 0xffffffff, [(destination, FILL)])
            check([destination, 1, 1], 0xffffffff, [(destination, FILL)])
            check([1, probe.blob(b'Q'), 1], 0xffffffff)
    elif export == 'wcstok':
        separator = probe.blob(',;\0'.encode('utf-16le'))
        if profile == 'continuation':
            source = probe.blob(',A;BC\0'.encode('utf-16le'))
            expected = (',A\0BC\0\0\0').encode('utf-16le')
            check([0, separator], 0)
            check([source, separator], source + 2, [(source, expected)])
            check([0, separator], source + 6, [(source, expected)])
            check([0, separator], 0)
        else:
            check([probe.blob('A,\0'.encode('utf-16le')), 0], 0)
            check([1, separator], 0)
            check([0, separator], 0)
    else:
        width = 2 if export == '_wsetlocale' else 1
        encoding = 'utf-16le' if width == 2 else 'ascii'

        def encoded(value):
            return (value + '\0').encode(encoding)

        def query(category, source, expected):
            check([category, source], None, locale=encoded(expected))

        if profile == 'unsupported':
            check([0, probe.blob(encoded('.932'))], None)
        else:
            query(0, 0, 'C')
            query(2, probe.blob(encoded('.ACP')), 'fr-FR')
            query(0, 0, 'LC_COLLATE=C;LC_CTYPE=fr-FR;LC_MONETARY=C;LC_NUMERIC=C;LC_TIME=C')
            query(0, probe.blob(encoded('')), 'fr-FR')
            query(5, 0, 'fr-FR')
            query(0, probe.blob(encoded('C')), 'C')
            query(0, 0, 'C')
    return probe.finish(), calls
