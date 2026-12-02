"""Build signed-width case, character cursor and OEM byte controls."""

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe


FILL = b'\xa5' * 16


def cases():
    exports = ('CharUpperA', 'CharLowerA', 'CharLowerW', 'CharLowerBuffA', 'CharLowerBuffW',
               'CharUpperBuffA', 'CharUpperBuffW', 'CharNextA', 'CharNextW', 'CharPrevA',
               'CharPrevW', 'OemToCharA')
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export in exports:
            for profile in ('ordinary', 'boundary'):
                yield f'{arch}-{export}-{profile}', dict(module='user32', export=export,
                    architecture=arch, width=width, profile=profile)


def program(case, header):
    export, profile = case['export'], case['profile']
    wide = export.endswith('W')
    width = 2 if wide else 1
    charset = 'utf-16le' if wide else 'cp1252'
    counted = 'Buff' in export
    upper = export.startswith('CharUpper')
    pointer = not counted and export != 'OemToCharA'
    probe = Probe(case, header, helpers=('SetLastError', 'GetLastError'))
    observations = []

    def encode(value):
        return value.encode(charset)

    def memory(raw):
        return (raw + FILL)[:len(FILL)]

    def check(args, result, output=()):
        probe.call(0, [POISON])
        probe.call(2, args)
        probe.expect(result, pointer=pointer)
        probe.call(1, [])
        probe.expect(POISON)
        for address, raw in output:
            for offset in range(0, len(raw), 4):
                read_dword(probe, address + offset, int.from_bytes(raw[offset:offset+4], 'little'))
        observations.append(dict(arguments=args, result=result, memory=[(address, raw.hex()) for address, raw in output]))

    if export == 'OemToCharA':
        src, dst = probe.blob(b'a\x82\xb3\0'), probe.blob(FILL)
        if profile == 'ordinary':
            check([src, dst], 1, [(dst, memory(b'a\xe9?\0'))])
            check([src, src], 1, [(src, b'a\xe9?\0' + bytes(12))])
        else:
            check([1, dst], 0, [(dst, FILL)])
            check([src, 1], 0)
            check([src, 0], 0)
    elif export.startswith('CharNext'):
        src = probe.blob(encode('Q\0x\0'))
        if profile == 'ordinary':
            check([src], src + width)
            check([src + 2 * width], src + 3 * width)
            if wide:
                pair = probe.blob('🙂\0'.encode('utf-16le'))
                check([pair], pair + width)
        else:
            check([src + width], src + width)
            check([0], 0)
            check([1], 1)
    elif export.startswith('CharPrev'):
        src = probe.blob(encode('abc\0'))
        if profile == 'ordinary':
            check([src, src + width], src)
            check([src, src + 2 * width], src + width)
        else:
            check([src, src], src)
            check([src, src - width], src)
            check([0, 3], 0)
            if wide:
                check([src, src + 1], src)
    elif counted:
        source = 'é\0az' if upper else 'É\0AZ'
        changed = 'É\0Az' if upper else 'é\0aZ'
        dst = probe.blob(memory(encode(source)))
        if profile == 'ordinary':
            check([dst, 3], 3, [(dst, memory(encode(changed)))])
        else:
            check([0, 0], 0)
            check([dst, 0], 0, [(dst, memory(encode(source)))])
            check([dst, 32768], 0, [(dst, memory(encode(source)))])
            check([1, 1], 0)
    elif profile == 'ordinary':
        source = 'café\0' if upper else 'CAFÉ\0'
        changed = 'CAFÉ\0' if upper else 'café\0'
        dst = probe.blob(memory(encode(source)))
        check([dst], dst, [(dst, memory(encode(changed)))])
        check([ord('a' if upper else 'A')], ord('A' if upper else 'a'))
        check([ord('é' if upper else 'É')], ord('É' if upper else 'é'))
    else:
        check([0], 0)
        if not wide:
            check([0x9161 if upper else 0x9141], 0x9141 if upper else 0x9161)
        unchanged = 'İ\0' if wide else 'ß\0'
        dst = probe.blob(memory(encode(unchanged)))
        check([dst], dst, [(dst, memory(encode(unchanged)))])
    return probe.finish(), observations
