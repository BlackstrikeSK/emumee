"""Build contained controls for the frozen guest path and directory spellings."""

from native_pe_child_directory_controls import START
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed


FILL = b'\xa5' * 96
FILE_PROVIDER = 'api-ms-win-core-file-l1-1-0'
EXPORTS = ('GetCurrentDirectory', 'SetCurrentDirectory', 'GetFullPathName',
           'GetLongPathName', 'GetShortPathName')


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export in EXPORTS:
            modules = ('kernel32', FILE_PROVIDER) if export == 'GetFullPathName' else ('kernel32',)
            for module in modules:
                for suffix in ('A', 'W'):
                    for profile in ('ordinary', 'boundary'):
                        name = export + suffix
                        yield f'{arch}-{module}-{name}-{profile}', dict(
                            architecture=arch, width=width, module=module, export=name, profile=profile,
                        )


def program(case, header):
    export, profile, width = (case[key] for key in ('export', 'profile', 'width'))
    wide, name = export.endswith('W'), export[:-1]
    encoding = 'utf-16le' if wide else 'cp1252'
    unit = 2 if wide else 1
    suffix = export[-1]
    alternate = 'GetCurrentDirectory' if name == 'SetCurrentDirectory' else 'SetCurrentDirectory'
    helpers = ('SetLastError', 'GetLastError', 'CreateDirectory' + suffix, alternate + suffix)
    probe = Probe(case, header, helpers=helpers)
    reports = []
    current = START

    def text(value):
        return probe.blob(value.encode(encoding) + bytes(unit))

    def padded(value):
        return (value.encode(encoding) + bytes(unit) + FILL)[:len(FILL)]

    def length(value):
        return len(value.encode(encoding)) // unit

    def confirm_memory(address, raw):
        assert len(raw) % 4 == 0
        for offset in range(0, len(raw), 4):
            read_dword(probe, address + offset, int.from_bytes(raw[offset:offset + 4], 'little'))

    def call(arguments, result, error, memory=()):
        probe.call(0, [POISON])
        probe.call(len(helpers), arguments)
        probe.expect(result)
        probe.call(1, [])
        probe.expect(error)
        for address, raw in memory:
            confirm_memory(address, raw)
        reports.append(dict(arguments=arguments, result=result, last_error=error, cwd=current,
                            memory=[(address, raw.hex()) for address, raw in memory]))

    def create(directory):
        probe.call(2, [text(directory), 0])
        probe.expect(1)

    def change(directory):
        nonlocal current
        assert name != 'SetCurrentDirectory'
        probe.call(3, [text(directory)])
        probe.expect(1)
        current = directory

    def confirm_current(directory):
        out = probe.blob(FILL)
        probe.call(3, [len(FILL) // unit, out])
        probe.expect(length(directory))
        confirm_memory(out, padded(directory))

    if name == 'GetCurrentDirectory':
        output = probe.blob(FILL)
        if profile == 'ordinary':
            call([len(FILL) // unit, output], length(START), POISON, [(output, padded(START))])
            call([1, 0], length(START) + 1, POISON)
            call([1, output], length(START) + 1, POISON, [(output, padded(START))])
        else:
            directory = START + ('\\Files🙂' if wide else '\\Café')
            create(directory)
            change(directory)
            call([len(FILL) // unit, output], length(directory), POISON, [(output, padded(directory))])
            call([len(FILL) // unit, 0], 0, 87)
            call([len(FILL) // unit, 1], 0, 998)
    elif name == 'SetCurrentDirectory':
        directory = START + r'\Café'
        create(directory)
        if profile == 'ordinary':
            call([text('Café')], 1, 0)
            current = directory
            confirm_current(directory)
            call([text('..')], 1, 0)
            current = START
            confirm_current(START)
        else:
            call([text('Absent')], 0, 3)
            call([0], 0, 87)
            call([1], 0, 998)
            confirm_current(START)
    elif name == 'GetFullPathName':
        output = probe.blob(FILL)
        part = probe.blob(FILL[:width])
        leaf = 'Café🙂.txt' if wide else 'Café.txt'
        if profile == 'ordinary':
            path = START + '\\' + leaf
            file_part = output + len((START + '\\').encode(encoding))
            call([text('Temp/../' + leaf), len(FILL) // unit, output, part], length(path), 0,
                 [(output, padded(path)), (part, packed(file_part, width))])
            output = probe.blob(FILL)
            part = probe.blob(FILL[:width])
            call([text('Folder\\'), len(FILL) // unit, output, part], length(START + '\\Folder'), 0,
                 [(output, padded(START + '\\Folder')), (part, bytes(width))])
        else:
            reference = text(leaf)
            required = length(START + '\\' + leaf) + 1
            call([reference, 0, 0, 0], required, POISON)
            call([reference, 1, output, part], required, POISON,
                 [(output, FILL), (part, FILL[:width])])
            call([reference, len(FILL) // unit, output, 1], 0, 87, [(output, FILL)])
            call([1, len(FILL) // unit, output, part], 0, 998,
                 [(output, FILL), (part, FILL[:width])])
    else:
        assert name in ('GetLongPathName', 'GetShortPathName')
        directory = START + r'\Long Folder'
        create(directory)
        output = probe.blob(FILL)
        reference = text(directory)
        if profile == 'ordinary':
            call([reference, output, len(FILL) // unit], length(directory), 0, [(output, padded(directory))])
        else:
            call([reference, output, 1], length(directory) + 1, POISON, [(output, FILL)])
            call([text('Absent'), output, len(FILL) // unit], 0, 2, [(output, FILL)])
            call([1, output, len(FILL) // unit], 0, 998, [(output, FILL)])
    return probe.finish(), reports
