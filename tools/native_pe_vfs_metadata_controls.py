"""Build guest-only directory and file metadata fixtures."""

from datetime import datetime, timezone
import struct

from native_pe_child_directory_controls import START
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe


CLOCK = '2025-03-04T05:06:07Z'
TICKS = int((datetime.fromisoformat(CLOCK) - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000
DATA = b'guest-metadata-control\x00'
FILL = b'\xa5' * 40
INVALID = 0xffffffff
EXPORTS = {
    'CreateDirectory': (2, ('ordinary', 'boundary', 'security')),
    'RemoveDirectory': (1, ('ordinary', 'boundary', 'active')),
    'GetFileAttributes': (1, ('ordinary', 'boundary')),
    'SetFileAttributes': (2, ('ordinary', 'boundary', 'unsupported')),
    'GetFileAttributesEx': (3, ('ordinary', 'boundary')),
}


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export, (argc, profiles) in EXPORTS.items():
            for suffix in ('A', 'W'):
                for profile in profiles:
                    name = export + suffix
                    yield f'{arch}-{name}-{profile}', dict(
                        architecture=arch, width=width, module='kernel32', export=name,
                        profile=profile, argc=argc,
                    )


def program(case, header):
    export, profile = case['export'], case['profile']
    name, suffix = export[:-1], export[-1]
    wide = suffix == 'W'
    encoding, unit = ('utf-16le', 2) if wide else ('cp1252', 1)
    helpers = tuple(api for api in ('SetLastError', 'GetLastError', 'CreateDirectory' + suffix,
        'SetCurrentDirectory' + suffix, 'GetFileAttributes' + suffix, 'SetFileAttributes' + suffix,
        'CreateFile' + suffix, 'WriteFile', 'CloseHandle') if api != export)
    probe = Probe(case, header, helpers=helpers)
    file_name = 'Café.bin'
    dir_name = 'Café'
    guest_path = START + '\\' + file_name
    file_exists = False
    reports = []

    def text(value):
        return probe.blob(value.encode(encoding) + bytes(unit))

    def helper(api, args, result=None):
        probe.call(helpers.index(api), args)
        if result is not None:
            probe.expect(result)

    def call(args, status, error, memory=(), directory_input=()):
        helper('SetLastError', [POISON])
        probe.call(len(helpers), args)
        if status is not None:
            probe.expect(status)
            helper('GetLastError', [], error)
        for output, raw in memory:
            for offset in range(0, len(raw), 4):
                read_dword(probe, output + offset, int.from_bytes(raw[offset:offset + 4], 'little'))
        reports.append(dict(arguments=args, result=status, last_error=error,
                            memory=[(address, raw.hex()) for address, raw in memory],
                            seeded_directories=list(directory_input)))

    def create_directory(path):
        helper('CreateDirectory' + suffix, [text(path), 0], 1)

    def read_attributes(path, expected):
        helper('GetFileAttributes' + suffix, [text(path)], expected)

    def create_file():
        nonlocal file_exists
        handle, count = (probe.base + rva for rva in (0x4500, 0x4510))
        helper('CreateFile' + suffix, [text(file_name), 0x40000000, 7, 0, 1, 0x80, 0])
        probe.save(handle)
        helper('WriteFile', [(handle,), probe.blob(DATA), len(DATA), count, 0], 1)
        read_dword(probe, count, len(DATA))
        helper('CloseHandle', [(handle,)], 1)
        file_exists = True

    def stat_image(attributes, size):
        return struct.pack('<IQQQII', attributes, TICKS, TICKS, TICKS, 0, size) + FILL[:4]

    if name == 'CreateDirectory':
        if profile == 'ordinary':
            call([text(dir_name), 0], 1, 0)
            read_attributes(dir_name, 0x10)
            call([text(dir_name.upper()), 0], 0, 183)
        elif profile == 'boundary':
            call([text('Absent\\Child'), 0], 0, 3)
            call([0, 0], 0, 87)
            call([1, 0], 0, 998)
        else:
            security = probe.blob(bytes(32))
            call([text(dir_name), security], None, POISON)
    elif name == 'RemoveDirectory':
        child = dir_name + '\\Child'
        if profile == 'ordinary':
            create_directory(dir_name)
            create_directory(child)
            call([text(dir_name)], 0, 145, directory_input=(dir_name, child))
            call([text(child)], 1, 0)
            call([text(dir_name.upper())], 1, 0)
            call([text(dir_name)], 0, 3)
        elif profile == 'boundary':
            call([text('Absent')], 0, 3)
            call([0], 0, 87)
            call([1], 0, 998)
        else:
            create_directory(dir_name)
            helper('SetCurrentDirectory' + suffix, [text(dir_name)], 1)
            call([text(START + '\\' + dir_name)], 0, 5, directory_input=(dir_name,))
    elif name == 'GetFileAttributes':
        if profile == 'ordinary':
            create_directory(dir_name)
            create_file()
            call([text(dir_name)], 0x10, 0, directory_input=(dir_name,))
            call([text(file_name)], 0x80, 0)
        else:
            call([text('Absent')], INVALID, 2)
            call([0], INVALID, 87)
            call([1], INVALID, 998)
    elif name == 'SetFileAttributes':
        if profile == 'ordinary':
            create_directory(dir_name)
            create_file()
            call([text(dir_name), 0x81], 1, 0, directory_input=(dir_name,))
            read_attributes(dir_name, 0x11)
            call([text(file_name), 0x24], 1, 0)
            read_attributes(file_name, 0x24)
            call([text(file_name), 0], 1, 0)
            read_attributes(file_name, 0x80)
        elif profile == 'boundary':
            call([text('Absent'), 0x20], 0, 2)
            call([0, 0], 0, 87)
            call([1, 0], 0, 998)
        else:
            create_directory(dir_name)
            call([text(dir_name), 0x4000], None, POISON, directory_input=(dir_name,))
    elif name == 'GetFileAttributesEx':
        output = probe.blob(FILL)
        if profile == 'ordinary':
            create_directory(dir_name)
            create_file()
            helper('SetFileAttributes' + suffix, [text(file_name), 0x24], 1)
            call([text(dir_name), 0, output], 1, 0, [(output, stat_image(0x10, 0))], (dir_name,))
            call([text(file_name), 0, output], 1, 0, [(output, stat_image(0x24, len(DATA)))])
        else:
            create_directory(dir_name)
            source = text(dir_name)
            call([source, 1, output], 0, 87, [(output, FILL)], (dir_name,))
            call([source, 0, 1], 0, 998)
            call([text('Absent'), 0, output], 0, 2, [(output, FILL)])
            call([1, 0, output], 0, 998, [(output, FILL)])
    return probe.finish(), reports, guest_path if file_exists else None
