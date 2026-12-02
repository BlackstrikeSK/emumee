"""Build guest directory enumeration and retired-handle controls."""

import struct

from native_pe_child_directory_controls import START
from native_pe_semantic_ordinals import POISON
from native_pe_vfs_metadata_controls import TICKS
from native_pe_vfs_path_controls import FILE_PROVIDER
from native_pe_winstrings_guest import Probe


FIRST = 0x70000000
DIRECTORY = 'SearchFixture'
ENTRIES = ('Bravo.dat', 'Café.dat')


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for module in ('kernel32', FILE_PROVIDER):
            for export in ('FindFirstFileA', 'FindFirstFileW', 'FindNextFileA', 'FindNextFileW', 'FindClose'):
                for profile in ('ordinary', 'boundary'):
                    yield f'{arch}-{module}-{export}-{profile}', dict(width=width,
                        architecture=arch, module=module, export=export, profile=profile,
                    )


def program(case, header):
    width, export, profile = (case[key] for key in ('width', 'export', 'profile'))
    target_first = export.startswith('FindFirst')
    target_next = export.startswith('FindNext')
    wide = export.endswith('W')
    suffix = 'W' if wide else 'A'
    create, first, next_entry = ('CreateDirectory' + suffix, 'FindFirstFile' + suffix, 'FindNextFile' + suffix)
    helpers = tuple(api for api in ('SetLastError', 'GetLastError', create, first, next_entry, 'FindClose')
                    if api != export or case['module'] != 'kernel32')
    probe = Probe(case, header, helpers=helpers)
    mutable = probe.base + 0x4000
    count = 592 if wide else 320
    sentinel = b'\xa5' * (count + 4)
    encoding = 'utf-16le' if wide else 'cp1252'
    terminator = bytes(2 if wide else 1)
    invalid = (1 << (width * 8)) - 1
    controls = []

    def text(value):
        return probe.blob(value.encode(encoding) + terminator)

    def helper(api, args, result, *, pointer=False):
        probe.call(helpers.index(api), args)
        if result is not None:
            probe.expect(result, pointer=pointer)

    def image(name):
        prefix = struct.pack('<IQQQII', 0x10, TICKS, TICKS, TICKS, 0, 0) + bytes(8)
        written = (prefix + name.encode(encoding) + terminator).ljust(count, b'\0')
        return written + sentinel[-4:]

    def write_sentinel():
        probe.write(0x4000, sentinel)

    def read_memory(expected):
        # Match every fixed field and both filename areas with a bounded loop.
        control = probe.base + 0x4400
        probe.write(0x4400, expected)
        probe.code += (b'\x48' if probe.wide else b'') + b'\xb8' + mutable.to_bytes(width, 'little')
        probe.code += (b'\x48' if probe.wide else b'') + b'\xba' + control.to_bytes(width, 'little')
        probe.code += b'\xb9' + (len(expected) // 4).to_bytes(4, 'little')
        loop = len(probe.code)
        probe.code += b'\x44\x8b\x00\x44\x3b\x02' if probe.wide else b'\x53\x8b\x18\x3b\x1a\x5b'
        probe.code += b'\x74\x01\xcc'
        pair = b'\x83\xc0\x04\x83\xc2\x04'
        if probe.wide:
            pair = b'\x48\x83\xc0\x04\x48\x83\xc2\x04'
        probe.code += pair
        probe.code += b'\xff\xc9\x75' + (loop - (len(probe.code) + 4)).to_bytes(1, 'little', signed=True)

    def check(args, result, last_error, expected=None):
        helper('SetLastError', [POISON], None)
        probe.call(len(helpers), args)
        probe.expect(result, pointer=target_first)
        helper('GetLastError', [], last_error)
        if expected is not None:
            read_memory(expected)
        controls.append(dict(arguments=args, result=result, last_error=last_error,
                             image=None if expected is None else expected.hex()))

    for path in (DIRECTORY, *(DIRECTORY + '\\' + entry for entry in ENTRIES)):
        helper(create, [text(path), 0], 1)
    pattern = text(START + '\\' + DIRECTORY + '\\*.dat')
    write_sentinel()
    if target_first:
        if profile == 'ordinary':
            check([pattern, mutable], FIRST, POISON, image(ENTRIES[0]))
            helper('FindClose', [FIRST], 1)
        else:
            check([text(START + '\\' + DIRECTORY + '\\*.none'), mutable], invalid, 2, sentinel)
            check([pattern, 1], invalid, 998)
            check([1, mutable], invalid, 998, sentinel)
    else:
        helper(first, [pattern, mutable], FIRST, pointer=True)
        if target_next:
            if profile == 'ordinary':
                # An entry added after opening the search belongs to a later search.
                helper(create, [text(DIRECTORY + '\\Delta.dat'), 0], 1)
                check([FIRST, mutable], 1, POISON, image(ENTRIES[1]))
                check([FIRST, mutable], 0, 18)
            else:
                check([FIRST, 1], 0, 998)
                check([FIRST, mutable], 1, POISON, image(ENTRIES[1]))
                helper('FindClose', [FIRST], 1)
                check([FIRST, mutable], 0, 6)
        else:
            if profile == 'ordinary':
                check([FIRST], 1, POISON)
                check([FIRST], 0, 6)
            else:
                check([0], 0, 6)
                check([FIRST + 4], 0, 6)
                check([FIRST], 1, POISON)
    return probe.finish(), controls
