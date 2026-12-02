"""Build bounded file position, size, resize and flush controls."""

from native_pe_child_directory_controls import START
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe


PATH = START + r'\CursorFixture.bin'
DATA = b'ABCDEFGH'
GROWN = b'ABC\0\0\0'
FILL = b'\xa5' * 12
INVALID = 0xffffffff
HANDLE = 0x100
EXPORTS = ('GetFileSize', 'GetFileSizeEx', 'SetFilePointer', 'SetFilePointerEx', 'SetEndOfFile', 'FlushFileBuffers')


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export in EXPORTS:
            profiles = ('ordinary', 'boundary', 'accessless') if export.startswith('SetFilePointer') else (
                'ordinary', 'boundary',
            )
            for profile in profiles:
                yield f'{arch}-{export}-{profile}', dict(width=width, architecture=arch,
                    module='kernel32', export=export, profile=profile)


def program(case, header):
    export, profile, width = (case[key] for key in ('export', 'profile', 'width'))
    helpers = tuple(name for name in ('CreateFileA', 'WriteFile', 'ReadFile', 'CloseHandle', 'SetLastError',
                                      'GetLastError', 'SetFilePointer', 'GetFileSize') if name != export)
    probe = Probe(case, header, helpers=helpers)
    calls = []

    def helper(name, arguments, result=None, *, pointer=False):
        probe.call(helpers.index(name), arguments)
        if result is not None:
            probe.expect(result, pointer=pointer)

    def check(arguments, result, error, memory=()):
        helper('SetLastError', [POISON])
        probe.call(len(helpers), arguments)
        probe.expect(result)
        helper('GetLastError', [], error)
        for address, raw in memory:
            for offset in range(0, len(raw), 4):
                read_dword(probe, address + offset, int.from_bytes(raw[offset:offset + 4], 'little'))
        calls.append(dict(arguments=arguments, result=result, last_error=error,
                          memory=[(address, raw.hex()) for address, raw in memory]))

    def seek_arguments(handle, displacement, high, destination, method):
        if export == 'SetFilePointer':
            return [handle, displacement & INVALID, high, method]
        if width == 4:
            return [handle, displacement & INVALID, (displacement >> 32) & INVALID, destination, method]
        return [handle, displacement & ((1 << 64) - 1), destination, method]

    def check_seek(displacement, method, position, *, include_output=True):
        result = position if export == 'SetFilePointer' else 1
        output = probe.blob((displacement >> 32 & INVALID).to_bytes(4, 'little') + FILL[4:]
                            if export == 'SetFilePointer' else FILL)
        pointer = output if include_output else 0
        args = seek_arguments(HANDLE, displacement, pointer, pointer, method)
        size = 4 if export == 'SetFilePointer' else 8
        raw = (0 if export == 'SetFilePointer' else position).to_bytes(size, 'little') + FILL[size:]
        check(args, result, 0, [(output, raw)] if include_output else [])

    def confirm_file(handle, expected):
        helper('SetFilePointer', [handle, 0, 0, 0], 0)
        received, count = probe.blob(bytes(16)), probe.blob(FILL)
        helper('ReadFile', [handle, received, 16, count, 0], 1)
        read_dword(probe, count, len(expected))
        for offset in range(0, len(expected), 4):
            read_dword(probe, received + offset, int.from_bytes(expected[offset:offset + 4], 'little'))

    path = probe.blob(PATH.encode('ascii') + b'\0')
    helper('CreateFileA', [path, 0xc0000000, 7, 0, 1, 0x80, 0], HANDLE, pointer=True)
    helper('WriteFile', [HANDLE, probe.blob(DATA), len(DATA), probe.blob(bytes(4)), 0], 1)
    file_bytes = DATA
    if export in ('GetFileSize', 'GetFileSizeEx'):
        ex = export.endswith('Ex')
        fail = 0 if ex else INVALID
        buffer = probe.blob(FILL)
        if profile == 'ordinary':
            initial = len(DATA).to_bytes(8, 'little') + FILL[8:] if ex else bytes(4) + FILL[4:]
            check([HANDLE, buffer], 1 if ex else len(DATA), POISON if ex else 0, [(buffer, initial)])
            if not ex:
                check([HANDLE, 0], len(DATA), 0)
        else:
            check([HANDLE, 1], fail, 998)
            if ex:
                check([HANDLE, 0], fail, 998)
            helper('CloseHandle', [HANDLE], 1)
            check([HANDLE, buffer], fail, 6, [(buffer, FILL)])
    elif export.startswith('SetFilePointer'):
        failure = INVALID if export == 'SetFilePointer' else 0
        if profile == 'ordinary':
            check_seek(3, 0, 3)
            check_seek(2, 1, 5, include_output=False)
            check_seek(-2, 2, 6)
        elif profile == 'boundary':
            check_seek(2, 0, 2, include_output=False)
            check(seek_arguments(HANDLE, 4, 1, 1, 0), failure, 998)
            check_seek(0, 1, 2)
            check(seek_arguments(HANDLE, 0, 0, 0, 3), failure, 87)
            buffer = probe.blob(b'\x01\0\0\0' + FILL[4:])
            check(seek_arguments(HANDLE, 1 << 32, buffer, buffer, 0), failure, 223,
                  [(buffer, b'\x01\0\0\0' + FILL[4:])])
            check(seek_arguments(HANDLE, -1, 0, 0, 0), failure, 131)
        else:
            assert profile == 'accessless'
            handle = HANDLE + 4
            helper('CreateFileA', [path, 0, 7, 0, 3, 0x80, 0], handle, pointer=True)
            check(seek_arguments(handle, 1, 0, 0, 0), failure, 5)
    elif export == 'SetEndOfFile':
        if profile == 'ordinary':
            helper('SetFilePointer', [HANDLE, 3, 0, 0], 3)
            check([HANDLE], 1, 0)
            helper('GetFileSize', [HANDLE, 0], 3)
            helper('SetFilePointer', [HANDLE, 6, 0, 0], 6)
            check([HANDLE], 1, 0)
            helper('GetFileSize', [HANDLE, 0], len(GROWN))
            confirm_file(HANDLE, GROWN)
            file_bytes = GROWN
        else:
            helper('CloseHandle', [HANDLE], 1)
            check([HANDLE], 0, 6)
            read_only = HANDLE + 4
            helper('CreateFileA', [path, 0x80000000, 7, 0, 3, 0x80, 0], read_only, pointer=True)
            check([read_only], 0, 5)
            confirm_file(read_only, DATA)
            helper('CloseHandle', [read_only], 1)
            write_data = HANDLE + 8
            helper('CreateFileA', [path, 2, 7, 0, 3, 0x80, 0], write_data, pointer=True)
            helper('SetFilePointer', [write_data, 4, 0, 0], 4)
            check([write_data], 1, 0)
            helper('GetFileSize', [write_data, 0], 4)
            file_bytes = DATA[:4]
    else:
        assert export == 'FlushFileBuffers'
        if profile == 'ordinary':
            check([HANDLE], 1, 0)
            confirm_file(HANDLE, DATA)
        else:
            helper('CloseHandle', [HANDLE], 1)
            check([HANDLE], 0, 6)
            check([0], 0, 6)
    return probe.finish(), calls, file_bytes
