"""Build staged guests that share files while retaining owned handles."""

from native_pe_child_directory_controls import CHILD_PATH, START
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed


WORK = START + r'\SharedFixture'
LOCKED = WORK + r'\Owned.lock'
SHARED = WORK + r'\Shared.bin'
CREATED = WORK + r'\Child.bin'
PARENT_BYTES = b'ROOT'
CHILD_BYTES = b'EDIT'
NEW_BYTES = b'NEW!'


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for form in ('A', 'W'):
            yield f'{arch}-{form}', dict(width=width, architecture=arch, form=form)


def fixtures(case, template):
    width, form = case['width'], case['form']
    encoding, terminator = ('utf-16le', b'\0\0') if form == 'W' else ('cp1252', b'\0')
    invalid = (1 << (8 * width)) - 1
    create, open_file, spawn, remove = (name + form for name in (
        'CreateDirectory', 'CreateFile', 'CreateProcess', 'RemoveDirectory',
    ))
    common = (open_file, 'ReadFile', 'WriteFile', 'CloseHandle', 'GetLastError', 'SetFilePointer')
    parent_helpers = common + (create, remove, 'ResumeThread', 'WaitForSingleObject', 'GetExitCodeProcess')
    child_helpers = common
    parent = Probe(dict(width=width, module='kernel32', export=spawn), template, helpers=parent_helpers)
    child = Probe(dict(width=width, module='kernel32', export='GetCurrentDirectory' + form), template,
                  helpers=child_helpers)

    def path(probe, text):
        return probe.blob(text.encode(encoding) + terminator)

    def helper(probe, name, args, result=None, *, pointer=False):
        helpers = parent_helpers if probe is parent else child_helpers
        probe.call(helpers.index(name), args)
        if result is not None:
            probe.expect(result, pointer=pointer)

    def open_at(probe, name, access, share, mode, destination, expected=None):
        helper(probe, open_file, [path(probe, name), access, share, 0, mode, 0x80, 0],
               expected, pointer=True)
        if destination is not None:
            probe.save(destination)

    def write(probe, handle, value):
        count = probe.blob(bytes(4))
        helper(probe, 'WriteFile', [(handle,), probe.blob(value), len(value), count, 0], 1)
        read_dword(probe, count, len(value))

    def read(probe, handle, value):
        count = probe.blob(bytes(4))
        output = probe.blob(bytes(16))
        helper(probe, 'ReadFile', [(handle,), output, 16, count, 0], 1)
        read_dword(probe, count, len(value))
        read_dword(probe, output, int.from_bytes(value, 'little'))
        read_dword(probe, output + 4, 0)

    helper(parent, create, [path(parent, WORK), 0], 1)
    startup, info, exit_code, held, writable = (parent.base + rva for rva in (0x4c00, 0x4d00, 0x4e00, 0x4f00, 0x4f10))
    parent.write(0x4c00, packed(104 if width == 8 else 68, 4))
    parent.call(len(parent_helpers), [path(parent, CHILD_PATH), 0, 0, 0, 0, 4, 0, path(parent, WORK), startup, info])
    parent.expect(1)
    helper(parent, remove, [path(parent, WORK)], 0)
    helper(parent, 'GetLastError', [], 5)
    open_at(parent, LOCKED, 0x40000000, 0, 1, held, 0x100)
    open_at(parent, SHARED, 0x40000000, 7, 1, writable)
    write(parent, writable, PARENT_BYTES)
    helper(parent, 'CloseHandle', [(writable,)], 1)
    helper(parent, 'ResumeThread', [(info + width,)], 1)
    helper(parent, 'WaitForSingleObject', [(info,), 0xffffffff], 0)
    helper(parent, 'GetExitCodeProcess', [(info,), exit_code], 1)
    read_dword(parent, exit_code, 1)
    helper(parent, 'CloseHandle', [(held,)], 1)
    for name, expected in ((SHARED, CHILD_BYTES), (CREATED, NEW_BYTES)):
        open_at(parent, name, 0x80000000, 7, 3, writable)
        read(parent, writable, expected)
        helper(parent, 'CloseHandle', [(writable,)], 1)

    handle = child.base + 0x4f00
    current = child.blob(bytes(128))
    child.call(len(child_helpers), [64, current])
    child.expect(len(WORK))
    current_image = (WORK.encode(encoding) + terminator).ljust(128, b'\0')
    for offset in range(0, len(current_image), 4):
        read_dword(child, current + offset, int.from_bytes(current_image[offset:offset + 4], 'little'))
    helper(child, 'CloseHandle', [0x100], 0)
    helper(child, 'GetLastError', [], 6)
    open_at(child, 'Owned.lock', 0x80000000, 7, 3, None, invalid)
    helper(child, 'GetLastError', [], 32)
    open_at(child, 'Shared.bin', 0xc0000000, 0, 3, handle)
    read(child, handle, PARENT_BYTES)
    helper(child, 'SetFilePointer', [(handle,), 0, 0, 0], 0)
    write(child, handle, CHILD_BYTES)
    open_at(child, 'Child.bin', 0x40000000, 0, 1, handle)
    write(child, handle, NEW_BYTES)
    return parent.finish(), child.finish()
