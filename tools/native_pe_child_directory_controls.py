"""Build harmless staged child fixtures for guest working-directory state."""

from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed


CHILD_PATH = r'C:\emumee\child.exe'
START = r'C:\Users\Alex\Downloads'
PARENT = START + r'\Parent'
CHILD = PARENT + r'\Child'


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for form in ('A', 'W'):
            for profile in ('inherit', 'absolute', 'relative', 'missing'):
                yield f'{arch}-{form}-{profile}', dict(width=width, form=form, profile=profile)


def fixtures(case, header):
    width = case['width']
    form, profile = case['form'], case['profile']
    path_width = 2 if form == 'W' else 1
    encoding = 'utf-16le' if form == 'W' else 'cp1252'

    def path(probe, text):
        return probe.blob(text.encode(encoding) + bytes(path_width))

    def assert_string(probe, address, text):
        data = text.encode(encoding) + bytes(path_width)
        data += bytes((-len(data)) % 4)
        for offset in range(0, len(data), 4):
            read_dword(probe, address + offset, int.from_bytes(data[offset:offset + 4], 'little'))

    def check_parameters(probe, expected):
        # ProcessParameters.CurrentDirectory is a counted Unicode string.
        probe.code += bytes.fromhex('65488b042560000000' if probe.wide else '64a130000000')
        probe.code += bytes.fromhex('488b4020' if probe.wide else '8b4010')
        descriptor = 0x38 if probe.wide else 0x24
        units = expected.encode('utf-16le')
        probe.code += b'\x0f\xb7\x48' + bytes([descriptor])
        probe.code += b'\x81\xf9' + packed(len(units), 4) + b'\x74\x01\xcc'
        probe.code += (b'\x48' if probe.wide else b'') + b'\x8b\x40'
        probe.code += bytes([descriptor + (8 if probe.wide else 4)])
        units += b'\0\0'
        for offset in range(0, len(units), 2):
            probe.code += b'\x66\x81\xb8' + packed(offset, 4) + units[offset:offset + 2] + b'\x74\x01\xcc'

    def check_directory(probe, current_index, full_index, expected):
        directory = probe.blob(bytes(128))
        probe.call(current_index, [64, directory])
        probe.expect(len(expected))
        assert_string(probe, directory, expected)
        resolved = probe.blob(bytes(128))
        probe.call(full_index, [path(probe, 'marker.txt'), 64, resolved, 0])
        full = expected + r'\marker.txt'
        probe.expect(len(full))
        assert_string(probe, resolved, full)
        check_parameters(probe, expected)

    helpers = ('CreateDirectory' + form, 'SetCurrentDirectory' + form,
               'CreateProcess' + form, 'WaitForSingleObject', 'GetExitCodeProcess',
               'GetLastError', 'GetCurrentDirectory' + form)
    recipe = dict(width=width, module='kernel32', export='GetFullPathName' + form)
    parent = Probe(recipe, header, helpers=helpers)
    for directory in (PARENT, CHILD):
        parent.call(0, [path(parent, directory), 0])
        parent.expect(1)
    parent.call(1, [path(parent, PARENT)])
    parent.expect(1)
    check_directory(parent, 6, len(helpers), PARENT)
    application = path(parent, CHILD_PATH)
    requested = {'inherit': None, 'absolute': CHILD, 'relative': 'Child', 'missing': 'Absent'}[profile]
    arguments = 0 if requested is None else path(parent, requested)
    startup, info, exit_code = (parent.base + rva for rva in (0x4c00, 0x4d00, 0x4e00))
    parent.write(0x4c00, packed(104 if width == 8 else 68, 4))
    parent.write(0x4d00, b'\xa5' * (width * 2 + 8))
    parent.call(2, [application, 0, 0, 0, 0, 0, 0, arguments, startup, info])
    if profile == 'missing':
        parent.expect(0)
        parent.call(5, [])
        parent.expect(3)
        for offset in range(0, 2 * width + 8, 4):
            read_dword(parent, info + offset, 0xa5a5a5a5)
    else:
        parent.expect(1)
        parent.call(3, [(info,), 0xffffffff])
        parent.expect(0)
        parent.call(4, [(info,), exit_code])
        parent.expect(1)
        read_dword(parent, exit_code, 1)
    check_directory(parent, 6, len(helpers), PARENT)

    child = Probe(recipe, header, helpers=('GetCurrentDirectory' + form, 'SetCurrentDirectory' + form))
    expected = PARENT if profile == 'inherit' else CHILD
    check_directory(child, 0, 2, expected)
    child.call(1, [path(child, START)])
    child.expect(1)
    check_directory(child, 0, 2, START)
    return parent.finish(), child.finish()
