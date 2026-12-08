"""Build x86 and x64 environment variable and snapshot controls."""

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed


VARIABLE = 'EMM_TEXT'
LITERAL = 'EMM_INDIRECT'
VALUE = 'café'
ENVIRONMENT = [[VARIABLE, VALUE], [LITERAL, f'%{VARIABLE}%'], ['USERPROFILE', r'C:\Parity café']]
SPECIFICATION = {'schema': 1, 'invocation': {'environment': ENVIRONMENT}}
FILL = b'\xa5' * 96
ZERO = 'nonnull'


def cases():
    exports = ('GetEnvironmentVariableA', 'GetEnvironmentVariableW', 'SetEnvironmentVariableA',
               'SetEnvironmentVariableW', 'ExpandEnvironmentStringsA', 'ExpandEnvironmentStringsW',
               'GetEnvironmentStringsA', 'GetEnvironmentStringsW', 'FreeEnvironmentStrings',
               'FreeEnvironmentStringsA', 'FreeEnvironmentStringsW')
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for export in exports:
            yield f'{arch}-{export}', dict(module='kernel32', export=export, architecture=arch, width=width)


def program(case, header):
    export = case['export']
    wide = export.endswith('W')
    suffix = 'W' if wide else 'A'
    unit = 2 if wide else 1
    codec = 'utf-16le' if wide else 'cp437'
    helpers = ['SetLastError', 'GetLastError']
    if export.startswith('SetEnvironmentVariable'):
        helpers.append('GetEnvironmentVariable' + suffix)
    elif export.startswith('GetEnvironmentStrings'):
        helpers.extend(('FreeEnvironmentStrings' + suffix, 'VirtualQuery'))
    elif export.startswith('FreeEnvironmentStrings'):
        helpers.append('GetEnvironmentStrings' + suffix)
        helpers.append('GetEnvironmentStrings' + ('A' if wide else 'W'))
    target = len(helpers)
    probe = Probe(case, header, helpers=tuple(helpers))
    vectors = []

    def text(value):
        return (value + '\0').encode(codec)

    def value_bytes(value):
        return (text(value) + FILL)[:len(FILL)]

    def check(arguments, result, error=POISON, memory=(), slot=target):
        probe.call(0, [POISON])
        probe.call(slot, arguments)
        if result == ZERO:
            probe.code += bytes.fromhex('4885c0' if probe.wide else '85c0') + bytes.fromhex('7501cc')
        else:
            probe.expect(result)
        if result == ZERO:
            probe.save(saved)
        probe.call(1, [])
        probe.expect(error)
        for address, raw in memory:
            for offset in range(0, len(raw), 4):
                read_dword(probe, address + offset, int.from_bytes(raw[offset:offset + 4], 'little'))
        if slot == target:
            vectors.append(dict(arguments=[arg[0] if isinstance(arg, tuple) else arg for arg in arguments],
                indirect=[index for index, arg in enumerate(arguments) if isinstance(arg, tuple)],
                result=result, last_error=error, memory=[(at, raw.hex()) for at, raw in memory]))

    saved = probe.blob(bytes(8))
    word = probe.blob(text(VARIABLE.lower()))
    destination = probe.blob(FILL)
    initial = [(destination, FILL)]
    if export.startswith('GetEnvironmentVariable'):
        check([word, 0, 0], 5, 122)
        check([word, destination, 4], 5, 122, initial)
        check([word, destination, 5], 4, 0, [(destination, value_bytes(VALUE))])
        check([probe.blob(text('EMUMEE_ABSENT')), destination, 32], 0, 203)
        check([probe.blob(text('A=B')), destination, 32], 0, 87)
        check([0, destination, 32], 0, 87)
        check([1, destination, 32], 0, 998)
        check([word, 1, 32], 0, 998)
    elif export.startswith('SetEnvironmentVariable'):
        query = lambda result, error, data=(): check([word, destination, 32], result, error, data, slot=2)
        query(4, 0, [(destination, value_bytes(VALUE))])
        check([word, 0], 1)
        query(0, 203, [(destination, value_bytes(VALUE))])
        check([word, 0], 1)
        new_value = probe.blob(text('élan'))
        check([word, new_value], 1)
        query(4, 0, [(destination, value_bytes('élan'))])
        check([probe.blob(text('A=B')), new_value], 0, 87)
        check([word, 1], 0, 998)
        query(4, 0, [(destination, value_bytes('élan'))])
    elif export.startswith('ExpandEnvironmentStrings'):
        source = probe.blob(text(f'%{VARIABLE}%:%{VARIABLE.lower()}%:%MISSING%:%{LITERAL}%'))
        expanded = f'{VALUE}:{VALUE}:%MISSING%:%{VARIABLE}%'
        required = len(text(expanded)) // unit
        check([source, 0, 0], required)
        check([source, destination, required - 1], required, memory=initial)
        check([source, destination, required], required, memory=[(destination, value_bytes(expanded))])
        check([source, 1, required], 0, 998)
    elif export.startswith('GetEnvironmentStrings'):
        prefix = text('USERPROFILE=' + ENVIRONMENT[2][1])
        check([], ZERO)
        probe.code += (b'\x48' if probe.wide else b'') + b'\xa1' + packed(saved, probe.width)
        for offset, byte in enumerate(prefix):
            probe.code += b'\x80\xb8' + packed(offset, 4) + bytes((byte, 0x74, 1, 0xcc))
        size = 48 if probe.wide else 28
        protection = 36 if probe.wide else 20
        # VirtualQuery leaves the last error alone, as on Windows.
        check([(saved,), destination, size], size, memory=[(destination + protection, packed(2, 4))],
              slot=3)
        check([(saved,)], 1, slot=2)
    else:
        check([], ZERO, slot=3)
        check([(saved,)], 0, 87)
        probe.call(2, [])
        probe.save(saved)
        check([(saved,)], 1)
        check([(saved,)], 0, 87)
        check([0], 0, 87)
    return probe.finish(), vectors
