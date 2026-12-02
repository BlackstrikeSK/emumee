"""Build volume identity, buffer and typed enumeration fixtures."""

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe


ROOT_PATH = 'C:\\'
GUID = '{6f2a9e4d-81b7-4f03-a73c-2d0e6f12a5b8}'
VOLUME_PATH = '\\\\?\\Volume' + GUID + '\\'
SERIAL = 0x6f2a9e4d
CAPACITY = 549755813888
FREE = 343597383680
DEVICE = r'\Device\HarddiskVolume1'
FIRST = 0x70020000
FILL = b'\xa5' * 112
DISK_PROVIDER = 'api-ms-win-core-file-l1-2-0'
GROUPS = ('GetDiskFreeSpaceEx', 'GetVolumeInformation', 'GetDriveType', 'GetVolumeNameForVolumeMountPoint',
          'GetVolumePathNamesForVolumeName', 'FindFirstVolume', 'FindNextVolume', 'QueryDosDevice')


def cases():
    for width, arch in ((4, 'x86'), (8, 'x64')):
        for group in GROUPS + ('FindVolumeClose', 'GetLogicalDrives'):
            modules = ('kernel32', 'kernelbase', DISK_PROVIDER) if group == 'GetDiskFreeSpaceEx' else ('kernel32',)
            for module in modules:
                suffixes = ('', 'A', 'W') if group == 'GetDiskFreeSpaceEx' and module == 'kernel32' else ('A', 'W')
                if group in ('FindVolumeClose', 'GetLogicalDrives'):
                    suffixes = ('',)
                for suffix in suffixes:
                    for profile in ('ordinary', 'boundary'):
                        export = group + suffix
                        yield f'{arch}-{module}-{export}-{profile}', dict(width=width, architecture=arch,
                            module=module, group=group, export=export, profile=profile,
                        )


def program(case, header):
    group, export, profile, width = (case[key] for key in ('group', 'export', 'profile', 'width'))
    suffix = 'W' if export.endswith('W') else 'A'
    encoding, unit = ('utf-16le', 2) if suffix == 'W' else ('cp1252', 1)
    invalid = (1 << (8 * width)) - 1
    first, close, drive = 'FindFirstVolume' + suffix, 'FindVolumeClose', 'GetDriveType' + suffix
    helpers = tuple(name for name in ('SetLastError', 'GetLastError', first, close, drive)
                    if name != export or case['module'] != 'kernel32')
    probe = Probe(case, header, helpers=helpers)
    calls = []

    def text(value):
        return probe.blob(value.encode(encoding) + bytes(unit))

    def helper(api, args, expected=None, *, pointer=False):
        probe.call(helpers.index(api), args)
        if expected is not None:
            probe.expect(expected, pointer=pointer)

    def confirmed(address, raw):
        assert len(raw) % 4 == 0
        for offset in range(0, len(raw), 4):
            read_dword(probe, address + offset, int.from_bytes(raw[offset:offset + 4], 'little'))

    def check(args, value, last_error, memory=()):
        helper('SetLastError', [POISON])
        probe.call(len(helpers), args)
        if value is not None:
            probe.expect(value, pointer=group == 'FindFirstVolume')
            helper('GetLastError', [], last_error)
            for address, raw in memory:
                confirmed(address, raw)
        calls.append(dict(arguments=args, result=value, last_error=last_error,
                          memory=[(address, raw.hex()) for address, raw in memory]))

    def pad(raw, size=112):
        return (raw + FILL)[:size]

    def image(value, *, extra_nul=False):
        return pad(value.encode(encoding) + bytes(unit * (2 if extra_nul else 1)))

    def size_value(value):
        return pad(value.to_bytes(4, 'little'), 8)

    def open_volume():
        output = probe.blob(FILL)
        helper(first, [output, 56], FIRST, pointer=True)
        confirmed(output, image(VOLUME_PATH))

    root = text(ROOT_PATH)
    other = text('D:\\')
    if group == 'GetDiskFreeSpaceEx':
        numbers = probe.blob(FILL[:32])
        all_sizes = b''.join(value.to_bytes(8, 'little') for value in (FREE, CAPACITY, FREE)) + FILL[:8]
        if profile == 'ordinary':
            check([root, numbers, numbers + 8, numbers + 16], 1, 0, [(numbers, all_sizes)])
            check([0, 0, numbers + 8, 0], 1, 0, [(numbers, all_sizes)])
            check([text(r'C:\missing\entry.bin'), 0, 0, 0], 1, 0)
        else:
            check([other, numbers, numbers + 8, numbers + 16], 0, 3, [(numbers, FILL[:32])])
            check([root, numbers, 1, numbers + 16], 0, 998, [(numbers, FILL[:32])])
    elif group == 'GetVolumeInformation':
        label, filesystem, numeric = probe.blob(FILL), probe.blob(FILL), probe.blob(FILL[:16])
        scalar = b''.join(value.to_bytes(4, 'little') for value in (SERIAL, 255, 6)) + FILL[:4]
        if profile == 'ordinary':
            check([root, label, 56, numeric, numeric + 4, numeric + 8, filesystem, 56], 1, 0,
                  [(label, image('')), (filesystem, image('NTFS')), (numeric, scalar)])
            check([0, 0, 0, 0, 0, 0, 0, 0], 1, 0)
        else:
            unchanged = [(label, FILL), (filesystem, FILL), (numeric, FILL[:16])]
            check([root, label, 56, numeric, numeric + 4, numeric + 8, filesystem, 4], 0, 122, unchanged)
            check([root, label, 56, numeric, numeric + 4, numeric + 8, 1, 56], 0, 998, unchanged)
            check([other, label, 56, numeric, numeric + 4, numeric + 8, filesystem, 56], 0, 3, unchanged)
    elif group == 'GetDriveType':
        if profile == 'ordinary':
            check([root], 3, POISON)
            check([0], 3, POISON)
        else:
            check([other], 1, POISON)
            check([1], None, POISON)
    elif group == 'GetLogicalDrives':
        if profile == 'boundary':
            helper(drive, [other], 1)
        check([], 4, POISON)
    elif group == 'GetVolumeNameForVolumeMountPoint':
        output = probe.blob(FILL)
        if profile == 'ordinary':
            check([root, output, 56], 1, 0, [(output, image(VOLUME_PATH))])
        else:
            check([text('C:'), output, 56], 0, 87, [(output, FILL)])
            check([root, output, 8], 0, 122, [(output, FILL)])
            check([root, 0, 56], 0, 87)
    elif group == 'GetVolumePathNamesForVolumeName':
        output, length = probe.blob(FILL), probe.blob(FILL[:8])
        name = text(VOLUME_PATH)
        if profile == 'ordinary':
            check([name, 0, 0, length], 0, 234, [(length, size_value(5))])
            check([name, output, 5, length], 1, 0, [(length, size_value(5)), (output, image(ROOT_PATH, extra_nul=True))])
        else:
            check([name, 1, 5, length], 0, 998, [(length, FILL[:8])])
            check([other, output, 56, length], 0, 87, [(length, FILL[:8]), (output, FILL)])
            check([name, output, 4, length], 0, 234, [(length, size_value(5)), (output, FILL)])
    elif group == 'FindFirstVolume':
        output = probe.blob(FILL)
        if profile == 'boundary':
            check([output, 8], invalid, 122, [(output, FILL)])
        check([output, 56], FIRST, 0, [(output, image(VOLUME_PATH))])
        helper(close, [FIRST], 1)
    elif group == 'FindNextVolume':
        output = probe.blob(FILL)
        open_volume()
        if profile == 'ordinary':
            check([FIRST, output, 56], 0, 18, [(output, FILL)])
        helper(close, [FIRST], 1)
        check([FIRST, output, 56], 0, 6, [(output, FILL)])
    elif group == 'FindVolumeClose':
        open_volume()
        if profile == 'boundary':
            check([FIRST + 4], 0, 6)
        check([FIRST], 1, POISON)
        check([FIRST], 0, 6)
    else:
        assert group == 'QueryDosDevice'
        device = text('C:')
        output = probe.blob(FILL)
        if profile == 'ordinary':
            check([0, output, 56], 4, 0, [(output, image('C:', extra_nul=True))])
            check([device, output, 56], len(DEVICE) + 2, 0, [(output, image(DEVICE, extra_nul=True))])
        else:
            check([device, output, 1], 0, 122, [(output, FILL)])
            check([other, output, 56], 0, 2, [(output, FILL)])
    return probe.finish(), calls
