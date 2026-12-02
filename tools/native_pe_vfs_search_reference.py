"""Execute the frozen enumeration callbacks and directory matching routine."""

import fnmatch
from functools import cache
import hashlib
import ntpath
import struct
from types import MethodType, SimpleNamespace

from native_pe_child_directory_controls import START
from native_pe_crt_string_reference import ROOT, functions
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_winstrings import templates
from native_pe_vfs_path_reference import KERNEL, VFS, PathGuest
from native_pe_vfs_search_controls import DIRECTORY, ENTRIES, FIRST, cases, program


FILEMAN = '.venv/Lib/site-packages/speakeasy/windows/fileman.py'
STRUCTURES = '.venv/Lib/site-packages/speakeasy/winenv/defs/windows/kernel32.py'
FILEMAN_SHA = '5280aa4808e6c0479fd2df15621c2dc3411db2685a45d4b088e0ce202470bbc0'
STRUCTURES_SHA = '1469aa25f4687940570c510ca6291c2c41deb2545c5f65db201b33a7b4512dfd'
HOOKS = {'FindFirstFile': '_find_first_file', 'FindNextFile': '_find_next_file', 'FindClose': '_find_close'}


class FindData:
    def __init__(self, _pointer_size, width):
        self.width = width
        self.dwFileAttributes = 0
        self.cFileName = b''

    def get_bytes(self):
        # Frozen WIN32_FIND_DATA uses only DWORDs, FILETIMEs and fixed bytes.
        size = 320 if self.width == 1 else 592
        return (struct.pack('<I', self.dwFileAttributes) + bytes(40) + self.cFileName).ljust(size, b'\0')


@cache
def callbacks():
    fileman = (ROOT / FILEMAN).read_bytes()
    assert hashlib.sha256(fileman).hexdigest() == FILEMAN_SHA
    assert hashlib.sha256((ROOT / STRUCTURES).read_bytes()).hexdigest() == STRUCTURES_SHA
    search = functions(FILEMAN, fileman, {'find_matching_entries'}, {'ntpath': ntpath, 'fnmatch': fnmatch})
    kernel = (ROOT / KERNEL).read_bytes()
    baseline = functions(KERNEL, kernel, set(HOOKS), {
        'windefs': SimpleNamespace(INVALID_HANDLE_VALUE=0xffffffff),
        'k32types': SimpleNamespace(WIN32_FIND_DATA=FindData, FILE_ATTRIBUTE_DIRECTORY=16, FILE_ATTRIBUTE_NORMAL=128),
    })
    vfs = functions(VFS, (ROOT / VFS).read_bytes(), set(HOOKS.values()) | {
        '_find_data_name', '_populate_find_data', '_path',
    }, {'ntpath': ntpath, 'struct': struct})
    return search['find_matching_entries'], baseline, vfs


class FindGuest(PathGuest):
    def __init__(self, case, image):
        super().__init__(case, image)
        search, self.callback, vfs = callbacks()
        for name, method in vfs.items():
            setattr(self, name, MethodType(method, self))
        self.find_files = {}
        self.find_search_dirs = {}
        self.current_dir = START
        self.next_handle = FIRST
        files = [ntpath.join(START, DIRECTORY, entry, '.') for entry in ENTRIES]
        self.manager.walk_files = lambda: iter(files)
        self.manager.find_matching_entries = MethodType(search, self.manager)
        if not case['export'].startswith('FindFirstFile'):
            encoding = 'utf-16le' if case['export'].endswith('W') else 'cp1252'
            form = 'W' if encoding == 'utf-16le' else 'A'
            pattern = self.base + 0x4a00
            path = ntpath.join(START, DIRECTORY, '*.dat').encode(encoding) + bytes(2 if form == 'W' else 1)
            self.mem_write(pattern, path)
            assert self.call('FindFirstFile' + form, [pattern, self.base + 0x4000]) == FIRST

    def get_handle(self):
        result = self.next_handle
        self.next_handle += 4
        return result

    def call(self, export, args):
        name = export if export == 'FindClose' else export[:-1]
        invoke = self.callback[name]
        context = {'func_name': export}

        def original(params):
            return invoke(self, self, params, context)

        self.last_error = POISON
        return getattr(self, HOOKS[name])(self, self.case['module'] + '.' + export, original, list(args))


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, expected = program(case, headers[case['width']])
        guest = FindGuest(case, image)
        observed = []
        for call in expected:
            status = None
            try:
                raw = guest.call(case['export'], call['arguments'])
            except (UnicodeError, MemoryError):
                pass
            else:
                bits = case['width'] * 8 if case['export'].startswith('FindFirst') else 32
                status = raw % (1 << bits)
            size = None if call['image'] is None else len(call['image']) // 2
            memory = None if size is None else guest.mem_read(guest.base + 0x4000, size).hex()
            observed.append(dict(result=status, last_error=guest.last_error, image=memory))
        yield dict(case=name, expected=expected, observed=observed)
