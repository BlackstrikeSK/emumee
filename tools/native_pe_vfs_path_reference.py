"""Execute frozen path callbacks against the fixture's bounded guest memory."""

from functools import cache
import hashlib
import json
import ntpath
from types import MethodType, SimpleNamespace

from native_pe_child_directory_controls import START
from native_pe_crt_string_reference import Guest, INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_winstrings import templates
from native_pe_vfs_path_controls import cases, program


KERNEL = '.venv/Lib/site-packages/speakeasy/winenv/api/usermode/kernel32.py'
VFS = 'src/emumee/virtualfs.py'
EXTENSIONS = {'GetFullPathName': '_get_full_path_name', 'GetLongPathName': '_get_long_path_name'}
STATIC = {'_key', '_ancestors', '_full_guest_path'}
COMMON = SimpleNamespace(PERM_MEM_READ=0x02, PERM_MEM_WRITE=0x04)


@cache
def callbacks():
    inventory = json.loads(INVENTORY.read_bytes())
    kernel, vfs = ((ROOT / path).read_bytes() for path in (KERNEL, VFS))
    assert hashlib.sha256(kernel).hexdigest() == inventory['sources'][KERNEL]
    assert hashlib.sha256(vfs).hexdigest() == inventory['sources'][VFS]
    baseline = functions(KERNEL, kernel, {'GetCurrentDirectory', 'SetCurrentDirectory', 'GetShortPathName'})
    overrides = functions(VFS, vfs, set(EXTENSIONS.values()) | STATIC | {
        '_read_guest_path', '_guest_pointer_access', '_known_directories', '_exact_exists', '_file', '_config',
    }, {'ntpath': ntpath, 'common': COMMON})
    return baseline, overrides


class PathGuest(Guest):
    def __init__(self, case, image):
        super().__init__(case, image)
        self.baseline, self.overrides = callbacks()
        for name, callback in self.overrides.items():
            setattr(self, name, callback if name in STATIC else MethodType(callback, self))
        self.case = case
        self.cwd = START
        self.last_error = POISON
        self.write_guard = None
        self.directories = {self._key(START), self._key(START + r'\Long Folder')}
        self.manager = SimpleNamespace(files=[])

    def get_ptr_size(self):
        return self.case['width']

    def get_file_manager(self):
        return self.manager

    def get_char_width(self, ctx):
        return 2 if ctx['func_name'].endswith('W') else 1

    def set_last_error(self, value):
        self.last_error = value

    def get_cd(self):
        return self.cwd

    def set_cd(self, value):
        self.cwd = value

    def get_address_map(self, address):
        try:
            self._slice(address, 1)
        except MemoryError:
            return None
        return SimpleNamespace(base=self.base + 0x2000, size=0x5000, free=False,
                               prot=COMMON.PERM_MEM_READ | COMMON.PERM_MEM_WRITE)

    def invoke(self, call):
        self.last_error = POISON
        args = list(call['arguments'])
        export = self.case['export']
        name = export[:-1]
        if name != 'SetCurrentDirectory':
            self.cwd = call['cwd']
        if name in EXTENSIONS:
            return self.overrides[EXTENSIONS[name]](self, self, self.case['module'] + '.' + export, None, args)
        return self.baseline[name](self, self, args, {'func_name': export})


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, expected = program(case, headers[case['width']])
        guest = PathGuest(case, image)
        details = []
        for call in expected:
            try:
                value = guest.invoke(call)
            except (MemoryError, UnicodeError):
                value = None
            memory = [(address, guest.mem_read(address, len(raw) // 2).hex()) for address, raw in call['memory']]
            details.append(dict(result=value, last_error=guest.last_error, cwd=guest.cwd, memory=memory))
        yield dict(case=name, observations=details, expected=expected)
