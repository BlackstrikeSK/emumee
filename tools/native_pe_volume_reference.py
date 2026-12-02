"""Execute the frozen drive and volume callbacks with a single modeled drive."""

import ast
from functools import cache
import hashlib
import json
import ntpath
import string
from types import MethodType, SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_winstrings import templates
from native_pe_vfs_path_reference import KERNEL, VFS, PathGuest
from native_pe_volume_controls import CAPACITY, FIRST, FREE, GROUPS, GUID, ROOT_PATH, VOLUME_PATH, cases, program


DRIVES = '.venv/Lib/site-packages/speakeasy/windows/driveman.py'
DRIVES_SHA = '56b8498a6caa1057508719c294c7e4fe142329d7c343fb965f6446bb167fdbeb'
HOOKS = {'GetDiskFreeSpaceEx': '_get_disk_free_space_ex',
         'GetVolumeInformation': '_get_volume_information',
         'GetVolumeNameForVolumeMountPoint': '_get_volume_name_for_mount_point'}


def source(case):
    return VFS if case['group'] in HOOKS and case['export'] != 'GetDiskFreeSpaceEx' else KERNEL


class Drive:
    root_path = ROOT_PATH
    volume_guid_path = VOLUME_PATH
    drive_type = 'DRIVE_FIXED'

    def get(self, name):
        return getattr(self, name, None)


@cache
def callbacks():
    frozen = json.loads(INVENTORY.read_bytes())['sources']
    kernel, vfs = ((ROOT / path).read_bytes() for path in (KERNEL, VFS))
    assert hashlib.sha256(kernel).hexdigest() == frozen[KERNEL]
    assert hashlib.sha256(vfs).hexdigest() == frozen[VFS]
    raw = (ROOT / DRIVES).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == DRIVES_SHA
    manager, = (node for node in ast.parse(raw).body if isinstance(node, ast.ClassDef) and node.name == 'DriveManager')
    env = {'k32defs': SimpleNamespace(DRIVE_NO_ROOT_DIR=1, get_define_value={'DRIVE_FIXED': 3}.__getitem__)}
    exec(compile(ast.Module(body=[manager], type_ignores=[]), DRIVES, 'exec'), env)
    names = set(GROUPS) - HOOKS.keys() | {'GetDiskFreeSpaceEx', 'FindVolumeClose', 'GetLogicalDrives'}
    errors = SimpleNamespace(ERROR_INVALID_PARAMETER=87, ERROR_FILE_NOT_FOUND=2,
                             ERROR_INSUFFICIENT_BUFFER=122, ERROR_NO_MORE_FILES=18)
    baseline = functions(KERNEL, kernel, names, {'string': string, 'windefs': errors})
    overrides = functions(VFS, vfs, set(HOOKS.values()), {'ntpath': ntpath})
    return env['DriveManager'], baseline, overrides


class VolumeGuest(PathGuest):
    def __init__(self, case, image):
        super().__init__(case, image)
        manager, self.handlers, self.extensions = callbacks()
        self.drive_manager = manager([Drive()])
        self.volume_guid = GUID
        self.volume_capacity_bytes = CAPACITY
        self.volume_free_bytes = FREE
        self.directories.add(ROOT_PATH.casefold())
        self.events = []
        self.find_volumes = {}
        self.next_handle = FIRST
        group = case['group']
        if group in ('FindNextVolume', 'FindVolumeClose'):
            width = 'W' if case['export'].endswith('W') else 'A'
            output = self.base + 0x4800
            assert self.handlers['FindFirstVolume'](self, self, [output, 56],
                                                     {'func_name': 'FindFirstVolume' + width}) == FIRST

    def get_handle(self):
        handle = self.next_handle
        self.next_handle += 4
        return handle

    def get_drive_manager(self):
        return self.drive_manager

    def invoke(self, index, total, call):
        self.last_error = POISON
        group = self.case['group']
        export = self.case['export']
        args = list(call['arguments'])
        if group == 'FindNextVolume' and index == total - 1:
            self.handlers['FindVolumeClose'](self, self, [FIRST])
        if source(self.case) == VFS:
            return self.extensions[HOOKS[group]](self, self, self.case['module'] + '.' + export, None, args)
        return self.handlers[group](self, self, args, {'func_name': export})


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, expected = program(case, headers[case['width']])
        guest = VolumeGuest(case, image)
        observed = []
        for index, call in enumerate(expected):
            try:
                result = guest.invoke(index, len(expected), call)
            except (UnicodeError, MemoryError):
                result = None
            memory = [(address, guest.mem_read(address, len(raw) // 2).hex()) for address, raw in call['memory']]
            observed.append(dict(result=result, last_error=guest.last_error, memory=memory))
        yield dict(case=name, expected=expected, observed=observed, events=guest.events)
