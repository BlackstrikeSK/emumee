"""Observe pinned directory and metadata operations on synthetic guest state."""

from functools import cache
import hashlib
import io
import json
import ntpath
import struct
from types import MethodType, SimpleNamespace

from native_pe_child_directory_controls import START
from native_pe_crt_string_reference import INVENTORY, ROOT, functions
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_winstrings import templates
from native_pe_vfs_metadata_controls import DATA, TICKS, cases, program
from native_pe_vfs_path_reference import PathGuest, VFS


CALLBACKS = {
    'CreateDirectory': '_create_directory', 'RemoveDirectory': '_remove_directory',
    'GetFileAttributes': '_get_file_attributes', 'SetFileAttributes': '_set_file_attributes',
    'GetFileAttributesEx': '_get_file_attributes_ex',
}


@cache
def callbacks():
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / VFS).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory['sources'][VFS]
    return functions(VFS, raw, set(CALLBACKS.values()) | {
        '_directory_path', '_path', '_normalized_attributes', '_attributes_for', '_copy_source_data',
    }, {'ntpath': ntpath, 'struct': struct, 'io': io, 'MAX_ARTIFACT': 32 * 1024 * 1024})


class MetadataGuest(PathGuest):
    def __init__(self, case, image, file_path):
        super().__init__(case, image)
        self.metadata = callbacks()
        static = {'_normalized_attributes', '_attributes_for'}
        for name, callback in self.metadata.items():
            setattr(self, name, callback if name in static else MethodType(callback, self))
        self.current_dir = START
        self.directory_attributes = {}
        self.events = []
        self.filetime_ticks = TICKS
        self.persona_sources = {}
        attributes = 0x24 if case['export'].startswith('GetFileAttributesEx') else 0x80
        files = [] if file_path is None else [SimpleNamespace(
            path=file_path, data=DATA, config=False, virtual_attributes=attributes,
            virtual_times=(TICKS,) * 4,
        )]
        self.manager = SimpleNamespace(files=files, does_file_exist=lambda path: any(
            self._key(path) == self._key(file.path) for file in files
        ))

    def invoke(self, call):
        self.last_error = POISON
        for directory in call['seeded_directories']:
            self.directories.add(self._key(ntpath.join(START, directory)))
        export = self.case['export']
        method = self.metadata[CALLBACKS[export[:-1]]]
        return method(self, self, 'kernel32.' + export, None, list(call['arguments']))


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, expected, file_path = program(case, headers[case['width']])
        guest = MetadataGuest(case, image, file_path)
        actual = []
        for call in expected:
            try:
                result = guest.invoke(call)
            except (MemoryError, UnicodeError):
                result = None
            memory = [(address, guest.mem_read(address, len(raw) // 2).hex()) for address, raw in call['memory']]
            actual.append(dict(result=result, last_error=guest.last_error, memory=memory))
        yield dict(case=name, observed=actual, expected=expected, events=guest.events,
                   diagnostics=guest.unsupported)
