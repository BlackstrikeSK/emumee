"""Replay pinned guest file cursor callbacks in a bounded memory fixture."""

import ast
from functools import cache
import hashlib
import io
import json
from types import MethodType, SimpleNamespace

from native_pe_crt_string_reference import INVENTORY, ROOT, Guest, functions
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_winstrings import templates
from native_pe_vfs_cursor_controls import DATA, EXPORTS, HANDLE, PATH, cases, program
from native_pe_vfs_path_reference import KERNEL, VFS


@cache
def callbacks():
    sources = json.loads(INVENTORY.read_bytes())['sources']
    kernel, vfs = ((ROOT / path).read_bytes() for path in (KERNEL, VFS))
    assert hashlib.sha256(kernel).hexdigest() == sources[KERNEL]
    assert hashlib.sha256(vfs).hexdigest() == sources[VFS]
    guest_file, = (node for node in ast.parse(vfs).body if isinstance(node, ast.ClassDef) and node.name == 'SharedGuestFileView')
    env = {'io': io, 'GuestFile': SimpleNamespace, 'MAX_ARTIFACT': 32 * 1024 * 1024}
    exec(compile(ast.Module(body=[guest_file], type_ignores=[]), VFS, 'exec'), env)
    overrides = functions(VFS, vfs, {'_set_end_of_file', '_closed_file_operation', '_set_guest_file_pointer',
                                     '_file_handle_allowed'}, env)
    errors = SimpleNamespace(ERROR_SUCCESS=0, ERROR_INVALID_PARAMETER=87)
    baseline = functions(KERNEL, kernel, set(EXPORTS), {'windefs': errors})
    return env['SharedGuestFileView'], overrides, baseline


class CursorGuest(Guest):
    def __init__(self, case, image):
        super().__init__(case, image)
        file_view, overrides, self.baseline = callbacks()
        for name, callback in overrides.items():
            setattr(self, name, MethodType(callback, self))
        self.case = case
        self.current = SimpleNamespace(path=PATH, data=DATA, config=False)
        self.views = {handle: file_view(self.current) for handle in (HANDLE, HANDLE + 4, HANDLE + 8)}
        self.views[HANDLE].position = len(DATA)
        self.closed_file_handles = set()
        self.file_open_options = {handle: (PATH, 3, 7) for handle in self.views}
        self.file_open_raw_access = {HANDLE: 0xc0000000, HANDLE + 4: 0x80000000, HANDLE + 8: 2}
        self.events = []
        self.last_error = POISON

    def get_ptr_size(self):
        return self.case['width']

    def set_last_error(self, error):
        self.last_error = error

    def get_file_manager(self):
        return SimpleNamespace(file_handles=self.views)

    def _owns_file_handle(self, _emu, handle):
        return handle in self.views

    def file_get(self, handle):
        return self.views.get(handle)

    def invoke(self, index, total, export, arguments):
        self.last_error = POISON
        profile = self.case['profile']
        if profile == 'boundary' and ((export.startswith('GetFileSize') and index == total - 1)
                                      or export in ('SetEndOfFile', 'FlushFileBuffers')):
            self.closed_file_handles.add(HANDLE)
            self.views.pop(HANDLE, None)
        if profile == 'accessless':
            self.file_open_options[HANDLE + 4] = (PATH, 0, 7)
        args = list(arguments)
        api = 'kernel32.' + export
        if export == 'SetEndOfFile':
            if profile == 'ordinary':
                self.views[HANDLE].seek((3, 6)[index], 0)
            elif index == 2:
                self.views[HANDLE + 8].seek(4, 0)
            return self._set_end_of_file(self, api, None, args)

        def original(params):
            return self.baseline[export](self, self, params)

        if export == 'FlushFileBuffers':
            return original(args)
        return self._closed_file_operation(self, api, original, args)


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, expected, final_bytes = program(case, headers[case['width']])
        guest = CursorGuest(case, image)
        seen = []
        for index, call in enumerate(expected):
            try:
                result = guest.invoke(index, len(expected), case['export'], call['arguments'])
            except MemoryError:
                result = None
            memory = [(address, guest.mem_read(address, len(raw) // 2).hex()) for address, raw in call['memory']]
            seen.append(dict(result=result, last_error=guest.last_error, memory=memory))
        final = guest.current.data.getvalue() if isinstance(guest.current.data, io.BytesIO) else guest.current.data
        yield dict(case=name, expected=expected, observed=seen, events=guest.events,
                   file_bytes=final.hex(), expected_file_bytes=final_bytes.hex())
