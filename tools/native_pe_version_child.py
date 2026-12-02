"""Generate same-architecture parent/child manifest contrast controls."""

from native_pe_version_controls import program, resources, version
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed

CHILD_PATH = r"C:\emumee\child.exe"
HELPERS = ("CreateProcessA", "WaitForSingleObject", "GetExitCodeProcess")


def fixtures(width, header, parent_profile, child_profile):
    module, export = "kernel32", "GetVersion"
    parent_case = dict(width=width, module=module, export=export, profile=parent_profile, build=26100)
    child_case = dict(parent_case, profile=child_profile)
    parent = Probe(parent_case, header, helpers=HELPERS)
    resources(parent, parent_profile)
    major, minor, build = version(parent_case)
    packed_version = (build << 16) | (minor << 8) | major
    parent.call(len(HELPERS), [])
    parent.expect(packed_version)
    path = parent.blob(CHILD_PATH.encode("ascii") + b"\0")
    parent.write(0x4c00, packed(104 if width == 8 else 68, 4))
    startup, process_info, exit_code = (parent.base + rva for rva in (0x4c00, 0x4d00, 0x4e00))
    parent.call(0, [path, 0, 0, 0, 0, 0, 0, 0, startup, process_info])
    parent.expect(1)
    parent.call(1, [(process_info,), 0xffffffff])
    parent.expect(0)
    parent.call(2, [(process_info,), exit_code])
    parent.expect(1)
    read_dword(parent, exit_code, 1)
    parent.call(len(HELPERS), [])
    parent.expect(packed_version)
    return parent.finish(), program(child_case, header)[0]
