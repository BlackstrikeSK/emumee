"""Evaluate version controls against the frozen effective callbacks."""

import ast
from functools import cache
import hashlib
import json
import struct
from types import SimpleNamespace

from native_pe_version_controls import CPU, MANIFEST, ROOT, VERIFY, POISON, cases, program

from native_pe_semantic_winstrings import templates

HASHES = {
    MANIFEST: "c8a70931d7b9a0d91f0523219d79512f9acb8900480888fe05213d4ce379d14c",
    VERIFY: "5a1d4848e56bef887da0ca48888b1651ff2f87d457fa2a0142a8487b800fe57b",
}
EXPORTS = {
    "GetVersion": "_get_version",
    "GetVersionExA": "_get_version_ex",
    "GetVersionExW": "_get_version_ex",
    "RtlGetVersion": "_rtl_get_version",
    "RtlGetNtVersionNumbers": "_rtl_get_nt_version_numbers",
    "VerifyVersionInfoA": "_verify_version_info",
    "VerifyVersionInfoW": "_verify_version_info",
    "RtlVerifyVersionInfo": "_rtl_verify_version_info",
}


@cache
def callbacks():
    env = {}
    for helper, fingerprint in HASHES.items():
        raw = helper.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == fingerprint
        exec(compile(ast.parse(raw), str(helper), "exec"), env)
    inventory = json.loads((ROOT / "rust/api-parity/legacy-inventory.json").read_bytes())
    raw = CPU.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory["sources"]["src/emumee/cpu.py"]
    names = set(EXPORTS.values()) | {"_condition_args", "_win32_version"}
    functions = [node for node in ast.walk(ast.parse(raw))
                 if isinstance(node, ast.FunctionDef) and node.name in names]
    assert len(functions) == len(names)
    for function in functions:
        function.decorator_list.clear()
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(CPU), "exec"), env)
    return env


class GuestVersion:
    def __init__(self, case, image):
        self.width = case["width"]
        self.base = 0x140000000 if self.width == 8 else 0x400000
        self.memory = bytearray(image)
        self.persona = dict(windows_build=case["build"])
        self.environment = callbacks()
        self._primary_compatibility = self.environment["manifest_compatibility"](image)
        self.error = POISON

    def get_current_process(self):
        return None

    def get_ptr_size(self):
        return self.width

    def set_last_error(self, error):
        self.error = error

    def region(self, address, size):
        rva = address - self.base
        if rva < 0x2000 or rva + size > 0x7000:
            raise ValueError("outside synthetic memory")
        start = rva - 0xe00
        return slice(start, start + size)

    def mem_read(self, address, size):
        return bytes(self.memory[self.region(address, size)])

    def mem_write(self, address, data):
        self.memory[self.region(address, len(data))] = data

    def _win32_version(self, guest):
        return self.environment["_win32_version"](self, guest)

    def _condition_args(self, *args, **kwargs):
        return self.environment["_condition_args"](*args, **kwargs)

    def call(self, export, args):
        self.error = POISON
        function = self.environment[EXPORTS[export]]
        return function(self, self, export, None, args)


def check_frozen(qualification_root):
    headers = templates(qualification_root)
    observations = []
    for case in cases():
        image, calls = program(case, headers[case["width"]])
        guest = GuestVersion(case, image)
        export = case["export"]
        for args, expected, expected_error in calls:
            observed = guest.call(export, args)
            assert observed == (0 if expected is None else expected), (case, args, observed, expected)
            assert guest.error == expected_error, (case, args, guest.error, expected_error)
        if export == "RtlGetNtVersionNumbers":
            values = guest.mem_read(guest.base+0x4000, 16)
            assert struct.unpack("<IIII", values) == (10, 0, 0xf0000000 | case["build"], 0xa5a5a5a5)
        elif "GetVersionEx" in export or export == "RtlGetVersion":
            address = guest.base + 0x4000
            sizes = (148, 156) if export.endswith("A") else (276, 284)
            for rva, size in zip((address, address + 0x140), sizes, strict=True):
                expected = guest.memory[guest.region(rva, size + 4)]
                assert len(expected) == size + 4 and expected[-4:] == b"\xa5" * 4
                assert struct.unpack_from("<I", expected)[0] == size
        observations.append(dict(case=case, expected_calls=len(calls), compatibility=guest._primary_compatibility))
    return observations


if __name__ == "__main__":
    print(len(check_frozen(ROOT / "output/rust-pe-locale-20261126")))
