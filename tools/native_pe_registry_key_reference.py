"""Trusted registry reference controls executed against frozen callback bodies."""

import ast
import base64
import fnmatch
import hashlib
import json
import struct
from pathlib import Path
from types import SimpleNamespace

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "Cargo.toml").is_file())
INVENTORY = ROOT / "rust/api-parity/legacy-inventory.json"
SOURCE = "src/emumee/virtualregistry.py"
ADVAPI = ".venv/Lib/site-packages/speakeasy/winenv/api/usermode/advapi32.py"
MANAGER = ".venv/Lib/site-packages/speakeasy/windows/regman.py"
MANAGER_SHA256 = "7e16da24b59f307d1566ba4b96b2d3baabe9edca219d0f99cefb5d69ec21791f"
HKCU = 0x80000001
ROOTS = {
    0x80000000: "HKEY_CLASSES_ROOT",
    HKCU: "HKEY_CURRENT_USER",
    0x80000002: "HKEY_LOCAL_MACHINE",
    0x80000003: "HKEY_USERS",
}
MODULES = ("advapi32", "api-ms-win-core-registry-l1-1-0")
BRIDGE_METHODS = {
    "RegCreateKey": "_create_key",
    "RegCreateKeyEx": "_create_key_ex",
    "RegOpenKey": "_open_key",
    "RegOpenKeyEx": "_open_key_ex",
    "RegDeleteKey": "_delete_key",
    "RegCloseKey": "_close_key",
}
KEY = "Software\\EmumeeRegistryCafé"
CHILD = KEY + "\\Child"
ORPHAN = KEY + "\\Miswritten"
MISSING = KEY + "\\Missing"


def namespace():
    inventory = json.loads(INVENTORY.read_bytes())
    raw = (ROOT / MANAGER).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == MANAGER_SHA256
    codes = SimpleNamespace(REG_SZ=1, REG_EXPAND_SZ=2, REG_BINARY=3,
                            REG_DWORD=4, REG_MULTI_SZ=7, REG_QWORD=11,
                            get_hkey_type=ROOTS.__getitem__)
    manager = {"regdefs": codes, "fnmatch": fnmatch, "base64": base64,
               "RegistryEmuError": ValueError}
    manager.update({name: value for value, name in ROOTS.items()})
    nodes = [node for node in ast.parse(raw).body if isinstance(node, ast.ClassDef)]
    assert [node.name for node in nodes] == ["RegValue", "RegKey", "RegistryManager"]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), MANAGER, "exec"), manager)

    raw = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory["sources"][SOURCE]
    nodes = [node for node in ast.parse(raw).body if
             isinstance(node, (ast.ClassDef, ast.Assign))
             or isinstance(node, ast.ImportFrom) and node.module == "__future__"]
    bridge = {"RegKey": manager["RegKey"], "base64": base64, "struct": struct}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), SOURCE, "exec"), bridge)
    raw = (ROOT / ADVAPI).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == inventory["sources"][ADVAPI]
    node, = [node for node in ast.walk(ast.parse(raw))
             if isinstance(node, ast.FunctionDef) and node.name == "RegSetValueEx"]
    node.decorator_list.clear()
    node.args.args[-1].annotation = None
    baseline = {"regdefs": codes, "REG_WRITE": "write",
                "windefs": SimpleNamespace(ERROR_SUCCESS=0, ERROR_INVALID_HANDLE=6)}
    exec(compile(ast.Module(body=[node], type_ignores=[]), ADVAPI, "exec"), baseline)
    return manager["RegistryManager"], bridge["VirtualRegistryBridge"], baseline["RegSetValueEx"]


class ReferenceGuest:
    def __init__(self, width):
        manager, bridge, self.set_value = namespace()
        self.width = width
        self.next_handle = 0x200
        self.memory = bytearray(0x2000)
        self.next_address = 0x200
        self.process = SimpleNamespace(pid=1024)
        self.bridge = bridge(None)
        self.regman = manager(self)
        self.error = 0x12345678

    def get_ptr_size(self):
        return self.width

    def get_current_process(self):
        return self.process

    def reg_get_key(self, handle):
        return self.regman.get_key_from_handle(handle)

    def allocate_reg_key_handle(self):
        self.next_handle += 4
        return self.next_handle

    def mem_read(self, address, size):
        if address < 0x200 or address + size > len(self.memory):
            raise ValueError("outside synthetic memory")
        return bytes(self.memory[address:address + size])

    def mem_write(self, address, data):
        if address < 0x200 or address + len(data) > len(self.memory):
            raise ValueError("outside synthetic memory")
        self.memory[address:address + len(data)] = data

    def read_mem_string(self, address, width):
        offset = address
        while self.memory[offset:offset + width] != bytes(width):
            offset += width
        return self.memory[address:offset].decode("utf-16le" if width == 2 else "cp1252")

    def allocate(self, data):
        address = self.next_address
        self.mem_write(address, data)
        self.next_address += (len(data) + 7) & ~7
        return address

    def read_integer(self, address, width):
        return int.from_bytes(self.memory[address:address + width], "little")

    def invoke(self, module, export, args):
        stem = export if export == "RegCloseKey" else export[:-1]
        callback = getattr(self.bridge, BRIDGE_METHODS[stem])
        return callback(self, f"{module}.{export}", None, args)

    def get_char_width(self, ctx):
        return 2 if ctx["name"].endswith("W") else 1

    def record_registry_access_event(self, *_args, **_kwargs):
        pass

    def write_value(self, handle, address, suffix):
        name = "advapi32.RegSetValueEx" + suffix
        original = lambda args: self.set_value(self, self, args, {"name": name})
        return self.bridge._set_value(self, name, original, [handle, 0, 0, 4, address, 4])

    def query_value(self, handle, address, size, suffix):
        return self.bridge._query_value(
            self, "advapi32.RegQueryValueEx" + suffix, None, [handle, 0, 0, 0, address, size])

    def name(self, value, suffix):
        return self.allocate((value + "\0").encode("utf-16le" if suffix == "W" else "cp1252"))


def observations(width):
    events = []
    for module in MODULES:
        for suffix in ("A", "W"):
            guest = ReferenceGuest(width)

            def call(stem, args, expected):
                export = stem if stem == "RegCloseKey" else stem + suffix
                status = guest.invoke(module, export, args)
                assert status == expected, (width, module, export, status, expected)
                assert guest.error == 0x12345678
                events.append(dict(width=width, module=module, export=export,
                                   status=status, effect=guest.bridge.events[-1]["event"]))

            def name(value):
                return guest.name(value, suffix)

            output = guest.allocate(bytes(width))
            disposition = guest.allocate(bytes(4))
            datum = guest.allocate(bytes.fromhex("34120000"))
            size = guest.allocate(bytes.fromhex("04000000"))
            signed_hkcu = 0xffffffff80000001 if width == 8 else HKCU
            call("RegOpenKey", [signed_hkcu, 0, output], 0)
            assert guest.read_integer(output, width) == HKCU
            call("RegCloseKey", [HKCU], 0)
            call("RegOpenKey", [HKCU, name(KEY), output], 2)
            call("RegCreateKey", [HKCU, name(KEY), 0], 87)
            call("RegCreateKey", [1, name(KEY), output], 6)
            call("RegCreateKeyEx", [HKCU, name(KEY), 0, 0, 0, 1, 0, output, disposition], 0)
            assert guest.read_integer(disposition, 4) == 1
            first = guest.read_integer(output, width)
            call("RegCreateKeyEx", [HKCU, name(KEY.lower()), 0, 0, 0, 1, 0, output, disposition], 0)
            assert guest.read_integer(disposition, 4) == 2
            second = guest.read_integer(output, width)
            assert first and second and first != second
            call("RegOpenKeyEx", [HKCU, name(KEY.lower()), 0, 1, output], 0)
            assert guest.write_value(guest.read_integer(output, width), datum, suffix) == 0
            call("RegOpenKeyEx", [HKCU, name(KEY), 1, 1, output], 50)
            call("RegCreateKeyEx", [HKCU, name(CHILD), 1, 0, 0, 1, 0, output, disposition], 50)
            call("RegCreateKey", [HKCU, name(CHILD), output], 0)
            leaf = guest.read_integer(output, width)
            call("RegDeleteKey", [HKCU, name(KEY)], 5)
            call("RegDeleteKey", [HKCU, name(MISSING)], 2)
            call("RegDeleteKey", [HKCU, 0], 87)
            call("RegDeleteKey", [1, name(CHILD)], 6)
            call("RegDeleteKey", [HKCU, name(CHILD.lower())], 0)
            call("RegOpenKey", [HKCU, name(CHILD), output], 2)
            assert guest.write_value(leaf, datum, suffix) == 0
            call("RegCloseKey", [leaf], 0)
            call("RegCreateKey", [HKCU, name(ORPHAN), 1], 998)
            call("RegOpenKey", [HKCU, name(ORPHAN), output], 0)
            call("RegCreateKeyEx", [HKCU, name(ORPHAN + "\\Ex"), 0, 0, 0, 1, 0, output, 1], 998)
            leaked = guest.read_integer(output, width)
            assert leaked in guest.regman.reg_handles
            call("RegCloseKey", [first], 0)
            call("RegCloseKey", [first], 6)

            parent = guest.process
            guest.process = SimpleNamespace(pid=1025)
            call("RegCloseKey", [second], 6)
            call("RegOpenKey", [second, 0, output], 6)
            call("RegOpenKey", [HKCU, name(KEY), output], 0)
            child_handle = guest.read_integer(output, width)
            guest.mem_write(datum, bytes(4))
            assert guest.query_value(child_handle, datum, size, suffix) == 0
            assert guest.read_integer(datum, 4) == 0x1234
            guest.mem_write(datum, bytes.fromhex("78560000"))
            assert guest.write_value(child_handle, datum, suffix) == 0
            assert guest.bridge.cleanup_process(guest, guest.process) == 1
            assert child_handle not in guest.regman.reg_handles
            guest.process = parent
            guest.mem_write(datum, bytes(4))
            assert guest.query_value(second, datum, size, suffix) == 0
            assert guest.read_integer(datum, 4) == 0x5678
            call("RegCloseKey", [second], 0)
    return events


if __name__ == "__main__":
    for width in (4, 8):
        print(width, len(observations(width)), flush=True)
