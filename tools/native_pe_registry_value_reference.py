"""Run pinned registry value callback bodies on bounded deterministic state."""
import hashlib
import re
from types import SimpleNamespace

from native_pe_registry_key_reference import HKCU, MODULES, ReferenceGuest
from native_pe_registry_value_controls import BINARY, KEY, NAME

POISON = 0x12345678


class ValueGuest(ReferenceGuest):
    def __init__(self, width):
        super().__init__(width)
        self.bridge._expanded_value.__globals__["re"] = re
        self.captures = []
        self.bridge.catalog = SimpleNamespace(add=self.capture, carve_pe=lambda *_: None)
        self.error = POISON

    def get_env(self):
        return {"Value": "XY"}

    def capture(self, data, kind, *, guest_path):
        digest = hashlib.sha256(data).hexdigest()
        self.captures.append((guest_path, kind, digest))
        return {"sha256": digest}

    def add_key(self):
        out = self.allocate(bytes(self.width))
        assert self.invoke("advapi32", "RegCreateKeyA", [HKCU, self.name(KEY, "A"), out]) == 0
        return self.read_integer(out, self.width)

    def original(self, export):
        return lambda args: self.set_value(self, self, args, {"name": export})

    def set(self, handle, name, typ, data, *, module="advapi32", suffix="A", reserved=0):
        export = f"{module}.RegSetValueEx{suffix}"
        args = [handle, name, reserved, typ, self.allocate(data), len(data)]
        original = self.original(export) if module == "advapi32" else None
        return self.bridge._set_value(self, export, original, args)


def observations():
    recorded = []
    for width in (4, 8):
        for module in MODULES:
            for suffix in ("A", "W"):
                guest = ValueGuest(width)
                handle = guest.add_key()
                name = guest.name(NAME, suffix)
                prefix = f"{module}."
                set_outcome = None
                try:
                    set_outcome = guest.set(handle, name, 3, BINARY, module=module, suffix=suffix)
                except TypeError:
                    assert module != "advapi32"
                    set_outcome = "no_original"
                if module == "advapi32":
                    assert set_outcome == 0 and len(guest.captures) == 1
                    path, kind, digest = guest.captures[0]
                    assert path.endswith("\\" + NAME) and kind == "registry_value"
                    assert digest == hashlib.sha256(BINARY).hexdigest()
                else:
                    assert set_outcome == "no_original"
                assert guest.set(handle, name, 3, BINARY, module=module, suffix=suffix, reserved=1) == 50
                assert guest.set(handle, name, 7, BINARY, module=module, suffix=suffix, reserved=1) == 50
                assert guest.set(1, name, 3, BINARY, module=module, suffix=suffix) == 6
                assert guest.error == POISON
                recorded.append(dict(width=width, module=module, export="RegSetValueEx"+suffix,
                                     valid=set_outcome, invalid_handle=6, frozen_reserved=50))

                # A narrow producer leaves the raw text unterminated.
                guest = ValueGuest(width)
                handle = guest.add_key()
                assert guest.set(handle, guest.name(NAME, "A"), 1, "€x".encode("cp1252")) == 0
                name = guest.name(NAME, suffix)
                raw = "€x".encode("utf-16le" if suffix == "W" else "cp1252")
                data = guest.allocate(b"\xa5"*32)
                typ = guest.allocate(bytes(4))
                size = guest.allocate((1).to_bytes(4,"little"))
                export = prefix + "RegQueryValueEx" + suffix
                fn = guest.bridge._query_value
                assert fn(guest, export, None, [handle,name,0,typ,data,size]) == 234
                assert guest.mem_read(data,32) == b"\xa5"*32
                assert guest.read_integer(size,4) == len(raw) and guest.read_integer(typ,4) == 1
                guest.mem_write(size,(32).to_bytes(4,"little"))
                assert fn(guest, export, None, [handle,name,0,typ,data,size]) == 0
                assert guest.mem_read(data,32) == raw.ljust(32,b"\xa5")
                guest.mem_write(size,(32).to_bytes(4,"little"))
                try:
                    fn(guest, export, None, [handle,name,0,typ,1,size])
                except ValueError:
                    assert guest.read_integer(size,4) == len(raw)
                else:
                    raise AssertionError("Expected a denied write in the frozen callback")
                recorded.append(dict(width=width, module=module, export="RegQueryValueEx"+suffix,
                                     raw=raw.hex(), small_buffer=234, frozen_denied_size=len(raw)))

                export = prefix + "RegEnumValue" + suffix
                name_text = (NAME+"\0").encode("utf-16le" if suffix=="W" else "cp1252")
                position = guest.allocate(b"\xa5"*32)
                name_size = guest.allocate((len(NAME)).to_bytes(4,"little"))
                guest.mem_write(size,(32).to_bytes(4,"little"))
                enum = guest.bridge._enum_value
                args = [handle,0,position,name_size,0,typ,data,size]
                assert enum(guest, export, None, args) == 234
                assert guest.mem_read(position,32) == b"\xa5"*32
                guest.mem_write(name_size,(32).to_bytes(4,"little"))
                assert enum(guest, export, None, args) == 0
                assert guest.mem_read(position,32) == name_text.ljust(32,b"\xa5")
                assert guest.read_integer(name_size,4) == len(NAME)
                guest.mem_write(name_size,(32).to_bytes(4,"little"))
                guest.mem_write(size,(32).to_bytes(4,"little"))
                args[-2] = 1
                assert enum(guest, export, None, args) == 998
                assert guest.read_integer(name_size,4) == len(NAME)
                assert guest.read_integer(size,4) == len(raw)
                recorded.append(dict(width=width, module=module, export="RegEnumValue"+suffix,
                                     name_image=name_text.hex(), frozen_denied_name_units=len(NAME)))

                lexical = "%VALUE%\\path\0"
                assert guest.set(handle, guest.name(NAME, "A"), 2, lexical.encode("cp1252")) == 0
                codec = "utf-16le" if suffix=="W" else "cp1252"
                image = lexical.encode(codec)
                expanded = "XY\\path\0".encode(codec)
                export = prefix + "RegGetValue" + suffix
                get = guest.bridge._get_value
                path = guest.name(KEY, suffix)
                guest.mem_write(size,(32).to_bytes(4,"little"))
                guest.mem_write(data,b"\xa5"*32)
                assert get(guest,export,None,[HKCU,path,name,0,typ,data,size]) == 0
                assert guest.read_integer(typ,4) == 1
                assert guest.read_integer(size,4) == len(image)
                assert guest.mem_read(data,32) == expanded.ljust(32,b"\xa5")
                guest.mem_write(size,(32).to_bytes(4,"little"))
                assert get(guest,export,None,[handle,0,name,0x1000ffff,typ,data,size]) == 0
                assert guest.read_integer(typ,4) == 2 and guest.read_integer(size,4) == len(image)
                assert guest.mem_read(data,32) == image.ljust(32,b"\xa5")
                assert get(guest,export,None,[handle,0,name,2,typ,data,size]) == 50
                recorded.append(dict(width=width, module=module, export="RegGetValue"+suffix,
                                     expanded=expanded.hex(), required=len(image), unsupported=50))
    return recorded


if __name__ == "__main__":
    print(len(observations()))
