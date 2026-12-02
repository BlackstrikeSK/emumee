"""Guest controls for the Win32 registry value APIs."""


from native_pe_registry_key_reference import HKCU, MODULES, ROOT
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import dynamic_call, read_dword
from native_pe_winstrings_guest import Probe, packed

HELPERS = ("SetLastError", "GetLastError", "LoadLibraryA", "GetProcAddress", "SetEnvironmentVariableA")
TARGET = len(HELPERS)
KEY = "Software\\EmumeeRegistryValues"
NAME = "Café"
BINARY = b"\xca\xfe\x03\x80"
STEMS = ("RegSetValueEx", "RegQueryValueEx", "RegGetValue", "RegEnumValue")
EFFECTS = dict(zip(STEMS, ("virtual_registry_write", "virtual_registry_query",
                          "virtual_registry_query", "virtual_registry_value_enum")))


def profiles():
    for width in (4, 8):
        for module in MODULES:
            for stem in STEMS:
                for suffix in ("A", "W"):
                    yield dict(width=width, module=module, stem=stem, export=stem+suffix, variant="values")
                    if stem in ("RegSetValueEx", "RegGetValue"):
                        yield dict(width=width, module=module, stem=stem, export=stem+suffix, variant="unsupported")


def name(case):
    arch = "x64" if case["width"] == 8 else "x86"
    return "-".join((arch, case["module"], case["export"], case["variant"]))


def program(case, header):
    p = Probe(case, header, helpers=HELPERS)
    wide = case["export"].endswith("W")
    stem = case["stem"]
    expected = []
    base = p.base
    library = base + 0x3500
    handle = base + 0x3600
    value_name = p.blob((NAME+"\0").encode("utf-16le" if wide else "cp1252"))
    path = p.blob((KEY+"\0").encode("utf-16le" if wide else "cp1252"))
    root_key = 0xffffffff80000001 if p.wide else HKCU

    def ansi(data):
        return p.blob(data.encode("cp1252") + b"\0")

    def cell(rva, data):
        p.write(rva, data)
        return base + rva

    def checks(address, raw):
        assert len(raw) % 4 == 0
        for offset in range(0, len(raw), 4):
            read_dword(p, address+offset, int.from_bytes(raw[offset:offset+4], "little"))

    def target(args, result):
        p.call(0, [POISON])
        p.call(TARGET, args)
        expected.append(result)
        if result is not None:
            p.expect(result)
            p.call(1, [])
            p.expect(POISON)

    if case["variant"] == "unsupported":
        if stem == "RegSetValueEx":
            target([root_key, value_name, 0, 0xffffffff, base+0x3600, 0], None)
        else:
            target([root_key, path, value_name, 2, 0, 0, 0], None)
        return p.finish(), expected

    p.call(2, [ansi("advapi32.dll")])
    p.save(library)
    slots = {}

    def support(export, args, result):
        if export not in slots:
            assert export != case["export"] or case["module"] != "advapi32"
            address = base + 0x3510 + len(slots)*16
            slots[export] = address
            p.call(3, [(library,), ansi(export)])
            p.save(address)
        dynamic_call(p, slots[export], args)
        p.expect(result)

    support("RegCreateKeyA", [root_key, ansi(KEY), handle], 0)
    if stem == "RegSetValueEx":
        data = cell(0x4000, BINARY)
        output = cell(0x4100, b"\xa5"*8)
        size = cell(0x4200, packed(8,4))
        typ = cell(0x4210, b"\xa5"*4)
        target([1, value_name, 0, 3, data, 4], 6)
        target([(handle,), value_name, 1, 3, data, 4], 87)
        target([(handle,), value_name, 0, 3, 0, 4], 87)
        target([(handle,), value_name, 0, 3, data, 4], 0)
        support("RegQueryValueExA", [(handle,), ansi(NAME.lower()), 0, typ, output, size], 0)
        checks(output, BINARY + b"\xa5"*4)
        read_dword(p, size, 4)
        read_dword(p, typ, 3)
        support("RegCloseKey", [(handle,)], 0)
        target([(handle,), value_name, 0, 3, data, 4], 6)
        return p.finish(), expected

    # Use the independent narrow producer for all readers, including W bindings.
    narrow_name = ansi(NAME)
    if stem == "RegGetValue":
        value = b"%VALUE%\\path\0"
        value_type = 2
        p.call(4, [ansi("Value"), ansi("XY")])
        p.expect(1)
    else:
        value = "€x".encode("cp1252")
        value_type = 1
    data = cell(0x4000, value)
    support("RegSetValueExA", [(handle,), narrow_name, 0, value_type, data, len(value)], 0)
    if stem in ("RegQueryValueEx", "RegGetValue"):
        def query(parent, selected, result, *, dest=0, size=0, typ=0, flags=0, subkey=0):
            if stem == "RegQueryValueEx":
                target([parent, selected, flags, typ, dest, size], result)
            else:
                target([parent, subkey, selected, flags, typ, dest, size], result)

        unit = 2 if wide else 1
        raw = value.decode("cp1252").encode("utf-16le") if wide else value
        result_data = (("XY\\path\0").encode("utf-16le" if wide else "cp1252")
                       if stem == "RegGetValue" else raw)
        needed = max(len(raw), len(result_data))
        query(1, value_name, 6)
        query((handle,), ansi("Missing") if not wide else p.blob("Missing\0".encode("utf-16le")), 2)
        query((handle,), value_name, 87, dest=base+0x4300)
        size = cell(0x4210, b"\xa5"*4)
        typ = cell(0x4220, b"\xa5"*4)
        if stem == "RegGetValue":
            query(root_key, value_name, 0, size=size, typ=typ, subkey=path)
        else:
            query((handle,), value_name, 0, size=size, typ=typ)
        read_dword(p, size, needed)
        read_dword(p, typ, 1)
        size = cell(0x4230, packed(unit,4))
        small = cell(0x4300, b"\xa5"*8)
        query((handle,), value_name, 234, dest=small, size=size)
        read_dword(p, size, needed)
        checks(small, b"\xa5"*8)
        size = cell(0x4240, packed(32,4))
        success = cell(0x4400, b"\xa5"*32)
        query((handle,), value_name, 0, dest=success, size=size)
        checks(success, result_data.ljust(32, b"\xa5"))
        read_dword(p, size, needed)
        size = cell(0x4250, packed(32,4))
        type_denied = cell(0x4260, b"\xa5"*4)
        query((handle,), value_name, 998, dest=1, size=size, typ=type_denied)
        read_dword(p, size, 32)
        read_dword(p, type_denied, 0xa5a5a5a5)
        if stem == "RegGetValue":
            size = cell(0x4270, packed(32,4))
            typ = cell(0x4280, b"\xa5"*4)
            kept = cell(0x4500, b"\xa5"*32)
            query((handle,), value_name, 0, dest=kept, size=size, typ=typ, flags=0x1000ffff)
            read_dword(p, size, len(raw))
            read_dword(p, typ, 2)
            checks(kept, raw.ljust(32, b"\xa5"))
    else:
        assert stem == "RegEnumValue"
        raw = value.decode("cp1252").encode("utf-16le") if wide else value
        name_bytes = (NAME + "\0").encode("utf-16le" if wide else "cp1252")
        for index, (capacity, data_capacity, result) in enumerate(
            [(len(NAME), 32, 234), (16, 1, 234), (16, 32, 0), (16, 32, 998)]
        ):
            area = 0x4300 + 0x80*index
            name_out = cell(area, b"\xa5"*32)
            data_out = cell(area+0x20, b"\xa5"*32)
            name_size = cell(area+0x40, packed(capacity,4))
            data_size = cell(area+0x44, packed(data_capacity,4))
            typ = cell(area+0x48, b"\xa5"*4)
            target([(handle,), 0, name_out, name_size, 0, typ,
                    1 if result==998 else data_out, data_size], result)
            read_dword(p, name_size, capacity if index in (0, 3) else len(NAME))
            read_dword(p, data_size, data_capacity if index==3 else len(raw))
            read_dword(p, typ, 0xa5a5a5a5 if index==3 else 1)
            checks(name_out, (name_bytes if index in (1, 2) else b"").ljust(32,b"\xa5"))
            checks(data_out, (raw if result==0 else b"").ljust(32,b"\xa5"))
        target([(handle,), 1, name_out, name_size, 0, typ, 0, 0], 259)
        target([(handle,), 0, 0, name_size, 0, typ, 0, 0], 87)
        target([1, 0, name_out, name_size, 0, typ, 0, 0], 6)
    return p.finish(), expected
