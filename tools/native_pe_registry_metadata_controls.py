"""Synthetic callers for subkey enumeration and key metadata."""

import struct

from native_pe_registry_key_reference import HKCU, MODULES
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import dynamic_call, read_dword
from native_pe_winstrings_guest import Probe, packed

HELPERS = ("SetLastError", "GetLastError", "LoadLibraryA", "GetProcAddress",
           "CreateFileA", "WriteFile", "CloseHandle")
TARGET = len(HELPERS)
ROOT_KEY = "Software\\EmumeeRegistryMetadata"
FIRST = "Zeta"
SECOND = "CaféLong"
VALUE = "Nominal"
OUT = r"C:\Users\Alex\Downloads\registry-metadata-filetime.bin"
EFFECTS = dict(RegEnumKeyEx="virtual_registry_key_enum", RegQueryInfoKey="virtual_registry_key_info")


def controls():
    result = {}
    for width in (4, 8):
        arch = "x64" if width == 8 else "x86"
        for module in MODULES:
            for stem in EFFECTS:
                for suffix in ("A", "W"):
                    export = stem + suffix
                    for profile in ("normal", "optional"):
                        name = "-".join((arch, module, export, profile))
                        result[name] = dict(architecture=arch, width=width, module=module, stem=stem,
                                            export=export, profile=profile)
    return result


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    wide = case["export"].endswith("W")
    extended = case["profile"]=="optional"
    base = probe.base
    expected = []
    hkcu = 0xffffffff80000001 if probe.wide else HKCU
    library = base + 0x3400
    parent = base + 0x3500
    child = base + 0x3510
    filetime = base + 0x4800
    handle = base + 0x4810
    written = base + 0x4820

    def blob(value):
        return probe.blob(value.encode("cp1252") + b"\0")

    def cell(rva, raw):
        probe.write(rva, raw)
        return base+rva

    def bytes_at(address, raw):
        assert len(raw) % 4 == 0
        for offset in range(0,len(raw),4):
            read_dword(probe,address+offset,int.from_bytes(raw[offset:offset+4],"little"))

    def target(args,status):
        probe.call(0,[POISON])
        probe.call(TARGET,args)
        expected.append(status)
        probe.expect(status)
        probe.call(1,[])
        probe.expect(POISON)

    probe.call(2,[blob("advapi32.dll")])
    probe.save(library)
    slots = {}

    def setup(export, args, status):
        if export not in slots:
            at = base+0x3410+len(slots)*16
            slots[export] = at
            probe.call(3,[(library,),blob(export)])
            probe.save(at)
        dynamic_call(probe,slots[export],args)
        probe.expect(status)

    parent_path = blob(ROOT_KEY)
    setup("RegCreateKeyA",[hkcu,parent_path,parent],0)
    setup("RegCreateKeyA",[(parent,),blob(FIRST+"\\Nested"),child],0)
    setup("RegCreateKeyA",[(parent,),blob(SECOND),child],0)
    if case["stem"] == "RegEnumKeyEx":
        if extended:
            # Timestamp retrieval needs enumeration access only.
            setup("RegOpenKeyExA",[hkcu,parent_path,0,8,parent],0)
        for index, capacity, class_capacity, status in [
            (0,2,8,234),(0,16,0,234),(0,16,8,0),(1,16,8,0),(2,16,8,259)
        ]:
            rva = 0x4000+len(expected)*0x80
            name = cell(rva,b"\xa5"*24)
            name_size = cell(rva+0x20,packed(capacity,4))
            class_out = cell(rva+0x30,b"\xa5"*4)
            class_size = cell(rva+0x40,packed(class_capacity,4))
            timestamp = filetime if status==0 and index==1 else 0
            target([(parent,),index,name,name_size,0,class_out,class_size,timestamp],status)
            if status==0:
                value = (FIRST if index==0 else SECOND)+"\0"
                raw = value.encode("utf-16le" if wide else "cp1252")
                bytes_at(name,raw.ljust(24,b"\xa5"))
                read_dword(probe,name_size,len(value)-1)
                read_dword(probe,class_size,0)
                bytes_at(class_out,(b"\0\0" if wide else b"\0").ljust(4,b"\xa5"))
            else:
                bytes_at(name,b"\xa5"*24)
                read_dword(probe,name_size,capacity)
        name = cell(0x4500,b"\xa5"*24)
        length = cell(0x4520,packed(16,4))
        target([(parent,),0,name,length,0,1,length,0],998)
        read_dword(probe,length,16)
        bytes_at(name,b"\xa5"*24)
        target([(parent,),0,0,length,0,0,0,0],87)
        target([1,0,name,length,0,0,0,0],6)
    else:
        assert case["stem"]=="RegQueryInfoKey"
        raw = cell(0x4700,"€x".encode("cp1252"))
        setup("RegSetValueExA",[(parent,),blob(VALUE),0,1,raw,2],0)
        size = cell(0x4300,packed(8,4))
        class_out = cell(0x4310,b"\xa5"*4)
        numbers = cell(0x4320,b"\xa5"*28)
        target([(parent,),class_out,size,0,
                *[numbers+4*i for i in range(6)],numbers+24 if extended else 0,filetime],0)
        expected_numbers = [2,len(SECOND),0,1,len(VALUE),4 if wide else 2,0 if extended else 0xa5a5a5a5]
        bytes_at(numbers,struct.pack("<7I",*expected_numbers))
        read_dword(probe,size,0)
        bytes_at(class_out,(b"\0\0" if wide else b"\0").ljust(4,b"\xa5"))
        size = cell(0x4340,packed(0,4))
        class_out = cell(0x4350,b"\xa5"*4)
        target([(parent,),class_out,size,0,0,0,0,0,0,0,0,0],234)
        read_dword(probe,size,0)
        bytes_at(class_out,b"\xa5"*4)
        size = cell(0x4360,packed(8,4))
        class_out = cell(0x4370,b"\xa5"*4)
        target([(parent,),class_out,size,0,1,0,0,0,0,0,0,0],998)
        read_dword(probe,size,8)
        bytes_at(class_out,b"\xa5"*4)
        target([(parent,),class_out,0,0,0,0,0,0,0,0,0,0],87)
        target([1,0,0,0,0,0,0,0,0,0,0,0],6)

    path = blob(OUT)
    probe.call(4,[path,0x40000000,0,0,2,0x80,0])
    probe.save(handle)
    probe.call(5,[(handle,),filetime,8,written,0])
    probe.expect(1)
    read_dword(probe,written,8)
    probe.call(6,[(handle,)])
    probe.expect(1)
    return probe.finish(), expected
