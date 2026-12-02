"""Build PE controls for manifest-sensitive Win32 and native version APIs."""

from pathlib import Path
import struct

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "Cargo.toml").is_file())
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe, packed

WIN10 = "8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a"
WIN81 = "1f676c76-80e1-4239-95bb-83d0f6d0da78"
CPU = ROOT / "src/emumee/cpu.py"
MANIFEST = ROOT / "src/emumee/version_compat.py"
VERIFY = ROOT / "src/emumee/version_verify.py"
HELPERS = ("SetLastError", "GetLastError")
POISON = 0x12345678
APIS = {
    "kernel32": ("GetVersion", "GetVersionExA", "GetVersionExW", "VerifyVersionInfoA", "VerifyVersionInfoW"),
    "ntdll": ("RtlGetVersion", "RtlVerifyVersionInfo", "RtlGetNtVersionNumbers"),
}


def xml_for(profile):
    if profile == "unmanifested":
        return None
    ids = {
        "win81": (WIN81,),
        "win10": (WIN10,),
        "both": (WIN81, WIN10),
        "doctype": (WIN10,),
    }[profile]
    xml = '<assembly xmlns:v="urn:schemas-microsoft-com:compatibility.v1">' + "".join(
        f'<v:supportedOS Id="{{{identifier.upper()}}}"/>' for identifier in ids
    ) + "</assembly>"
    if profile == "doctype":
        return ("<!DOCTYPE assembly>" + xml).encode("utf-8")
    if profile == "both":
        return b"\xff\xfe" + xml.encode("utf-16le")
    return xml.encode("utf-8")


def resources(probe, profile):
    xml = xml_for(profile)
    if xml is None:
        return
    rva = 0x6000
    table = bytearray(0x68)
    for offset, pair in [(0, (24, 0x80000018)), (0x18, (1, 0x80000030)), (0x30, (0x409, 0x48))]:
        struct.pack_into("<H", table, offset + 14, 1)
        struct.pack_into("<II", table, offset + 16, *pair)
    struct.pack_into("<II", table, 0x48, rva + len(table), len(xml))
    probe.write(rva, table + xml)
    data_directory = 0x98 + (112 if probe.wide else 96)
    struct.pack_into("<II", probe.data, data_directory + 16, rva, len(table) + len(xml))


def version(case):
    if case["module"] == "ntdll" or case["profile"] in ("win10", "both"):
        return 10, 0, case["build"]
    if case["profile"] == "win81":
        return 6, 3, 9600
    return 6, 2, 9200


def cases():
    for width in (4, 8):
        for module, exports in APIS.items():
            for export in exports:
                for profile, build in [("unmanifested", 22631), ("win81", 26100),
                                       ("win10", 22631), ("both", 26100), ("doctype", 26100)]:
                    yield dict(width=width, module=module, export=export, profile=profile, build=build)


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    resources(probe, case["profile"])
    api = case["export"]
    nt = case["module"] == "ntdll"
    major, minor, build = version(case)
    observed = []

    def call(args, result, error=POISON, *, void=False):
        probe.call(0, [POISON])
        probe.call(len(HELPERS), args)
        observed.append((args, result, error))
        if void:
            sentinel = 0x12348000ABCDEF01 if probe.wide else 0xABCDEF01
            move = (b"\x48" if probe.wide else b"") + b"\xb8" + packed(sentinel, probe.width)
            probe.code[-6:-6] = move
            if probe.wide:
                displacement = struct.unpack("<i", probe.code[-4:])[0] - len(move)
                probe.code[-4:] = struct.pack("<i", displacement)
            probe.expect(sentinel, pointer=True)
        else:
            probe.expect(result)
        probe.call(1, [])
        probe.expect(error)

    if api == "GetVersion":
        call([], (build << 16) | (minor << 8) | major)
    elif api == "RtlGetNtVersionNumbers":
        a, b, c = (probe.base + rva for rva in (0x4000, 0x4004, 0x4008))
        probe.write(0x4000, b"\xa5" * 16)
        call([0, 0, c], None, void=True)
        read_dword(probe, a, 0xa5a5a5a5)
        read_dword(probe, b, 0xa5a5a5a5)
        read_dword(probe, c, 0xf0000000 | build)
        call([a, b, c], None, void=True)
        for address, expected in [(a, major), (b, minor), (c, 0xf0000000 | build), (c + 4, 0xa5a5a5a5)]:
            read_dword(probe, address, expected)
        # Native API and direct PEB reads must agree under both configured builds.
        segment = bytes.fromhex("65488b042560000000" if probe.wide else "64a130000000")
        for offset, expected in [(0x118 if probe.wide else 0xa4, 10),
                                 (0x120 if probe.wide else 0xac, build)]:
            probe.code += segment + b"\x8b\x80" + packed(offset, 4)
            probe.expect(expected)
    elif api in ("GetVersionExA", "GetVersionExW", "RtlGetVersion"):
        basic = 148 if api.endswith("A") else 276
        valid = 0 if nt else 1
        invalid, denied = (0xc000000d, 0xc0000005) if nt else (0, 0)
        invalid_error, denied_error = (POISON, POISON) if nt else (87, 998)
        for index, size in enumerate((basic, basic+8)):
            rva = 0x4000 + index * 0x140
            address = probe.base + rva
            probe.write(rva, packed(size, 4) + b"\xa5" * size)
            call([address], valid)
            values = (size, major, minor, build, 2, 0)
            for slot, expected in enumerate(values):
                read_dword(probe, address + slot*4, expected)
            if index:
                read_dword(probe, address + basic, 0)
                read_dword(probe, address + basic + 4, 0x10000)
            read_dword(probe, address + size, 0xa5a5a5a5)
        wrong = probe.base + 0x4300
        probe.write(0x4300, packed(100, 4) + b"\xa5"*4)
        call([wrong], invalid, invalid_error)
        read_dword(probe, wrong, 100)
        read_dword(probe, wrong + 4, 0xa5a5a5a5)
        call([0], invalid, invalid_error)
        call([1], denied, denied_error)
    else:
        assert api in ("VerifyVersionInfoA", "VerifyVersionInfoW", "RtlVerifyVersionInfo")
        basic = 148 if api.endswith("A") else 276
        size = basic + 8
        ok = 0 if nt else 1
        invalid, denied, mismatch = (0xc000000d, 0xc0000005, 0xc0000059) if nt else (0, 0, 0)
        invalid_error, denied_error, mismatch_error = (POISON,)*3 if nt else (87, 998, 1150)

        def check(rva, mask, condition, result, error=POISON):
            address = rva if rva < 2 else probe.base + rva
            args = [address, mask, condition]
            if not probe.wide:
                args = [address, mask, condition & 0xffffffff, condition >> 32]
            call(args, result, error)

        def request(rva, major, minor, build, suite=0, layout=size):
            data = bytearray(size)
            struct.pack_into("<IIIII", data, 0, layout, major, minor, build, 2)
            struct.pack_into("<HB", data, basic+4, suite, 1)
            probe.write(rva, data)

        # Bits 0/1 use independent conditions and 63 is the packer marker.
        exact = (1 << 63) | 1 | 1 << 3
        equals_then_lower = (1 << 63) | 4 | 1 << 3
        major_greater = (1 << 63) | 1 | 2 << 3
        request(0x4000, major, minor, build)
        request(0x4140, major - 1, minor + 1, build + 1)
        request(0x4280, major, minor, build, layout=basic)
        check(0x4000, 3, exact, ok)
        check(0x4000, 3, equals_then_lower, mismatch, mismatch_error)
        check(0x4000, 3, 1 << 3, invalid, invalid_error)
        check(0x4140, 3, major_greater, ok)
        check(0x4140, 7, major_greater | 1 << 6, mismatch, mismatch_error)
        check(0x4000, 0x40, 6 << 18, ok)
        check(0x4000, 0x40, 7 << 18, mismatch, mismatch_error)
        check(0x4000, 0x80, 1 << 21, ok)
        check(0x4280, 3, exact, invalid, invalid_error)
        check(0, 3, exact, invalid, invalid_error)
        check(1, 3, exact, denied, denied_error)
    return probe.finish(), observed

