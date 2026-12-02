"""Synthetic cdecl callers for the frozen CRT string spelling set."""
from pathlib import Path

from native_pe_semantic_ordinals import POISON
from native_pe_semantic_persona_administrator import read_dword
from native_pe_winstrings_guest import Probe

ROOT = next(path for path in Path(__file__).resolve().parents if (path/"Cargo.toml").is_file())
FAMILIES = {
    "length": ("strlen", "wcslen"),
    "compare": ("strcmp", "strncmp", "wcscmp"),
    "find_unit": ("strchr", "strrchr", "wcschr", "wcsrchr"),
    "copy": ("strcpy", "strncpy", "wcscpy", "wcsncpy"),
    "concat": ("strcat", "strncat", "wcscat"),
    "span": ("strcspn", "wcscspn", "wcsspn"),
    "find_string": ("strstr", "wcsstr"),
}
HELPERS = ("SetLastError", "GetLastError")
COUNTS = {name: 1 if family=="length" else 3 if name in ("strncmp","strncpy","wcsncpy","strncat") else 2
          for family,names in FAMILIES.items() for name in names}


def controls():
    cases = {}
    for width in (4,8):
        arch = "x64" if width==8 else "x86"
        for group,exports in FAMILIES.items():
            for export in exports:
                profiles=("values","denied","zero_count") if export in ("strncpy","wcsncpy") else ("values","denied")
                for profile in profiles:
                    case = dict(width=width,architecture=arch,module="msvcrt",export=export,group=group,
                                profile=profile,wide=export.startswith("w"),argc=COUNTS[export])
                    cases[f"{arch}-{export}-{profile}"]=case
    return cases


def program(case, template, *, memory_checks=None):
    probe = Probe(case,template,helpers=HELPERS)
    export,group,wide,argc = [case[field] for field in ("export","group","wide","argc")]
    unit = 2 if wide else 1
    pointer_return = group!="compare"
    terminator = bytes(unit)
    next_rva = 0x4000
    calls = []

    def encoded(value):
        if isinstance(value,bytes):
            assert not wide
            return value
        return value.encode("utf-16le",errors="surrogatepass") if wide else value.encode("cp1252")

    def store(data):
        nonlocal next_rva
        rva=next_rva
        probe.write(rva,data)
        next_rva += 0x80
        assert next_rva <= 0x6800
        return probe.base+rva

    def text(value):
        return store(encoded(value)+terminator)

    def chars(*values):
        return b"".join(value.to_bytes(unit,"little") for value in values)

    def readback(address, expected):
        if memory_checks is not None:
            memory_checks[len(calls)-1] = (address, expected)
        assert len(expected)%4==0
        for offset in range(0,len(expected),4):
            read_dword(probe,address+offset,int.from_bytes(expected[offset:offset+4],"little"))

    def target(arguments,expected):
        probe.call(0,[POISON])
        probe.call(len(HELPERS),arguments,cdecl=True)
        calls.append((arguments,expected))
        if expected is not None:
            probe.expect(expected,pointer=pointer_return)
            probe.call(1,[])
            probe.expect(POISON)

    def negative_args():
        if group=="length":
            return [1]
        if group=="find_unit":
            return [1,ord("x")]
        return [1,text("x")]+([1] if argc==3 else [])

    if case["profile"]=="zero_count":
        target([store(b"\xa5"*16),text("x"),0],None)
        return probe.finish(), calls
    if case["profile"]=="denied":
        target(negative_args(),None)
        return probe.finish(), calls

    if group=="length":
        for value,length in [("",0),("abc",3),("é",1),("a\0z",1)]:
            target([text(value)],length)
        if wide:
            target([text("A🙂Z")],4)
        else:
            target([text(b"\xc3\xa9")],2)
    elif group=="compare":
        a,b = text("az"),text("b")
        target([a,a]+([7] if argc==3 else []),0)
        target([a,b]+([7] if argc==3 else []),0xffffffff)
        target([b,a]+([7] if argc==3 else []),1)
        target([text("é"),text("z")]+([7] if argc==3 else []),ord("é")-ord("z"))
        if argc==3:
            target([text("prefixA"),text("prefixZ"),6],0)
            target([0,0,0],0)
    elif group=="find_unit":
        source = text("bézé")
        reverse = export in ("strrchr", "wcsrchr")
        target([source,ord("é")],source+(3 if reverse else 1)*unit)
        target([source,ord("z")],source+2*unit)
        target([source,0],source+4*unit)
        target([source,ord("n")],0)
        target([source,ord("é")+(1<<(unit*8))],source+(3 if reverse else 1)*unit)
    elif group=="copy":
        source = text("éZ")
        bounded = argc==3
        dst = store(b"\xa5"*16)
        target([dst,source]+([5] if bounded else []),dst)
        image=encoded("éZ")+terminator
        if bounded:
            image=image.ljust(5*unit,b"\0")
        readback(dst,image.ljust(16,b"\xa5"))
        if bounded:
            dst=store(b"\xa5"*16)
            target([dst,source,1],dst)
            readback(dst,encoded("é").ljust(16,b"\xa5"))
        if wide:
            dst=store(b"\xa5"*16)
            source=text("\ud800Z")
            target([dst,source]+([5] if bounded else []),dst)
            image=encoded("\ud800Z")+terminator
            if bounded:
                image=image.ljust(5*unit,b"\0")
            readback(dst,image.ljust(16,b"\xa5"))
    elif group=="concat":
        bounded=argc==3
        fragments=[("bc",2),("éZ",1),("",0)]
        if wide:
            fragments.append(("\ud800Z",2))
        for source,n in fragments:
            dst=store((encoded("A")+terminator).ljust(16,b"\xa5"))
            target([dst,text(source)]+([n] if bounded else []),dst)
            fragment=source[:n] if bounded else source
            image=encoded("A"+fragment)+terminator
            readback(dst,image.ljust(16,b"\xa5"))
    elif group=="span":
        inside=export=="wcsspn"
        target([text("ééab"),text("é")],2 if inside else 0)
        target([text("abba"),text("ab")],4 if inside else 0)
        target([text("abba"),text("b")],0 if inside else 1)
        target([text("abba"),text("")],0 if inside else 4)
        target([text(""),text("ab")],0)
        if wide:
            target([text("🙂a"),text("a")],0 if inside else 2)
    else:
        assert group=="find_string"
        dst=text("éababc")
        target([dst,text("abc")],dst+3*unit)
        target([dst,text("")],dst)
        target([dst,text("az")],0)
        expected="🙂" if wide else b"\xc3\xa9"
        source=store(encoded(expected)+encoded("abc")+terminator)
        target([source,text("abc")],source+len(encoded(expected)))
    return probe.finish(),calls
