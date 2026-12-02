"""Execute the effective CRT registrations and string helpers on bounded memory."""

import ast
from functools import cache
import hashlib
import json
from types import MethodType

from native_pe_crt_string_controls import ROOT, controls, program
from native_pe_semantic_oleaut32 import READER, READER_SHA256
from native_pe_semantic_winstrings import templates

INVENTORY = ROOT / "rust/api-parity/legacy-inventory.json"
CRT = ".venv/Lib/site-packages/speakeasy/winenv/api/usermode/msvcrt.py"
EXTENSION = "src/emumee/crt.py"
HOOKS = {
    "strchr": "_find_character", "strrchr": "_find_character",
    "wcschr": "_find_character", "wcsrchr": "_find_character",
    "strcspn": "_strcspn", "wcscspn": "_wcscspn", "wcsspn": "_wcsspn",
}


def functions(path, raw, names, constants=None):
    nodes=[node for node in ast.walk(ast.parse(raw)) if isinstance(node,ast.FunctionDef) and node.name in names]
    assert len(nodes)==len(names)
    for node in nodes:
        node.decorator_list.clear()
        for argument in node.args.args:
            argument.annotation=None
    env={} if constants is None else dict(constants)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),path,"exec"),env)
    return {name:env[name] for name in names}


@cache
def callbacks():
    inventory=json.loads(INVENTORY.read_bytes())
    raw=(ROOT/CRT).read_bytes()
    assert hashlib.sha256(raw).hexdigest()==inventory["sources"][CRT]
    names={case["export"] for case in controls().values() if case["export"] not in HOOKS}
    baseline=functions(CRT,raw,names)
    raw=(ROOT/EXTENSION).read_bytes()
    assert hashlib.sha256(raw).hexdigest()==inventory["sources"][EXTENSION]
    constants={}
    for node in ast.parse(raw).body:
        if isinstance(node,ast.Assign):
            target=node.targets[0]
            if isinstance(target,ast.Name) and target.id in ("_MAX_FORMAT_CHARS","_MAX_OUTPUT_CHARS"):
                constants[target.id]=ast.literal_eval(node.value)
    assert len(constants)==2
    extension=functions(EXTENSION,raw,set(HOOKS.values())|{"_string","_read"},constants)
    raw=(ROOT/READER).read_bytes()
    assert hashlib.sha256(raw).hexdigest()==READER_SHA256
    reader=functions(READER,raw,{"read_mem_string","write_mem_string"})
    return baseline,extension,reader


class Guest:
    def __init__(self, case, image):
        self.base=0x140000000 if case["width"]==8 else 0x400000
        self.memory=bytearray(image)
        self.read_guard=None
        self.unsupported=[]
        self.baseline,self.extension,reader=callbacks()
        for name,method in {**self.extension,**reader}.items():
            setattr(self,name,MethodType(method,self))

    def _slice(self,address,size):
        rva=address-self.base
        if not 0x2000<=rva or rva+size>0x7000:
            raise MemoryError("outside bounded sample memory")
        offset=rva-0xe00
        return slice(offset,offset+size)

    def mem_read(self,address,size):
        return bytes(self.memory[self._slice(address,size)])

    def mem_write(self,address,data):
        self.memory[self._slice(address,len(data))]=data

    def read_string(self,address,max_chars=0):
        return self.read_mem_string(address,1,max_chars)

    def read_wide_string(self,address,max_chars=0):
        return self.read_mem_string(address,2,max_chars)

    def write_string(self,value,address):
        self.write_mem_string(value,address,1)

    def write_wide_string(self,value,address):
        self.write_mem_string(value,address,2)

    def invoke(self,export,args):
        self.unsupported.clear()
        if export in HOOKS:
            return self.extension[HOOKS[export]](self,self,"msvcrt."+export,None,list(args))
        return self.baseline[export](self,self,list(args))


def observations(qualification_root):
    headers=templates(qualification_root)
    records=[]
    for name,case in controls().items():
        checks={}
        image,calls=program(case,headers[case["width"]],memory_checks=checks)
        guest=Guest(case,image)
        vectors=[]
        for index,(args,expected) in enumerate(calls):
            try:
                result=guest.invoke(case["export"],args)
            except MemoryError:
                result=None
            else:
                if case["group"]=="compare":
                    result &= 0xffffffff
            record=dict(result=result,rust_expected=expected,diagnostics=list(guest.unsupported))
            if index in checks:
                address,data=checks[index]
                record.update(memory=guest.mem_read(address,len(data)).hex(), rust_expected_memory=data.hex())
            vectors.append(record)
        records.append(dict(case=name,export=case["export"],architecture=case["architecture"],vectors=vectors))
    return records
