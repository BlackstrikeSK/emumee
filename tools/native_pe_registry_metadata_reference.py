"""Execute pinned registry metadata callbacks on a real reference key tree."""

from native_pe_registry_key_reference import HKCU, MODULES
from native_pe_registry_metadata_controls import FIRST, ROOT_KEY, SECOND, VALUE
from native_pe_registry_value_reference import ValueGuest

STAMP = 134377488000000000
POISON = 0x12345678


def observations():
    results = []
    for width in (4, 8):
        for module in MODULES:
            for suffix in ("A", "W"):
                guest = ValueGuest(width)
                guest.bridge.filetime_ticks = STAMP
                output = guest.allocate(bytes(width))
                assert guest.invoke(module,"RegCreateKey"+suffix,[HKCU,guest.name(ROOT_KEY,suffix),output])==0
                parent = guest.read_integer(output,width)
                for child in (FIRST+"\\Nested",SECOND):
                    assert guest.invoke(module,"RegCreateKey"+suffix,[parent,guest.name(child,suffix),output])==0
                assert guest.set(parent,guest.name(VALUE,"A"),1,"€x".encode("cp1252"))==0
                names = guest.allocate(b"\xa5"*32)
                length = guest.allocate(bytes(4))
                klass = guest.allocate(b"\xa5"*4)
                class_size = guest.allocate(bytes(4))
                filetime = guest.allocate(bytes(8))

                def integer(address,value):
                    guest.mem_write(address,value.to_bytes(4,"little"))

                def enumerate_key(index,capacity,class_capacity):
                    integer(length,capacity)
                    integer(class_size,class_capacity)
                    return guest.bridge._enum_key_ex(
                        guest,f"{module}.RegEnumKeyEx{suffix}",None,
                        [parent,index,names,length,0,klass,class_size,filetime])

                assert enumerate_key(0,2,8)==234
                assert enumerate_key(0,16,0)==234
                assert guest.mem_read(names,32)==b"\xa5"*32
                codec="utf-16le" if suffix=="W" else "cp1252"
                for index,value in enumerate((FIRST,SECOND)):
                    assert enumerate_key(index,16,8)==0
                    encoded=(value+"\0").encode(codec)
                    assert guest.mem_read(names,len(encoded))==encoded
                    assert guest.read_integer(length,4)==len(value)
                    assert guest.read_integer(class_size,4)==0
                    assert guest.read_integer(filetime,8)==STAMP
                assert enumerate_key(2,16,8)==259
                result=guest.bridge._enum_key_ex(
                    guest,f"{module}.RegEnumKeyEx{suffix}",None,
                    [parent,0,names,length,0,1,0,0])
                assert result==87
                results.append(dict(width=width,module=module,export="RegEnumKeyEx"+suffix,
                                    order=[FIRST,SECOND],time=STAMP,short_buffer=234,exhausted=259))

                outputs=guest.allocate(b"\xa5"*28)
                args=[parent,klass,class_size,0,*[outputs+i*4 for i in range(7)],filetime]
                info=guest.bridge._query_info_key
                integer(class_size,8)
                assert info(guest,f"{module}.RegQueryInfoKey{suffix}",None,args)==0
                values=[guest.read_integer(outputs+i*4,4) for i in range(7)]
                assert values==[2,len(SECOND),0,1,len(VALUE),4 if suffix=="W" else 2,0]
                assert guest.read_integer(filetime,8)==STAMP
                integer(class_size,0)
                assert info(guest,f"{module}.RegQueryInfoKey{suffix}",None,args)==234
                integer(class_size,8)
                args[4]=1
                assert info(guest,f"{module}.RegQueryInfoKey{suffix}",None,args)==998
                assert guest.read_integer(class_size,4)==0
                assert guest.error==POISON
                results.append(dict(width=width,module=module,export="RegQueryInfoKey"+suffix,
                                    outputs=values,time=STAMP,frozen_denied_class_size=0))
    return results


if __name__ == "__main__":
    print(len(observations()))
