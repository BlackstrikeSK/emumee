"""Measure every planned NLS call on the installed Windows and pin the results in native_pe_nls_scripts.py.

Each call runs through ctypes against the x64 kernel32 with the guest's own layout: the same input bytes,
an output region of the same size prefilled with 'Q', and a poisoned last error. The guests' native twins
then check the same values against both the x86 and the x64 libraries.
"""
import ctypes
import json
import subprocess
from ctypes import c_int, c_uint, c_void_p
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
# Next to the scripts module in tools/, or in a batch folder two levels below the repository.
sys.path[:0] = [str(HERE), str(HERE.parents[1] / 'tools')]

import native_pe_nls_scripts as scripts  # noqa: E402
from native_pe_nls_scripts import EXPORTS, InPlace, Out, Src, key, plan, region_size  # noqa: E402

POISON = 0x12345678
kernel = ctypes.WinDLL('kernel32', use_last_error=True)
SIGNATURES = {
    'MultiByteToWideChar': (c_uint, c_uint, c_void_p, c_int, c_void_p, c_int),
    'LCMapStringA': (c_uint, c_uint, c_void_p, c_int, c_void_p, c_int),
    'LCMapStringW': (c_uint, c_uint, c_void_p, c_int, c_void_p, c_int),
    'LCMapStringEx': (c_void_p, c_uint, c_void_p, c_int, c_void_p, c_int, c_void_p, c_void_p, c_void_p),
    'GetStringTypeA': (c_uint, c_uint, c_void_p, c_int, c_void_p),
}
for name, types in SIGNATURES.items():
    function = getattr(kernel, name)
    function.argtypes, function.restype = types, c_int


def signed(value):
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >> 31 else value


def measure(call):
    export, keep, arguments, region = call[0], [], [], None
    for value, kind in zip(call[1:], SIGNATURES[export]):
        if isinstance(value, Src):
            buffer = ctypes.create_string_buffer(value.raw, len(value.raw) or 1)
            keep.append(buffer)
            arguments.append(ctypes.addressof(buffer))
        elif isinstance(value, (Out, InPlace)):
            raw = value.raw if isinstance(value, InPlace) else b''
            size = region_size(value.size)
            region = ctypes.create_string_buffer(raw + b'Q' * (size - len(raw)), size)
            arguments.append(ctypes.addressof(region))
        elif value == 'same':
            arguments.append(ctypes.addressof(region))
        elif value is None:
            arguments.append(None)
        elif kind is c_int:
            arguments.append(signed(value))
        else:
            arguments.append(value & 0xFFFFFFFF if kind is c_uint else value)
    ctypes.set_last_error(POISON)
    result = getattr(kernel, export)(*arguments)
    error = ctypes.get_last_error()
    return result & 0xFFFFFFFF, error, None if region is None else region.raw.hex()


def one(export, part):
    """One guest's calls, in order, in this process (some results depend on what ran before)."""
    return {key(export, part, index): measure(call) for index, call in enumerate(plan(export, part))}


def main():
    if sys.argv[1:2] == ['--one']:
        print(json.dumps(one(sys.argv[2], int(sys.argv[3]))))
        return
    expected = {}
    for export, spec in EXPORTS.items():
        for part in range(1, spec['parts'] + 1):
            # A fresh process per guest, as each guest is its own process.
            output = subprocess.run([sys.executable, '-I', __file__, '--one', export, str(part)], check=True,
                                    capture_output=True, text=True).stdout
            expected.update({name: tuple(value) for name, value in json.loads(output).items()})
    lines = ['EXPECTED = {'] + [f'    {name!r}: {value!r},' for name, value in expected.items()] + ['}']
    path = Path(scripts.__file__)
    text = path.read_text(encoding='utf-8')
    start = text.index('# BEGIN EXPECTED\n') + len('# BEGIN EXPECTED\n')
    end = text.index('# END EXPECTED')
    path.write_text(text[:start] + '\n'.join(lines) + '\n' + text[end:], encoding='utf-8', newline='\n')
    for name, (result, error, image) in expected.items():
        short = image if image is None or len(image) <= 48 else image[:48] + '...'
        print(name, result, error, short)


if __name__ == '__main__':
    main()
