"""Self-checking module-loader guests: GetModuleHandle*, GetProcAddress, LoadLibrary*, FreeLibrary,
GetModuleFileName* and SetDllDirectory*, one script per export spelling and architecture.

Every expected value is what the installed Windows returns; the guests' native twins exit 1 on it. Paths
differ between machines, so file-name checks use lengths and terminators, not text.
"""
from native_pe_probe_scripts import NONZERO, ZERO, Buffer, ProbeScript, Rel, Slot
from native_pe_script_guest import POISON

LOADER = 'api-ms-win-core-libraryloader-l1-2-0'
EXPORTS = {
    'GetModuleHandleA': dict(argc=1, returns='pointer'),
    'GetModuleHandleW': dict(argc=1, returns='pointer'),
    'GetModuleHandleExA': dict(argc=3),
    'GetModuleHandleExW': dict(argc=3),
    'GetProcAddress': dict(argc=2, returns='pointer', modules=('kernel32', LOADER)),
    'LoadLibraryA': dict(argc=1, returns='pointer', modules=('kernel32', LOADER)),
    'LoadLibraryW': dict(argc=1, returns='pointer', modules=('kernel32', LOADER)),
    'LoadLibraryExA': dict(argc=3, returns='pointer', modules=('kernel32', LOADER)),
    'LoadLibraryExW': dict(argc=3, returns='pointer', modules=('kernel32', LOADER)),
    'FreeLibrary': dict(argc=1, modules=('kernel32', LOADER)),
    'GetModuleFileNameA': dict(argc=3),
    'GetModuleFileNameW': dict(argc=3),
    'SetDllDirectoryA': dict(argc=1),
    'SetDllDirectoryW': dict(argc=1),
}
POINTER_RESULTS = {name for name, spec in EXPORTS.items() if spec.get('returns') == 'pointer'}
IMPORTS = ('GetModuleHandleA', *EXPORTS)
MOD_NOT_FOUND, PROC_NOT_FOUND, INVALID_ORDINAL, INVALID_PARAMETER, INSUFFICIENT_BUFFER = 126, 127, 182, 87, 122
FROM_ADDRESS, UNCHANGED_REFCOUNT, PIN = 4, 2, 1
UNMAPPED = 0x10000
# "C:\Windows\System32\kernel32.dll" in any letter case; WoW64 reports System32 to x86 guests too.
KERNEL32_PATH = 32


def build(case, header):
    s = ProbeScript(case, header, IMPORTS)
    export, width = case['export'], case['width']
    image = s.guest.base
    wide = export.endswith('W')

    def call(api, arguments, **checks):
        s.call(api, arguments, pointer=api in POINTER_RESULTS, **checks)

    def text(value, as_wide=None):
        return s.string(value, wide if as_wide is None else as_wide)

    # Slot 0: kernel32's module handle.
    call('GetModuleHandleA', [text('kernel32.dll', False)], result=NONZERO, error=POISON, save=0)

    if export in ('GetModuleHandleA', 'GetModuleHandleW'):
        call(export, [0], result=image, error=POISON)
        call(export, [text('kernel32.dll')], result=Rel(0), error=POISON)
        call(export, [text('KERNEL32')], result=Rel(0), error=POISON)
        call(export, [text('kernel32.')], result=ZERO, error=MOD_NOT_FOUND)
        call(export, [text('nosuchmodule.dll')], result=ZERO, error=MOD_NOT_FOUND)
        call(export, [text('')], result=ZERO, error=MOD_NOT_FOUND)
    elif export in ('GetModuleHandleExA', 'GetModuleHandleExW'):
        s.fill(0, b'\0' * 8)
        call(export, [0, text('kernel32.dll'), Buffer(0)], result=1, error=POISON)
        s.pointer_field(0, 0, Rel(0))
        s.fill(1, b'\x01' + b'\0' * 7)
        call(export, [0, text('nosuch.dll'), Buffer(1)], result=ZERO, error=MOD_NOT_FOUND)
        s.pointer_field(1, 0, 0)
        call(export, [0, 0, Buffer(2)], result=1, error=POISON)
        s.pointer_field(2, 0, image)
        call(export, [FROM_ADDRESS | UNCHANGED_REFCOUNT, image + 0x1000, Buffer(3)], result=1, error=POISON)
        s.pointer_field(3, 0, image)
        s.fill(4, b'\x01' + b'\0' * 7)
        call(export, [FROM_ADDRESS, 0x10, Buffer(4)], result=ZERO, error=MOD_NOT_FOUND)
        s.pointer_field(4, 0, 0)
        call(export, [0, text('kernel32.dll'), 0], result=ZERO, error=INVALID_PARAMETER)
        call(export, [PIN | UNCHANGED_REFCOUNT, text('kernel32.dll'), Buffer(5)], result=ZERO,
             error=INVALID_PARAMETER)
        call(export, [0x100, text('kernel32.dll'), Buffer(5)], result=ZERO, error=INVALID_PARAMETER)
    elif export == 'GetProcAddress':
        call('GetProcAddress', [Slot(0), text('GetProcAddress', False)], result=NONZERO, error=POISON, save=1)
        # Unknown kernel32 names and ordinals stay out: the contained loader stops on export names whose
        # absence from the installed kernel32 it cannot establish, instead of answering ERROR_PROC_NOT_FOUND.
        call('GetProcAddress', [0, text('GetProcAddress', False)], result=ZERO, error=PROC_NOT_FOUND)
        call('GetProcAddress', [UNMAPPED, text('GetProcAddress', False)], result=ZERO, error=MOD_NOT_FOUND)
        call('GetProcAddress', [Slot(0), text('GetProcAddress', False)], result=Rel(1), error=POISON)
    elif export in ('LoadLibraryA', 'LoadLibraryW'):
        call(export, [text('kernel32.dll')], result=Rel(0), error=POISON)
        call(export, [text('KERNEL32')], result=Rel(0), error=POISON)
        call(export, [text('nosuchmodule.dll')], result=ZERO, error=MOD_NOT_FOUND)
        call(export, [text('')], result=ZERO, error=INVALID_PARAMETER)
        call(export, [0], result=ZERO, error=INVALID_PARAMETER)
    elif export in ('LoadLibraryExA', 'LoadLibraryExW'):
        call(export, [text('kernel32.dll'), 0, 0], result=Rel(0), error=POISON)
        call(export, [text('kernel32.dll'), 1, 0], result=ZERO, error=INVALID_PARAMETER)
        call(export, [text('nosuchmodule.dll'), 0, 0], result=ZERO, error=MOD_NOT_FOUND)
        call(export, [0, 0, 0], result=ZERO, error=INVALID_PARAMETER)
    elif export == 'FreeLibrary':
        call('LoadLibraryA', [text('kernel32.dll', False)], result=Rel(0), error=POISON)
        call('FreeLibrary', [Slot(0)], result=1, error=POISON)
        call('GetModuleHandleA', [text('kernel32.dll', False)], result=Rel(0), error=POISON)
        call('FreeLibrary', [0], result=ZERO, error=MOD_NOT_FOUND)
        call('FreeLibrary', [UNMAPPED], result=ZERO, error=MOD_NOT_FOUND)
        call('FreeLibrary', [image], result=1, error=POISON)
        call('GetModuleHandleA', [0], result=image, error=POISON)
    elif export in ('GetModuleFileNameA', 'GetModuleFileNameW'):
        unit = 2 if wide else 1
        s.fill(0, b'\xee' * 0x40)
        s.fill(1, b'\xee' * 0x40)
        call(export, [Slot(0), Buffer(0), 64], result=KERNEL32_PATH, error=0)
        # The terminator follows the 32 characters; the rest of the buffer is untouched.
        if wide:
            s.field(1, 0, 0xEEEE0000)
        else:
            s.field(0, KERNEL32_PATH, 0xEEEEEE00)
        s.fill(2, b'\xee' * 0x40)
        call(export, [Slot(0), Buffer(2), 5], result=5, error=INSUFFICIENT_BUFFER)
        s.field(2, 4 * unit, 0xEEEE0000 if wide else 0xEEEEEE00)
        call(export, [Slot(0), Buffer(3), 0], result=ZERO, error=INSUFFICIENT_BUFFER)
        call(export, [UNMAPPED, Buffer(3), 64], result=ZERO, error=MOD_NOT_FOUND)
        call(export, [0, Buffer(4), 1], result=1, error=INSUFFICIENT_BUFFER)
    elif export in ('SetDllDirectoryA', 'SetDllDirectoryW'):
        call(export, [text('')], result=1, error=POISON)
        call(export, [0], result=1, error=POISON)
        call(export, [text('C:\\nosuchdir')], result=1, error=POISON)
        call(export, [0], result=1, error=POISON)
    else:
        raise AssertionError(export)
    return s
