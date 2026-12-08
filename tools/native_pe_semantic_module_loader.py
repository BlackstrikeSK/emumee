"""Qualify the kernel32 and API-set module-loader exports on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_module_scripts as scripts

HANDLE = ('Return the process image for NULL and loaded modules by case-insensitive name, and fail unknown, '
          'empty and trailing-dot names with ERROR_MOD_NOT_FOUND.')
LOAD = ('Return the loaded module for case-insensitive names without touching the last error, fail unknown modules '
        'with ERROR_MOD_NOT_FOUND and null or empty names with ERROR_INVALID_PARAMETER.')
LOAD_EX = LOAD[:-1] + ', and reject a nonzero reserved file handle with ERROR_INVALID_PARAMETER.'
FILE_NAME = ('Copy the module path and set NO_ERROR, truncate to the buffer with ERROR_INSUFFICIENT_BUFFER, and '
             'fail unknown modules with ERROR_MOD_NOT_FOUND.')
HANDLE_EX = ('Store the module handle by name, NULL or GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, store NULL with '
             'ERROR_MOD_NOT_FOUND for unknown modules and addresses, and reject null outputs, PIN with '
             'UNCHANGED_REFCOUNT and unknown flags with ERROR_INVALID_PARAMETER.')
CHANGES = {
    'GetModuleHandleA': HANDLE, 'GetModuleHandleW': HANDLE,
    'GetModuleHandleExA': HANDLE_EX, 'GetModuleHandleExW': HANDLE_EX,
    'GetProcAddress': 'Resolve exports without touching the last error, treat a NULL module as the process image '
                      '(ERROR_PROC_NOT_FOUND for its missing exports) and fail unmapped modules with '
                      'ERROR_MOD_NOT_FOUND.',
    'LoadLibraryA': LOAD, 'LoadLibraryW': LOAD, 'LoadLibraryExA': LOAD_EX, 'LoadLibraryExW': LOAD_EX,
    'FreeLibrary': 'Release loaded modules, including the process image and system modules that stay loaded, '
                   'and fail NULL and unmapped handles with ERROR_MOD_NOT_FOUND.',
    'GetModuleFileNameA': FILE_NAME, 'GetModuleFileNameW': FILE_NAME,
}

FAMILY = ScriptFamily(
    slug='module-loader', module_file=__file__, scripts=scripts, review='docs/native-pe/module-loader-contracts.md',
    changes=CHANGES, models=('SetDllDirectoryA', 'SetDllDirectoryW'), decision='Use the installed Windows module-loader semantics',
    oracle='Self-checking module-loader guests whose expected values come from the installed Windows.',
    negative='every result and last error, including unknown, empty, null and unmapped modules, unknown exports '
             'and ordinals, invalid flags and reserved arguments, and short file-name buffers')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
