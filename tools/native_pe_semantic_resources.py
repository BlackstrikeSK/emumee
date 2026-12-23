"""Qualify the PE resource exports and LoadString on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_resource_scripts as scripts

FIND = ('Walk the resource directory of the mapped image: case-insensitive names, integer ids and #number selectors, '
        'separate errors for a missing type, name and language, and an untouched last error on success')
LANGUAGE = ('; an explicit language falls back to its neutral form and then the neutral resource, and a neutral '
            'request to the UI language, en-US and the first language stored.')
STRING = ('Read the string from its bundle by the low word of the id: truncate and terminate within the capacity, '
          'terminate the buffer on a miss and leave the last error alone on success')
CHANGES = {
    'FindResourceA': f'{FIND}{LANGUAGE} A lone # is id 0.',
    'FindResourceW': f'{FIND}{LANGUAGE} A lone # is refused.',
    'FindResourceExA': f'{FIND}{LANGUAGE} A lone # is id 0.',
    'FindResourceExW': f'{FIND}{LANGUAGE} A lone # is refused.',
    'LoadResource': ('Return the mapped address of the resource bytes; a NULL resource is ERROR_INVALID_PARAMETER '
                     'and a module without resources ERROR_RESOURCE_DATA_NOT_FOUND.'),
    'SizeofResource': ('Return the size stored in the data entry; a NULL resource is ERROR_INVALID_PARAMETER and a '
                       'module without resources ERROR_RESOURCE_DATA_NOT_FOUND.'),
    'LoadStringA': f'{STRING}; characters outside code page 1252 become ?, and no capacity reports -1.',
    'LoadStringW': f'{STRING}; no capacity stores a pointer to the resource, and a NULL buffer is refused first.',
}

FAMILY = ScriptFamily(
    slug='resources', module_file=__file__, scripts=scripts, review='docs/native-pe/resource-contracts.md',
    changes=CHANGES, models=('LockResource', 'FreeResource'),
    decision='Use the installed Windows resource loader rules',
    oracle='Self-checking guests with their own resource directory, whose expected results come from the installed '
           'Windows.',
    negative='every handle, address, size, last error and output byte, including misses, fallbacks and short buffers')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
