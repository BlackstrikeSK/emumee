"""Qualify the version.dll exports on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_version_scripts as scripts

SIZE = ('Read version resource 1 from the named file in the guest filesystem, check its lengths and signature, clear '
        'the handle and return twice the aligned block plus four bytes, with the Windows error for each failure')
INFO = ('Copy the version block of the named file into half of the buffer, mark the conversion area behind it and '
        'truncate the block to a smaller buffer, with the Windows order of errors')
QUERY = 'Walk the version block in guest memory by its node lengths and return the address and length of the value'
CHANGES = {
    'GetFileVersionInfoSizeA': f'{SIZE}.',
    'GetFileVersionInfoSizeW': f'{SIZE}.',
    'GetFileVersionInfoSizeExA': f'{SIZE}; the flags change nothing here.',
    'GetFileVersionInfoSizeExW': f'{SIZE}; the flags change nothing here.',
    'GetFileVersionInfoA': f'{INFO}; the fixed information survives truncation.',
    'GetFileVersionInfoW': f'{INFO}; the fixed information survives truncation.',
    'GetFileVersionInfoExA': f'{INFO}; truncation also cuts the fixed information.',
    'GetFileVersionInfoExW': f'{INFO}; truncation also cuts the fixed information.',
    'VerQueryValueA': f'{QUERY}; text is converted into the area behind the block.',
    'VerQueryValueW': f'{QUERY}; a miss leaves the pointer alone.',
}

FAMILY = ScriptFamily(
    slug='version-info', module_file=__file__, scripts=scripts, review='docs/native-pe/version-info-contracts.md',
    changes=CHANGES, models=(),
    decision='Use the installed Windows version resource rules',
    oracle='Self-checking guests with their own version resource, whose expected results come from the installed '
           'Windows.',
    negative='every result, last error and output byte, including missing files, malformed blocks and short buffers')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
