"""Qualify the kernel32 NLS conversions, case mappings and character types on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_nls_scripts as scripts

CASE = ('with the Windows case tables, which leave the sharp s, the dotless i, the long s and the micro sign '
        'alone and map titlecase digraphs to one case;')
CHANGES = {
    'MultiByteToWideChar': ('Decode code pages 1252, 437, 850 and UTF-8 with the Windows tables: the five undefined '
                            '1252 bytes map to themselves, invalid UTF-8 becomes U+FFFD by the Windows rules and '
                            'MB_ERR_INVALID_CHARS fails with ERROR_NO_UNICODE_TRANSLATION after the write, a short '
                            'buffer receives the units that fit before ERROR_INSUFFICIENT_BUFFER, overlapping '
                            'buffers and parameter errors come before flag errors, and success leaves the last '
                            'error alone.'),
    'LCMapStringA': (f'Map ANSI case in code page 1252 locales {CASE} a short buffer receives the bytes that fit '
                     'before ERROR_INSUFFICIENT_BUFFER, parameter errors come before flag errors, and success '
                     'leaves the last error alone.'),
    'LCMapStringW': (f'Map UTF-16 case {CASE} a short buffer is left untouched, parameter errors come before flag '
                     'errors, and success leaves the last error alone.'),
    'LCMapStringEx': (f'Map UTF-16 case for any locale name {CASE} a nonzero sort handle is a parameter error, the '
                      'reserved pointer is ignored, and success leaves the last error alone.'),
    'GetStringTypeA': ('Classify bytes with the Windows CT_CTYPE1, CT_CTYPE2 and CT_CTYPE3 tables of code page 1252 '
                       'locales, one word per byte; a combined or unknown type fails with ERROR_INVALID_FLAGS after '
                       'the parameter checks, and success leaves the last error alone.'),
}

FAMILY = ScriptFamily(
    slug='nls', module_file=__file__, scripts=scripts, review='docs/native-pe/nls-contracts.md',
    changes=CHANGES, models=(),
    decision='Use the installed Windows NLS tables and error order',
    oracle='Self-checking NLS guests whose expected bytes come from the installed Windows.',
    negative='every result, last error and output byte, including short buffers, terminators, flags and '
             'invalid input')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
