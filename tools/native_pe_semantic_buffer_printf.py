"""Qualify the msvcrt, ucrtbase, user32 and shlwapi buffer formatters on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_format_scripts as scripts

MSVCRT = ('with the msvcrt.dll grammar: flags, * fields, precision, h/l/ll/I64/I32/I/z/t lengths, %p as '
          'pointer-width uppercase hex, "(null)" strings and unknown conversions copied;')
CHANGES = {
    'sprintf': f'Format narrow text {MSVCRT} %n stops with -1.',
    '_snprintf': f'Format counted narrow text {MSVCRT} an exact fit is unterminated and overflow returns -1.',
    '_vsnprintf': f'Format a narrow va_list {MSVCRT} an exact fit is unterminated and overflow returns -1.',
    '_snwprintf': f'Format counted wide text {MSVCRT} an exact fit is unterminated and overflow returns -1.',
    '_vsnwprintf': f'Format a wide va_list {MSVCRT} an exact fit is unterminated and overflow returns -1.',
    'swprintf_s': ('Format wide text with the secure msvcrt grammar: invalid conversions and overflow clear the '
                   'first unit and return -1, and the last buffer unit is always terminated.'),
    '_snwprintf_s': ('Format counted wide text with the secure msvcrt grammar: a count below the size or '
                     '_TRUNCATE truncates with -1, and a full buffer clears the first unit.'),
    'wsprintfA': ('Format narrow text with the user32 grammar: flags -, # and 0 only, no * fields or octal, '
                  '0x on zero, a NULL string prints nothing, and output stops at 1024 characters.'),
    'wsprintfW': ('Format wide text with the user32 grammar: flags -, # and 0 only, no * fields or octal, '
                  '0x on zero, a NULL string prints nothing, and output stops at 1024 characters.'),
    'wvsprintfA': 'Format a narrow va_list with the user32 wsprintf grammar.',
    'wvsprintfW': 'Format a wide va_list with the user32 wsprintf grammar.',
    'wnsprintfA': ('Format counted narrow text with the msvcrt grammar without %n or floats; truncation '
                   'terminates and returns -1.'),
    'wnsprintfW': ('Format counted wide text with the msvcrt grammar without %n or floats; truncation '
                   'terminates and returns -1.'),
    'wvnsprintfA': ('Format a narrow va_list with the msvcrt grammar without %n or floats; truncation '
                    'terminates and returns -1.'),
    '__stdio_common_vswprintf': ('Format wide text with the ucrt grammar and options: %s reads narrow strings '
                                 'unless the legacy wide specifiers option is set, and truncation returns -2, '
                                 '-1 without a terminator, or the full length, by option.'),
    '_o___stdio_common_vswprintf': ('Format wide text with the ucrt grammar and options: %s reads narrow strings '
                                    'unless the legacy wide specifiers option is set, and truncation returns '
                                    '-2, -1 without a terminator, or the full length, by option.'),
}

FAMILY = ScriptFamily(
    slug='buffer-printf', module_file=__file__, scripts=scripts, review='docs/native-pe/buffer-printf-contracts.md',
    changes=CHANGES, models=(),
    decision='Use the installed Windows printf dialect of each DLL',
    oracle='Self-checking printf guests whose expected bytes come from the installed Windows.',
    negative='every result, last error and output byte, including truncation, terminators and refusals')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
