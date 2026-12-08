"""Qualify the kernel32 lstrcmp comparisons on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_lstrcmp_scripts as scripts

WORD_SORT = ('with the Windows word sort (primary weights, then case with lowercase first, then the hyphen, '
             'apostrophe and control-character special weights); a null string orders first and sets '
             'ERROR_INVALID_PARAMETER, and success leaves the last error alone.')
CHANGES = {
    'lstrcmpA': 'Compare ANSI strings ' + WORD_SORT,
    'lstrcmpW': 'Compare wide strings ' + WORD_SORT,
    'lstrcmpiA': 'Compare ANSI strings without case ' + WORD_SORT,
    'lstrcmpiW': 'Compare wide strings without case ' + WORD_SORT,
}

FAMILY = ScriptFamily(
    slug='lstrcmp', module_file=__file__, scripts=scripts, review='docs/native-pe/lstrcmp-contracts.md',
    changes=CHANGES, models=(),
    decision='Use the installed Windows lstrcmp ordering',
    oracle='Self-checking lstrcmp guests whose expected values come from the installed Windows.',
    negative='every result and last error, including case, prefix, digit, punctuation, empty and null strings')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
