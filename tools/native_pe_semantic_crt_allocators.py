"""Qualify the msvcrt allocators on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_crt_alloc_scripts as scripts

ALLOCATE = ('Return an aligned block, also for an empty request; a refused request is NULL with ENOMEM, and the last '
            'error is 8 only when the heap refused it')
RELEASE = 'Release a block or NULL without changing errno or the last error.'
CHANGES = {
    'malloc': f'{ALLOCATE}.',
    'calloc': f'{ALLOCATE}; the block is cleared, and an overflowing product is refused.',
    'free': RELEASE,
    scripts.NEW: f'{ALLOCATE}.',
    scripts.DELETE32: RELEASE,
    scripts.DELETE64: RELEASE,
}

FAMILY = ScriptFamily(
    slug='crt-allocators', module_file=__file__, scripts=scripts, review='docs/native-pe/crt-allocator-contracts.md',
    changes=CHANGES, models=(),
    decision='Use the installed msvcrt allocator rules',
    oracle='Self-checking guests whose expected blocks, errno and last error come from the installed Windows.',
    negative='every block, errno and last error, including empty, refused and overflowing requests')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
