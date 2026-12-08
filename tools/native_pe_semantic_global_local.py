"""Qualify the kernel32 Global* and Local* memory exports on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_global_local_scripts as scripts

CHANGES = {
    'GlobalAlloc': 'Allocate fixed blocks as pointers and moveable blocks as handles, zero GMEM_ZEROINIT blocks, '
                   'make zero-byte moveable blocks discarded, and fail oversized requests with '
                   'ERROR_NOT_ENOUGH_MEMORY and unknown flags with ERROR_INVALID_PARAMETER.',
    'GlobalFlags': 'Report the lock count and GMEM_DISCARDED, and GMEM_INVALID_HANDLE with ERROR_INVALID_HANDLE for '
                   'null and unknown handles.',
    'GlobalFree': 'Free fixed, moveable and locked blocks returning NULL, accept NULL, and return unknown handles '
                  'with ERROR_INVALID_HANDLE.',
    'GlobalHandle': 'Map fixed pointers to themselves and locked pointers to their moveable handle, and fail NULL '
                    'with ERROR_INVALID_HANDLE.',
    'GlobalLock': 'Return fixed pointers unchanged and a stable pointer for moveable handles, fail discarded blocks '
                  'with ERROR_DISCARDED and return NULL for NULL without touching the last error.',
    'GlobalSize': 'Return the requested size, 0 for discarded blocks, and 0 with ERROR_INVALID_HANDLE for null and '
                  'unknown handles.',
    'GlobalUnlock': 'Return TRUE while locks remain or for fixed blocks, FALSE with NO_ERROR on the last unlock, '
                    'and FALSE with ERROR_NOT_LOCKED for unlocked blocks.',
    'LocalAlloc': 'Allocate fixed blocks as pointers and moveable blocks as handles, zero LMEM_ZEROINIT blocks and '
                  'fail oversized requests with ERROR_NOT_ENOUGH_MEMORY.',
    'LocalFree': 'Free fixed, moveable and locked blocks returning NULL, accept NULL, and return unknown handles '
                 'with ERROR_INVALID_HANDLE.',
    'LocalLock': 'Return fixed pointers unchanged and a stable pointer for moveable handles, return NULL for NULL '
                 'and fail unknown handles with ERROR_INVALID_HANDLE.',
    'LocalReAlloc': 'Shrink in place, move fixed blocks only under LMEM_MOVEABLE (otherwise '
                    'ERROR_NOT_ENOUGH_MEMORY), keep contents, zero LMEM_ZEROINIT growth, keep moveable handles, '
                    'accept LMEM_MODIFY, and fail NULL and unknown handles.',
}

FAMILY = ScriptFamily(
    slug='global-local', module_file=__file__, scripts=scripts, review='docs/native-pe/global-local-contracts.md',
    changes=CHANGES, models=(), decision='Use the installed Windows Global and Local memory semantics',
    oracle='Self-checking Global and Local memory guests whose expected values come from the installed Windows.',
    negative='every result and last error, including moveable, discarded, locked, null and unknown handles, '
             'oversized and invalid allocations and failed in-place reallocations')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
