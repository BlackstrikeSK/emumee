"""Qualify the kernel32 Virtual* allocation, protection and query contracts on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_virtual_memory_scripts as scripts

CHANGES = {
    'VirtualAlloc': 'Reserve and commit with the installed Windows granularity, validation and last-error rules.',
    'VirtualAllocEx': 'Behave as VirtualAlloc for the current-process pseudo handle and fail with '
                      'ERROR_INVALID_HANDLE for invalid handles.',
    'VirtualAllocExNuma': 'Behave as VirtualAllocEx, accepting NUMA_NO_PREFERRED_NODE and rejecting nodes '
                          'that do not exist.',
    'VirtualFree': 'Decommit and release with the installed Windows argument rules and region states.',
    'VirtualFreeEx': 'Behave as VirtualFree for the current-process pseudo handle and fail with '
                     'ERROR_INVALID_HANDLE for invalid handles.',
    'VirtualProtect': 'Change committed private and image page protection with the old value of the first '
                      'page, and fail for reserved, free and partly free ranges.',
    'VirtualProtectEx': 'Behave as VirtualProtect for the current-process pseudo handle and fail with '
                        'ERROR_INVALID_HANDLE for invalid handles.',
    'VirtualQuery': 'Describe image, private, reserved, free and shared-user-data regions exactly as the '
                    'installed Windows does.',
}

FAMILY = ScriptFamily(
    slug='virtual-memory', module_file=__file__, scripts=scripts,
    review='docs/native-pe/virtual-memory-contracts.md', changes=CHANGES, models=(),
    decision='Use the installed Windows virtual-memory semantics',
    oracle='Self-checking Virtual* guests whose expected values come from the installed Windows.',
    negative='every result and last error, including invalid flags, protections, handles, lengths and '
             'reserved, released and kernel addresses')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
