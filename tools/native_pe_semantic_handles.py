"""Qualify CloseHandle, DuplicateHandle and Get/SetHandleInformation on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_handle_scripts as scripts

CHANGES = {
    'CloseHandle': 'Close table handles with the last error untouched, accept the current process and thread '
                   'pseudo handles, refuse protected handles and fail invalid ones with ERROR_INVALID_HANDLE.',
    'DuplicateHandle': 'Duplicate within the current process with the requested or same access, inheritance '
                       'and DUPLICATE_CLOSE_SOURCE, turn pseudo handles into real ones and fail invalid source, '
                       'process or target handles with ERROR_INVALID_HANDLE.',
    'GetHandleInformation': 'Report HANDLE_FLAG_INHERIT and HANDLE_FLAG_PROTECT_FROM_CLOSE of table handles and '
                            'report no flags for the pseudo handles and fail closed and invalid handles with '
                            'ERROR_INVALID_HANDLE.',
    'SetHandleInformation': 'Change only the masked inherit and protect flags, ignore other mask and flag bits, '
                            'deny the pseudo handles and fail closed and invalid handles.',
}

FAMILY = ScriptFamily(
    slug='handles', module_file=__file__, scripts=scripts, review='docs/native-pe/handle-contracts.md',
    changes=CHANGES, models=(), decision='Use the installed Windows handle-table semantics',
    oracle='Self-checking handle-table guests whose expected values come from the installed Windows.',
    negative='every result and last error, including closed, protected, pseudo, null and invalid handles, '
             'restricted duplicates and unknown flag-mask bits')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
