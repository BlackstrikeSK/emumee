"""Qualify kernel32 process and thread queries on the installed Windows."""
from native_pe_script_family import ScriptFamily
import native_pe_process_query_scripts as scripts

CHANGES = {
    'GetCurrentThread': 'Return the current-thread pseudo handle (-2), which names the calling thread.',
    'GetThreadId': 'Return the calling thread identifier for the thread pseudo handle and fail the process '
                   'pseudo handle, null and invalid handles with ERROR_INVALID_HANDLE.',
    'GetThreadPriority': 'Return THREAD_PRIORITY_NORMAL for the current thread and '
                         'THREAD_PRIORITY_ERROR_RETURN with ERROR_INVALID_HANDLE for other handles.',
    'GetExitCodeThread': 'Report STILL_ACTIVE for the running thread and fail other handles with '
                         'ERROR_INVALID_HANDLE.',
    'GetExitCodeProcess': 'Report STILL_ACTIVE for the running process and fail other handles with '
                          'ERROR_INVALID_HANDLE.',
    'GetProcessVersion': 'Return the image subsystem version for the current process (by 0 or its identifier) '
                         'and fail unknown identifiers with ERROR_INVALID_PARAMETER.',
    'ProcessIdToSessionId': 'Report the PEB session of the current process and fail process 0 and unknown '
                            'identifiers with ERROR_INVALID_PARAMETER.',
    'IsWow64Process': 'Report TRUE for x86 guests and FALSE for x64 guests and fail other handles with '
                      'ERROR_INVALID_HANDLE.',
    'CheckRemoteDebuggerPresent': 'Report no debugger, reject null handles and output pointers with '
                                  'ERROR_INVALID_PARAMETER and fail invalid handles.',
    'GetThreadTimes': 'Report a nonzero creation time and a zero exit time for the current thread and fail '
                      'other handles with ERROR_INVALID_HANDLE.',
    'SetHandleCount': 'Return the requested count unchanged.',
    'SetThreadLocale': 'Set valid locales for later GetThreadLocale calls and reject invalid ones with '
                       'ERROR_INVALID_PARAMETER.',
    'SetProcessPriorityBoost': 'Accept the current process and fail other handles with ERROR_INVALID_HANDLE.',
    'GetCurrentPackageId': 'Return APPMODEL_ERROR_NO_PACKAGE without touching the outputs or last error.',
    'WerGetFlags': 'Return HRESULT_FROM_WIN32(ERROR_NOT_FOUND) for the current process and the Windows '
                   'invalid-handle status for other handles.',
    'IsBadStringPtrA': 'Report readable ANSI strings as good and null or unmapped pointers as bad, except '
                       'for zero lengths.',
    'IsBadStringPtrW': 'Report readable wide strings as good and null or unmapped pointers as bad, except for '
                       'zero lengths.',
    'InitializeSListHead': 'Zero the pointer-pair header (8 bytes on x86, 16 on x64).',
    'SetThreadDescription': 'Return the Windows HRESULT or status for the current thread, the process and '
                            'invalid handles with the last error untouched.',
    'OutputDebugStringA': 'Accept ANSI and null strings without touching the last error.',
    'OutputDebugStringW': 'Accept wide and null strings without touching the last error.',
}

FAMILY = ScriptFamily(
    slug='process-queries', module_file=__file__, scripts=scripts, review='docs/native-pe/process-query-contracts.md',
    changes=CHANGES,
    models=('AreFileApisANSI', 'IsProcessorFeaturePresent', 'Sleep', 'SleepEx', 'SwitchToThread',
            'WTSGetActiveConsoleSessionId'), decision='Use the installed Windows process and thread query semantics',
    oracle='Self-checking process and thread query guests whose expected values come from the installed Windows '
           'and from the process PEB, TEB and image header.',
    negative='every result and last error, including pseudo, null and invalid handles, unknown process '
             'identifiers, invalid locales and null output pointers')
PROFILE, OUTPUT, REVIEW = FAMILY.profile, FAMILY.output, FAMILY.review
cases, identity, proof_path = FAMILY.cases, FAMILY.identity, FAMILY.proof_path
run, seal, publish_evidence, verify_case = FAMILY.run, FAMILY.seal, FAMILY.publish_evidence, FAMILY.verify_case

if __name__ == '__main__':
    FAMILY.main()
