//! Win32 process/bootstrap models over owned guest state. No host process APIs.
use super::*;
use anyhow::Context;
use emumee_core::{
    persona::Encoding,
    user_runtime::{CriticalSection, Slots, critical_spin},
    virtual_memory as vm,
};
const OWNER: u64 = 1024;
#[derive(Clone, Copy)]
pub(super) enum Call {
    MulDiv,
    Process,
    Exception(crate::native_exceptions::user::Call),
    RuntimeTable(crate::native_exceptions::function_tables::Call),
    Thread,
    ThreadId,
    ProcessId(bool),
    OpenProcess,
    Debugger,
    RemoteDebugger,
    ProcessExitCode,
    Terminate,
    ProcessMemory(bool),
    VirtualEx(u8),
    Pointer(bool),
    SlotAllocate(bool),
    SlotFree(bool),
    SlotGet { fiber: bool, preserve_error: bool },
    SlotSet(bool),
    CriticalInitialize(u8),
    CriticalEnter(bool),
    CriticalLeave,
    CriticalDelete,
    CriticalSpin,
    Startup(bool),
    SystemInfo(bool),
    Version,
    VersionInfo(user_version::Layout),
    VersionCondition,
    VerifyVersion(user_version::Layout),
    NtVersionNumbers,
    MemoryStatus(bool),
    InstalledMemory,
    Affinity,
    ProcessorNumber(bool),
    ProcessorCount,
    GroupCount,
    Wow64(bool),
    ModuleFilename(bool),
    ProcessPolicy,
    SessionId,
    ProcessorFeature,
    ThreadPriority,
    ThreadTimes,
    ProcessVersion,
    HandleCount,
    PriorityBoost,
    ThreadLocale,
    WerFlags,
    SListHead,
    ThreadDescription,
    DebugString,
    DllDirectory,
    ModuleHandleEx(bool),
}
#[derive(Default)]
pub(crate) struct State {
    slots: Slots,
    fls_callbacks: BTreeMap<u32, u64>,
    critical: BTreeMap<u64, CriticalSection>,
    handles: BTreeMap<u64, u32>,
    next_handle: u64,
    strings: BTreeMap<(String, bool), (u64, u64)>,
}
pub(crate) fn take_fls(
    engine: &mut Unicorn<Trace>,
    index: Option<u32>,
    thread: Option<u64>,
) -> Vec<(u64, u64)> {
    let callbacks = engine.get_data().apis.user_runtime.fls_callbacks.clone();
    let mut calls = Vec::new();
    for (slot, target) in callbacks {
        if index.is_some_and(|i| i != slot) {
            continue;
        }
        if let Some(values) = engine
            .get_data_mut()
            .apis
            .user_runtime
            .slots
            .take_fls(slot, thread)
            && target != 0
        {
            calls.extend(values.into_iter().map(|value| (target, value)));
        }
    }
    calls
}
pub(crate) fn retire_thread(engine: &mut Unicorn<Trace>, thread: u64) {
    let state = &mut engine.get_data_mut().apis;
    state.user_runtime.slots.retire_thread(thread);
    state.persona.retire_thread(thread);
    state.com.retire_apartment(thread);
    crt_misc::retire_thread(&mut state.crt_misc, thread);
}
pub(super) fn definition(
    architecture: Architecture,
    module: &str,
    name: &str,
) -> Option<(Call, usize, T)> {
    // A ULONGLONG argument occupies two x86 stack slots and one x64 register.
    let quad = usize::from(architecture == Architecture::X86);
    let kernel = matches!(module, "kernel32" | "kernelbase");
    let process = kernel || module.starts_with("api-ms-win-core-processthreads-");
    let sync = kernel || module.starts_with("api-ms-win-core-synch-");
    let fiber = kernel || module.starts_with("api-ms-win-core-fibers-");
    let system = kernel || module.starts_with("api-ms-win-core-sysinfo-");
    let debug = kernel || module.starts_with("api-ms-win-core-debug-");
    let memory = kernel || module.starts_with("api-ms-win-core-memory-");
    let loader = kernel || module.starts_with("api-ms-win-core-libraryloader-");
    Some(match name {
        "MulDiv" if module == "kernel32" => (Call::MulDiv, 3, T::U32),
        "_except_handler4_common" if module == "msvcrt" || module == "vcruntime140" => (
            Call::Exception(crate::native_exceptions::user::Call::Eh4),
            6,
            T::U32,
        ),
        "RtlAddFunctionTable" if kernel || module == "ntdll" => (
            Call::RuntimeTable(crate::native_exceptions::function_tables::Call::Add),
            3,
            T::U32,
        ),
        "RtlDeleteFunctionTable" if kernel || module == "ntdll" => (
            Call::RuntimeTable(crate::native_exceptions::function_tables::Call::Delete),
            1,
            T::U32,
        ),
        "RtlLookupFunctionEntry" if kernel || module == "ntdll" => (
            Call::RuntimeTable(crate::native_exceptions::function_tables::Call::Lookup),
            3,
            T::Pointer,
        ),
        "RaiseException" if debug => (
            Call::Exception(crate::native_exceptions::user::Call::Raise),
            4,
            T::Void,
        ),
        "AddVectoredExceptionHandler" | "RtlAddVectoredExceptionHandler"
            if debug || module == "ntdll" =>
        {
            (
                Call::Exception(crate::native_exceptions::user::Call::Add(false)),
                2,
                T::Pointer,
            )
        }
        "AddVectoredContinueHandler" | "RtlAddVectoredContinueHandler"
            if debug || module == "ntdll" =>
        {
            (
                Call::Exception(crate::native_exceptions::user::Call::Add(true)),
                2,
                T::Pointer,
            )
        }
        "RemoveVectoredExceptionHandler" | "RtlRemoveVectoredExceptionHandler"
            if debug || module == "ntdll" =>
        {
            (
                Call::Exception(crate::native_exceptions::user::Call::Remove(false)),
                1,
                T::U32,
            )
        }
        "RemoveVectoredContinueHandler" | "RtlRemoveVectoredContinueHandler"
            if debug || module == "ntdll" =>
        {
            (
                Call::Exception(crate::native_exceptions::user::Call::Remove(true)),
                1,
                T::U32,
            )
        }
        "SetUnhandledExceptionFilter" if debug => (
            Call::Exception(crate::native_exceptions::user::Call::Filter),
            1,
            T::Pointer,
        ),
        "GetCurrentProcess" if process => (Call::Process, 0, T::Pointer),
        "GetCurrentThread" if process => (Call::Thread, 0, T::Pointer),
        "GetCurrentThreadId" if process => (Call::ThreadId, 0, T::U32),
        "GetProcessId" if process => (Call::ProcessId(false), 1, T::U32),
        "GetThreadId" if process => (Call::ProcessId(true), 1, T::U32),
        "OpenProcess" if process => (Call::OpenProcess, 3, T::Pointer),
        "IsDebuggerPresent" if debug => (Call::Debugger, 0, T::U32),
        "CheckRemoteDebuggerPresent" if debug => (Call::RemoteDebugger, 2, T::U32),
        "GetExitCodeProcess" if process => (Call::ProcessExitCode, 2, T::U32),
        "TerminateProcess" if process => (Call::Terminate, 2, T::U32),
        "ReadProcessMemory" if debug || memory => (Call::ProcessMemory(false), 5, T::U32),
        "WriteProcessMemory" if debug || memory => (Call::ProcessMemory(true), 5, T::U32),
        "VirtualAllocEx" if memory => (Call::VirtualEx(0), 5, T::Pointer),
        "VirtualFreeEx" if memory => (Call::VirtualEx(1), 4, T::U32),
        "VirtualProtectEx" if memory => (Call::VirtualEx(2), 5, T::U32),
        "EncodePointer" | "RtlEncodePointer" if kernel || module == "ntdll" => {
            (Call::Pointer(false), 1, T::Pointer)
        }
        "DecodePointer" | "RtlDecodePointer" if kernel || module == "ntdll" => {
            (Call::Pointer(true), 1, T::Pointer)
        }
        "TlsAlloc" if process => (Call::SlotAllocate(false), 0, T::U32),
        "TlsFree" if process => (Call::SlotFree(false), 1, T::U32),
        "TlsGetValue" if process => (
            Call::SlotGet {
                fiber: false,
                preserve_error: false,
            },
            1,
            T::Pointer,
        ),
        "TlsGetValue2" if process => (
            Call::SlotGet {
                fiber: false,
                preserve_error: true,
            },
            1,
            T::Pointer,
        ),
        "TlsSetValue" if process => (Call::SlotSet(false), 2, T::U32),
        "FlsAlloc" if fiber => (Call::SlotAllocate(true), 1, T::U32),
        "FlsFree" if fiber => (Call::SlotFree(true), 1, T::U32),
        "FlsGetValue" if fiber => (
            Call::SlotGet {
                fiber: true,
                preserve_error: false,
            },
            1,
            T::Pointer,
        ),
        "FlsGetValue2" if fiber => (
            Call::SlotGet {
                fiber: true,
                preserve_error: true,
            },
            1,
            T::Pointer,
        ),
        "FlsSetValue" if fiber => (Call::SlotSet(true), 2, T::U32),
        "InitializeCriticalSection" if sync => (Call::CriticalInitialize(0), 1, T::Void),
        "InitializeCriticalSectionAndSpinCount" if sync => (Call::CriticalInitialize(1), 2, T::U32),
        "InitializeCriticalSectionEx" if sync => (Call::CriticalInitialize(2), 3, T::U32),
        "EnterCriticalSection" if sync => (Call::CriticalEnter(false), 1, T::Void),
        "TryEnterCriticalSection" if sync => (Call::CriticalEnter(true), 1, T::U32),
        "LeaveCriticalSection" if sync => (Call::CriticalLeave, 1, T::Void),
        "DeleteCriticalSection" if sync => (Call::CriticalDelete, 1, T::Void),
        "SetCriticalSectionSpinCount" if sync => (Call::CriticalSpin, 2, T::U32),
        "GetStartupInfoA" | "GetStartupInfoW" if process => {
            (Call::Startup(name.ends_with('W')), 1, T::Void)
        }
        "GetSystemInfo" if system => (Call::SystemInfo(false), 1, T::Void),
        "GetNativeSystemInfo" if system => (Call::SystemInfo(true), 1, T::Void),
        "GetVersion" if system => (Call::Version, 0, T::U32),
        "GetVersionExA" if system => (Call::VersionInfo(user_version::Layout::Ansi), 1, T::U32),
        "GetVersionExW" if system => (Call::VersionInfo(user_version::Layout::Wide), 1, T::U32),
        "GetVersionEx" if system => (Call::VersionInfo(user_version::Layout::Generic), 1, T::U32),
        "RtlGetVersion" if module == "ntdll" => {
            (Call::VersionInfo(user_version::Layout::Native), 1, T::U32)
        }
        "VerSetConditionMask" if system || module == "ntdll" => {
            (Call::VersionCondition, 3 + quad, T::U64)
        }
        "VerifyVersionInfo" if system => {
            (Call::VerifyVersion(user_version::Layout::Generic), 3 + quad, T::U32)
        }
        "VerifyVersionInfoA" if system => {
            (Call::VerifyVersion(user_version::Layout::Ansi), 3 + quad, T::U32)
        }
        "VerifyVersionInfoW" if system => {
            (Call::VerifyVersion(user_version::Layout::Wide), 3 + quad, T::U32)
        }
        "RtlVerifyVersionInfo" if module == "ntdll" => {
            (Call::VerifyVersion(user_version::Layout::Native), 3 + quad, T::U32)
        }
        "RtlGetNtVersionNumbers" if module == "ntdll" => (Call::NtVersionNumbers, 3, T::Void),
        "GlobalMemoryStatusEx" if system => (Call::MemoryStatus(true), 1, T::U32),
        "GlobalMemoryStatus" if system => (Call::MemoryStatus(false), 1, T::Void),
        "GetPhysicallyInstalledSystemMemory" if system => (Call::InstalledMemory, 1, T::U32),
        "GetProcessAffinityMask" if process => (Call::Affinity, 3, T::U32),
        "GetCurrentProcessorNumber" if process || system => {
            (Call::ProcessorNumber(false), 0, T::U32)
        }
        "GetCurrentProcessorNumberEx" if process || system => {
            (Call::ProcessorNumber(true), 1, T::Void)
        }
        "GetActiveProcessorCount" | "GetMaximumProcessorCount" if system => {
            (Call::ProcessorCount, 1, T::U32)
        }
        "GetActiveProcessorGroupCount" | "GetMaximumProcessorGroupCount" if system => {
            (Call::GroupCount, 0, T::U32)
        }
        "IsWow64Process" | "IsWow64Process2" if process => (
            Call::Wow64(name.ends_with('2')),
            if name.ends_with('2') { 3 } else { 2 },
            T::U32,
        ),
        "GetModuleFileNameA" | "GetModuleFileNameW" if loader => {
            (Call::ModuleFilename(name.ends_with('W')), 3, T::U32)
        }
        "AppPolicyGetProcessTerminationMethod" if kernel => (Call::ProcessPolicy, 2, T::U32),
        "ProcessIdToSessionId" if kernel => (Call::SessionId, 2, T::U32),
        "IsProcessorFeaturePresent" if system => (Call::ProcessorFeature, 1, T::U32),
        "GetThreadPriority" if process => (Call::ThreadPriority, 1, T::U32),
        "GetThreadTimes" if process => (Call::ThreadTimes, 5, T::U32),
        "GetProcessVersion" if process => (Call::ProcessVersion, 1, T::U32),
        "SetHandleCount" if kernel => (Call::HandleCount, 1, T::U32),
        "SetProcessPriorityBoost" if process => (Call::PriorityBoost, 2, T::U32),
        "SetThreadLocale" if kernel => (Call::ThreadLocale, 1, T::U32),
        "WerGetFlags" if kernel => (Call::WerFlags, 2, T::U32),
        "InitializeSListHead" if kernel => (Call::SListHead, 1, T::Void),
        "SetThreadDescription" if process => (Call::ThreadDescription, 2, T::U32),
        "OutputDebugStringA" | "OutputDebugStringW" if debug => (Call::DebugString, 1, T::Void),
        "SetDllDirectoryA" | "SetDllDirectoryW" if kernel => (Call::DllDirectory, 1, T::U32),
        "GetModuleHandleExA" | "GetModuleHandleExW" if loader => {
            (Call::ModuleHandleEx(name.ends_with('W')), 3, T::U32)
        }
        _ => return None,
    })
}
/// The current-thread pseudo handle or a real thread handle with query access.
fn thread_handle(engine: &Unicorn<Trace>, handle: u64) -> bool {
    handle == max(engine) - 1 || user_threads::query_id(engine, handle).is_ok()
}
fn max(engine: &Unicorn<Trace>) -> u64 {
    if engine.get_data().architecture == Architecture::X64 {
        u64::MAX
    } else {
        u32::MAX as u64
    }
}
fn fail(engine: &mut Unicorn<Trace>, error: u32) -> u64 {
    engine.get_data_mut().apis.last_error = error;
    0
}
pub(super) fn process_access(engine: &Unicorn<Trace>, handle: u64, access: u32) -> bool {
    user_processes::process_access(engine, handle, access)
        || engine
            .get_data()
            .apis
            .user_runtime
            .handles
            .get(&handle)
            .is_some_and(|rights| rights & access == access)
}
fn writable(engine: &Unicorn<Trace>, address: u64, size: u64) -> bool {
    address != 0
        && engine
            .get_data()
            .apis
            .memory
            .allows(address, size, P::WRITE)
}
fn put(engine: &mut Unicorn<Trace>, address: u64, bytes: &[u8]) -> Result<()> {
    require(engine, address, bytes.len() as u64, P::WRITE)?;
    crate::cpu::write(engine, address, bytes)
}
fn p(bytes: &mut [u8], at: usize, value: u64, width: usize) {
    bytes[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
}
fn critical_bytes(engine: &Unicorn<Trace>, state: &CriticalSection) -> Vec<u8> {
    let w = engine.get_data().architecture.width();
    let mut b = vec![0; if w == 8 { 40 } else { 24 }];
    // DebugInfo is -1 (no debug data). LockCount is -1 when free and -2 while owned, at any depth.
    p(&mut b, 0, u64::MAX, w);
    let lock: i32 = if state.owner.is_some() { -2 } else { -1 };
    b[w..w + 4].copy_from_slice(&lock.to_le_bytes());
    b[w + 4..w + 8].copy_from_slice(&state.recursion.to_le_bytes());
    p(&mut b, w + 8, state.owner.unwrap_or(0), w);
    p(&mut b, 2 * w + 8 + w, state.spin.into(), w);
    b
}
fn critical(engine: &Unicorn<Trace>, address: u64) -> Result<CriticalSection> {
    let state = engine
        .get_data()
        .apis
        .user_runtime
        .critical
        .get(&address)
        .context("Uninitialized critical section")?
        .clone();
    let expected = critical_bytes(engine, &state);
    ensure!(
        read(engine, address, expected.len() as u64)? == expected,
        "Guest critical-section state differs from its owned model"
    );
    Ok(state)
}
pub(crate) fn acquire_critical(
    engine: &mut Unicorn<Trace>,
    address: u64,
    thread: u64,
) -> Result<bool> {
    let mut state = critical(engine, address)?;
    let entered = state.enter(thread).map_err(anyhow::Error::msg)?;
    if entered {
        publish_critical(engine, address, state)?;
    }
    Ok(entered)
}
fn publish_critical(
    engine: &mut Unicorn<Trace>,
    address: u64,
    state: CriticalSection,
) -> Result<()> {
    put(engine, address, &critical_bytes(engine, &state))?;
    engine
        .get_data_mut()
        .apis
        .user_runtime
        .critical
        .insert(address, state);
    Ok(())
}
pub(crate) fn close(engine: &mut Unicorn<Trace>, handle: u64) -> Option<u64> {
    engine
        .get_data_mut()
        .apis
        .user_runtime
        .handles
        .remove(&handle)
        .map(|_| 1)
}
pub(crate) fn require_change(engine: &Unicorn<Trace>, address: u64, size: u64) -> Result<()> {
    let end = address
        .checked_add(size.max(1))
        .context("User runtime mapping range overflow")?;
    ensure!(
        !engine
            .get_data()
            .apis
            .user_runtime
            .strings
            .values()
            .any(|(base, len)| address < base + len && *base < end),
        "Mapping change overlaps owned startup strings"
    );
    Ok(())
}
pub(super) const DESKTOP_NAME: &str = r"WinSta0\Default";

pub(super) fn stable_string(engine: &mut Unicorn<Trace>, text: &str, wide: bool) -> Result<u64> {
    let key = (text.to_owned(), wide);
    if let Some((address, _)) = engine.get_data().apis.user_runtime.strings.get(&key) {
        return Ok(*address);
    }
    let bytes = if wide {
        Encoding::Utf16
    } else {
        Encoding::Cp1252
    }
    .encode(text, true);
    let state = &engine.get_data().apis;
    let plan = state.allocations.allocate(
        &state.memory,
        0,
        bytes.len() as u64,
        vm::RESERVE | vm::COMMIT,
        2,
    )?;
    let address = allocation::apply(engine, plan)?;
    crate::cpu::write(engine, address, &bytes)?;
    engine
        .get_data_mut()
        .apis
        .user_runtime
        .strings
        .insert(key, (address, (bytes.len() as u64).div_ceil(4096) * 4096));
    Ok(address)
}
fn mul_div(number: i32, numerator: i32, denominator: i32) -> i32 {
    if denominator == 0 {
        return -1;
    }
    if number == 0 || numerator == 0 {
        return 0;
    }
    // The native helper rejects INT_MIN when taking a nonzero multiplicand's magnitude.
    if number == i32::MIN || numerator == i32::MIN {
        return -1;
    }
    let product = i64::from(number) * i64::from(numerator);
    let divisor = i64::from(denominator);
    let magnitude = (product.abs() + divisor.abs() / 2) / divisor.abs();
    // Windows reports failure for a magnitude above INT_MAX, including INT_MIN.
    let Ok(result) = i32::try_from(magnitude) else {
        return -1;
    };
    if (product < 0) != (divisor < 0) {
        -result
    } else {
        result
    }
}

pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    ensure!(
        !engine.get_data().apis.kernel_mode,
        "Win32 process APIs require a user process"
    );
    let width = engine.get_data().architecture.width();
    let thread = crate::threads::current_id(engine);
    Ok(match call {
        Call::MulDiv => u64::from(mul_div(args[0] as i32, args[1] as i32, args[2] as i32) as u32),
        Call::RuntimeTable(call) => {
            crate::native_exceptions::function_tables::invoke(engine, call, args)?
        }
        Call::Exception(call) => crate::native_exceptions::user::invoke(engine, call, args)?,
        Call::Process => max(engine),
        Call::Thread => max(engine) - 1,
        Call::ThreadId => thread,
        Call::ProcessId(is_thread) => {
            if is_thread && args[0] != max(engine) - 1 {
                return Ok(match user_threads::query_id(engine, args[0]) {
                    Ok(id) => id,
                    Err(error) => fail(engine, error),
                });
            }
            if if is_thread {
                args[0] == max(engine) - 1
            } else {
                process_access(engine, args[0], 0)
            } {
                if is_thread { thread } else { OWNER }
            } else {
                fail(engine, 6)
            }
        }
        Call::OpenProcess => {
            if args[2] as u32 != OWNER as u32 {
                return Ok(fail(engine, 87));
            }
            let state = &mut engine.get_data_mut().apis.user_runtime;
            ensure!(state.handles.len() < 4096, "Process handle limit exceeded");
            let h = state.next_handle.max(0x22000000);
            state.next_handle = h + 4;
            state.handles.insert(h, args[0] as u32);
            h
        }
        Call::Debugger => 0,
        Call::RemoteDebugger => {
            if !process_access(engine, args[0], 0x400) && !process_access(engine, args[0], 0x1000) {
                return Ok(fail(
                    engine,
                    if process_access(engine, args[0], 0) {
                        5
                    } else {
                        6
                    },
                ));
            }
            if !writable(engine, args[1], 4) {
                return Ok(fail(engine, if args[1] == 0 { 87 } else { 998 }));
            }
            put(engine, args[1], &[0; 4])?;
            engine.get_data_mut().apis.last_error = 0;
            1
        }
        Call::ProcessExitCode => {
            if !process_access(engine, args[0], 0x1000) && !process_access(engine, args[0], 0x400) {
                return Ok(fail(engine, 6));
            }
            if !writable(engine, args[1], 4) {
                return Ok(fail(engine, 998));
            }
            put(engine, args[1], &259u32.to_le_bytes())?;
            1
        }
        Call::Terminate => {
            if !process_access(engine, args[0], 1) {
                return Ok(fail(engine, 6));
            }
            user_lifecycle::request_exit(engine, args[1] as u32, true)?;
            1
        }
        Call::VirtualEx(operation) => {
            if !process_access(engine, args[0], 8) {
                return Ok(fail(
                    engine,
                    if process_access(engine, args[0], 0) {
                        5
                    } else {
                        6
                    },
                ));
            }
            match operation {
                0 => allocation::allocate(engine, &args[1..])?,
                1 => allocation::free(engine, &args[1..])?,
                _ => allocation::protect(engine, &args[1..])?,
            }
        }
        Call::ProcessMemory(write) => {
            if !process_access(engine, args[0], if write { 0x28 } else { 0x10 }) {
                return Ok(fail(
                    engine,
                    if process_access(engine, args[0], 0) {
                        5
                    } else {
                        6
                    },
                ));
            }
            if args[4] != 0 && !writable(engine, args[4], width as u64) {
                return Ok(fail(engine, 998));
            }
            let size = args[3];
            if size > MAX_TRANSFER {
                return Ok(fail(engine, 87));
            }
            let (source, destination) = if write {
                (args[2], args[1])
            } else {
                (args[1], args[2])
            };
            if size != 0
                && (!engine.get_data().apis.memory.allows(source, size, P::READ)
                    || !writable(engine, destination, size))
            {
                if args[4] != 0 {
                    put(engine, args[4], &[0; 8][..width])?;
                }
                return Ok(fail(engine, 299));
            }
            if size != 0 {
                let bytes = read(engine, source, size)?;
                put(engine, destination, &bytes)?;
                // N15: bytes a guest injects into another process are retained
                // and attributed to that write. Writing into our own process is
                // ordinary memory traffic and is left to the carve transitions.
                if write {
                    if let Some(target) = user_processes::remote_process(engine, args[0]) {
                        carve_remote_write(engine, target, destination, bytes);
                    }
                }
            }
            if args[4] != 0 {
                put(engine, args[4], &size.to_le_bytes()[..width])?;
            }
            1
        }
        Call::Pointer(decode) => {
            let value = if decode {
                args[0].wrapping_sub(1)
            } else {
                args[0].wrapping_add(1)
            };
            value & max(engine)
        }
        Call::SlotAllocate(fiber) => {
            // The callback is recorded unchecked: it runs only when a value is released.
            let Some(index) = engine
                .get_data_mut()
                .apis
                .user_runtime
                .slots
                .allocate(fiber, thread)
            else {
                engine.get_data_mut().apis.last_error = 8;
                return Ok(u32::MAX as u64);
            };
            if fiber {
                engine
                    .get_data_mut()
                    .apis
                    .user_runtime
                    .fls_callbacks
                    .insert(index, args[0]);
            }
            u64::from(index)
        }
        Call::SlotFree(fiber) => {
            let index = args[0] as u32;
            if fiber {
                let calls = take_fls(engine, Some(index), None);
                if !engine
                    .get_data_mut()
                    .apis
                    .user_runtime
                    .slots
                    .free(true, index)
                {
                    return Ok(fail(engine, 87));
                }
                engine
                    .get_data_mut()
                    .apis
                    .user_runtime
                    .fls_callbacks
                    .remove(&index);
                if !calls.is_empty() {
                    return user_callbacks::queue(engine, calls);
                }
                1
            } else if engine
                .get_data_mut()
                .apis
                .user_runtime
                .slots
                .free(false, index)
            {
                1
            } else {
                fail(engine, 87)
            }
        }
        Call::SlotSet(fiber) => {
            if engine.get_data_mut().apis.user_runtime.slots.set(
                fiber,
                args[0] as u32,
                thread,
                args[1],
            ) {
                1
            } else {
                fail(engine, 87)
            }
        }
        Call::SlotGet {
            fiber,
            preserve_error,
        } => match engine
            .get_data()
            .apis
            .user_runtime
            .slots
            .get(fiber, args[0] as u32, thread)
        {
            Some(value) => {
                if !preserve_error {
                    engine.get_data_mut().apis.last_error = 0;
                }
                value
            }
            None if preserve_error => 0,
            None => fail(engine, 87),
        },
        Call::CriticalInitialize(kind) => {
            let flags = if kind == 2 { args[2] as u32 } else { 0 };
            let count = if kind == 0 { 0 } else { args[1] as u32 };
            let Some(spin) = critical_spin(kind, count, flags) else {
                return Ok(fail(engine, 87));
            };
            // Static initialization leaves the words untouched and forced debug data points at a
            // loader-heap record; neither is modeled.
            ensure!(
                flags & 0x1400_0000 == 0,
                "Critical-section static or debug-data initialization is not modeled"
            );
            ensure!(
                engine
                    .get_data()
                    .apis
                    .user_runtime
                    .critical
                    .get(&args[0])
                    .is_none_or(|state| state.owner.is_none()),
                "Reinitializing an owned critical section"
            );
            publish_critical(
                engine,
                args[0],
                CriticalSection {
                    spin,
                    ..Default::default()
                },
            )?;
            1
        }
        Call::CriticalEnter(try_only) => {
            let mut state = critical(engine, args[0])?;
            let entered = state.enter(thread).map_err(anyhow::Error::msg)?;
            if !entered && !try_only {
                return user_threads::wait(
                    engine,
                    user_threads::Wait::Critical(args[0]),
                    u32::MAX,
                    1,
                );
            }
            if entered {
                publish_critical(engine, args[0], state)?;
            }
            u64::from(entered)
        }
        Call::CriticalLeave => {
            let mut state = critical(engine, args[0])?;
            state.leave(thread).map_err(anyhow::Error::msg)?;
            publish_critical(engine, args[0], state)?;
            0
        }
        Call::CriticalDelete => {
            let state = critical(engine, args[0])?;
            ensure!(state.owner.is_none(), "Deleting an owned critical section");
            let size = critical_bytes(engine, &state).len();
            put(engine, args[0], &vec![0; size])?;
            engine
                .get_data_mut()
                .apis
                .user_runtime
                .critical
                .remove(&args[0]);
            0
        }
        Call::CriticalSpin => {
            let mut state = critical(engine, args[0])?;
            let old = state.set_spin(args[1] as u32);
            publish_critical(engine, args[0], state)?;
            old.into()
        }
        Call::Startup(wide) => {
            let size = if width == 8 { 104 } else { 68 };
            require(engine, args[0], size, P::WRITE)?;
            let desktop = stable_string(engine, DESKTOP_NAME, wide)?;
            let image = engine.get_data().apis.persona.model.argv(OWNER)?[0].clone();
            let title = stable_string(engine, &image, wide)?;
            let std = engine
                .get_data()
                .apis
                .crt_stdio
                .model
                .standard_handles(OWNER)?;
            let mut b = vec![0; size as usize];
            b[..4].copy_from_slice(&(size as u32).to_le_bytes());
            p(&mut b, 2 * width, desktop, width);
            p(&mut b, 3 * width, title, width);
            for (i, h) in std.into_iter().enumerate() {
                p(
                    &mut b,
                    if width == 8 { 80 } else { 56 } + i * width,
                    h,
                    width,
                );
            }
            put(engine, args[0], &b)?;
            0
        }
        Call::SystemInfo(native) => {
            let arch64 = native || width == 8;
            let mut b = vec![0; if width == 8 { 48 } else { 36 }];
            b[..2].copy_from_slice(&(if arch64 { 9u16 } else { 0 }).to_le_bytes());
            b[4..8].copy_from_slice(&4096u32.to_le_bytes());
            p(&mut b, 8, 0x10000, width);
            p(
                &mut b,
                8 + width,
                if width == 8 {
                    0x7ffffffeffff
                } else {
                    0x7ffeffff
                },
                width,
            );
            let cpu = &engine.get_data().cpu.profile;
            let logical = cpu.cores * cpu.threads_per_core;
            let visible = if width == 4 { logical.min(32) } else { logical };
            p(
                &mut b,
                8 + 2 * width,
                if visible == 64 {
                    u64::MAX
                } else {
                    (1u64 << visible) - 1
                },
                width,
            );
            let at = 8 + 3 * width;
            b[at..at + 4].copy_from_slice(&visible.to_le_bytes());
            b[at + 4..at + 8].copy_from_slice(&(if arch64 { 8664u32 } else { 586 }).to_le_bytes());
            b[at + 8..at + 12].copy_from_slice(&65536u32.to_le_bytes());
            b[at + 12..at + 14].copy_from_slice(&6u16.to_le_bytes());
            let revision = ((((cpu.signature >> 16) & 15) << 4 | ((cpu.signature >> 4) & 15)) << 8)
                | (cpu.signature & 15);
            b[at + 14..at + 16].copy_from_slice(&(revision as u16).to_le_bytes());
            put(engine, args[0], &b)?;
            0
        }
        Call::Version => user_version::packed(engine),
        Call::VersionInfo(layout) => user_version::info(engine, args[0], layout)?,
        Call::VersionCondition => {
            let x86 = engine.get_data().architecture == Architecture::X86;
            let (mask, type_mask, condition) = if x86 {
                (args[0] | (args[1] << 32), args[2] as u32, args[3])
            } else {
                (args[0], args[1] as u32, args[2])
            };
            let Some(bit) = type_mask.checked_ilog2() else {
                return Ok(mask);
            };
            let shift = bit * 3;
            if shift > 60 {
                return Ok(mask);
            }
            mask | (1u64 << 63) | ((condition & 7) << shift)
        }
        Call::VerifyVersion(layout) => user_version::verify(engine, args, layout)?,
        Call::NtVersionNumbers => user_version::numbers(engine, args)?,
        Call::MemoryStatus(extended) => {
            let total = engine.get_data().machine.physical_pages() as u64 * 4096;
            let available = engine
                .get_data()
                .machine
                .receipt()
                .map_or(total / 2, |r| r.available_memory_mb * 1024 * 1024);
            let output = args[0];
            let size = if extended { 64 } else { 8 + 6 * width };
            if output == 0 {
                return Ok(if extended { fail(engine, 87) } else { 0 });
            }
            if extended {
                if !engine.get_data().apis.memory.allows(output, 4, P::READ) {
                    return Ok(fail(engine, 998));
                }
                if read(engine, output, 4)? != (size as u32).to_le_bytes() {
                    return Ok(fail(engine, 87));
                }
                if !writable(engine, output, size as u64) {
                    return Ok(fail(engine, 998));
                }
            }
            let used_percent = (total - available.min(total)) * 100;
            let load = used_percent / total;
            let remainder = (used_percent % total) * 2;
            let load = (load + u64::from(remainder > total || (remainder == total && load % 2 == 1))) as u32;
            let mut b = vec![0; size];
            b[..4].copy_from_slice(&(size as u32).to_le_bytes());
            b[4..8].copy_from_slice(&load.to_le_bytes());
            const MIB: u64 = 1024 * 1024;
            let (virtual_total, reserved) = if width == 8 {
                (0x7fff_fffd_ffff, 1024 * MIB)
            } else {
                (0x7ffd_ffff, 256 * MIB)
            };
            let values = [
                total,
                available,
                total + 8192 * MIB,
                available + 4096 * MIB,
                virtual_total,
                virtual_total - reserved,
            ];
            for (i, value) in values.into_iter().enumerate() {
                p(
                    &mut b,
                    8 + i * if extended { 8 } else { width },
                    if extended || width == 8 {
                        value
                    } else {
                        value.min(u32::MAX as u64)
                    },
                    if extended { 8 } else { width },
                );
            }
            put(engine, args[0], &b)?;
            1
        }
        Call::InstalledMemory => {
            if !writable(engine, args[0], 8) {
                return Ok(fail(engine, 87));
            }
            put(
                engine,
                args[0],
                &(engine.get_data().machine.physical_pages() as u64 * 4).to_le_bytes(),
            )?;
            1
        }
        Call::Affinity => {
            if !process_access(engine, args[0], 0x400) && !process_access(engine, args[0], 0x1000) {
                return Ok(fail(engine, 6));
            }
            if !writable(engine, args[1], width as u64) || !writable(engine, args[2], width as u64)
            {
                return Ok(fail(engine, 87));
            }
            let n = (engine.get_data().cpu.profile.cores
                * engine.get_data().cpu.profile.threads_per_core)
                .min((width * 8) as u32);
            let mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
            for at in [args[1], args[2]] {
                put(engine, at, &mask.to_le_bytes()[..width])?;
            }
            1
        }
        Call::ProcessorNumber(extended) => {
            let n = engine.get_data().cpu.processor;
            if extended {
                put(engine, args[0], &[0, 0, n as u8, 0])?;
                0
            } else {
                n.into()
            }
        }
        Call::ProcessorCount => {
            if args[0] as u16 != 0 && args[0] as u16 != 0xffff {
                return Ok(fail(engine, 87));
            }
            (engine.get_data().cpu.profile.cores * engine.get_data().cpu.profile.threads_per_core)
                .into()
        }
        Call::GroupCount => 1,
        Call::Wow64(two) => {
            if !process_access(engine, args[0], 0x400) && !process_access(engine, args[0], 0x1000) {
                return Ok(fail(engine, 6));
            }
            if !writable(engine, args[1], if two { 2 } else { 4 })
                || two && !writable(engine, args[2], 2)
            {
                return Ok(fail(engine, 87));
            }
            if two {
                put(
                    engine,
                    args[1],
                    &(if width == 4 { 0x14cu16 } else { 0 }).to_le_bytes(),
                )?;
                put(engine, args[2], &0x8664u16.to_le_bytes())?;
            } else {
                put(engine, args[1], &u32::from(width == 4).to_le_bytes())?;
            }
            1
        }
        Call::ModuleFilename(wide) => {
            let module = if args[0] == 0 {
                engine.get_data().apis.modules.primary()
            } else {
                engine
                    .get_data()
                    .apis
                    .modules
                    .modules()
                    .find(|m| m.base == args[0])
            };
            let path = module
                .and_then(|m| m.provenance())
                .map(|p| p.guest_path.clone());
            let Some(path) = path else {
                return Ok(fail(engine, 126));
            };
            let capacity = args[2] as u32 as usize;
            if capacity == 0 {
                return Ok(fail(engine, 122));
            }
            ensure!(capacity <= 32768, "Module filename capacity exceeds bound");
            let encoding = if wide {
                Encoding::Utf16
            } else {
                Encoding::Cp1252
            };
            let bytes = encoding.encode(&path, true);
            let unit = encoding.width();
            let truncated = bytes.len() / unit > capacity;
            let mut output = bytes[..bytes.len().min(capacity * unit)].to_vec();
            if truncated {
                let len = output.len();
                output[len - unit..].fill(0);
                engine.get_data_mut().apis.last_error = 122;
            }
            put(engine, args[1], &output)?;
            if truncated {
                capacity as u64
            } else {
                // A complete name sets NO_ERROR, as on Windows.
                engine.get_data_mut().apis.last_error = 0;
                (bytes.len() / unit - 1) as u64
            }
        }
        Call::ProcessPolicy => {
            if args[0] != max(engine) - 3 {
                return Ok(6);
            }
            if !writable(engine, args[1], 4) {
                87
            } else {
                put(engine, args[1], &[0; 4])?;
                0
            }
        }
        Call::ThreadPriority => {
            if !thread_handle(engine, args[0]) {
                engine.get_data_mut().apis.last_error = 6;
                return Ok(0x7fff_ffff);
            }
            0
        }
        Call::ThreadTimes => {
            if !thread_handle(engine, args[0]) {
                return Ok(fail(engine, 6));
            }
            if (1..5).any(|index| !writable(engine, args[index], 8)) {
                return Ok(fail(engine, 998));
            }
            // The creation time is the emulated wall clock at the call; the
            // thread is alive, so the exit time and both CPU times are zero.
            let created = engine.get_data().clock.utc_filetime;
            put(engine, args[1], &created.to_le_bytes())?;
            for &at in &args[2..5] {
                put(engine, at, &[0; 8])?;
            }
            1
        }
        Call::ProcessVersion => {
            let pid = args[0] as u32;
            if pid != 0 && pid != OWNER as u32 {
                return Ok(fail(engine, if pid == 4 { 5 } else { 87 }));
            }
            let base = engine
                .get_data()
                .apis
                .modules
                .primary()
                .map(|module| module.base)
                .context("process version needs the primary image")?;
            let lfanew = u32::from_le_bytes(read(engine, base + 0x3c, 4)?.try_into().unwrap());
            let version = read(engine, base + u64::from(lfanew) + 0x48, 4)?;
            let major = u16::from_le_bytes([version[0], version[1]]);
            let minor = u16::from_le_bytes([version[2], version[3]]);
            u64::from(u32::from(major) << 16 | u32::from(minor))
        }
        Call::HandleCount => args[0] as u32 as u64,
        Call::PriorityBoost => {
            if !process_access(engine, args[0], 0x200) {
                return Ok(fail(engine, 6));
            }
            1
        }
        Call::ThreadLocale => {
            let lcid = args[0] as u32;
            if lcid >> 16 != 0 || !emumee_core::persona::is_known_windows_langid(lcid as u16) {
                return Ok(fail(engine, 87));
            }
            1
        }
        Call::WerFlags => {
            if !process_access(engine, args[0], 0x400) && !process_access(engine, args[0], 0x1000) {
                engine.get_data_mut().apis.last_error = 6;
                // KERNEL32's x86 export reports the NT status as an HRESULT;
                // the x64 export reports HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE).
                return Ok(if width == 4 { 0xd000_0008 } else { 0x8007_0006 });
            }
            // No WER flags were set: HRESULT_FROM_WIN32(ERROR_NOT_FOUND).
            0x8007_0490
        }
        Call::SListHead => {
            ensure!(writable(engine, args[0], 2 * width as u64), "InitializeSListHead header is not writable");
            put(engine, args[0], &[0; 16][..2 * width])?;
            0
        }
        Call::ThreadDescription => {
            if thread_handle(engine, args[0]) {
                // HRESULT_FROM_NT(STATUS_SUCCESS).
                0x1000_0000
            } else if process_access(engine, args[0], 0) {
                // HRESULT_FROM_NT(STATUS_OBJECT_TYPE_MISMATCH).
                0xd000_0024
            } else {
                // HRESULT_FROM_NT(STATUS_INVALID_HANDLE).
                0xd000_0008
            }
        }
        Call::DebugString => 0,
        // The contained loader searches only its own module catalog, so the
        // DLL directory changes nothing it can observe; Windows accepts any
        // string or NULL here without touching the last error.
        Call::DllDirectory => 1,
        Call::ModuleHandleEx(wide) => {
            const PIN: u64 = 1;
            const UNCHANGED_REFCOUNT: u64 = 2;
            const FROM_ADDRESS: u64 = 4;
            let flags = args[0];
            if flags & !7 != 0
                || flags & (PIN | UNCHANGED_REFCOUNT) == PIN | UNCHANGED_REFCOUNT
                || args[2] == 0
            {
                return Ok(fail(engine, 87));
            }
            // Reference counts are not observable to the guest here: the
            // contained loader never unloads a module the guest still names.
            let handle = if flags & FROM_ADDRESS != 0 {
                let found = engine
                    .get_data()
                    .apis
                    .modules
                    .modules()
                    .find(|m| (m.base..m.base.saturating_add(m.size)).contains(&args[1]))
                    .map(|m| m.base);
                found.unwrap_or_else(|| fail(engine, 126))
            } else {
                let model = if wide {
                    super::Model::ModuleHandleW
                } else {
                    super::Model::ModuleHandleA
                };
                super::providers::call(engine, model, &args[1..2])?
            };
            put(engine, args[2], &handle.to_le_bytes()[..width])?;
            u64::from(handle != 0)
        }
        Call::SessionId => {
            if args[0] as u32 != OWNER as u32 || !writable(engine, args[1], 4) {
                return Ok(fail(engine, 87));
            }
            let session = engine.get_data().apis.persona.model.session_id();
            put(engine, args[1], &session.to_le_bytes())?;
            1
        }
        Call::ProcessorFeature => {
            let leaf1 = engine
                .get_data()
                .cpu
                .profile
                .leaf(1, 0, engine.get_data().cpu.processor);
            let leaf7 = engine
                .get_data()
                .cpu
                .profile
                .leaf(7, 0, engine.get_data().cpu.processor);
            let feature = match args[0] as u32 {
                2 => leaf1[3] & (1 << 8) != 0,
                3 => leaf1[3] & (1 << 23) != 0,
                6 => leaf1[3] & (1 << 25) != 0,
                8 => leaf1[3] & (1 << 4) != 0,
                9 => leaf1[3] & (1 << 6) != 0,
                10 => leaf1[3] & (1 << 26) != 0,
                12 => true,
                13 => leaf1[2] & 1 != 0,
                14 => leaf1[2] & (1 << 13) != 0,
                17 => leaf1[2] & (1 << 26) != 0,
                23 => true,
                28 => leaf1[2] & (1 << 30) != 0,
                36 => leaf1[2] & (1 << 9) != 0,
                37 => leaf1[2] & (1 << 19) != 0,
                38 => leaf1[2] & (1 << 20) != 0,
                39 => leaf1[2] & (1 << 28) != 0,
                40 => leaf7[1] & (1 << 5) != 0,
                _ => false,
            };
            u64::from(feature)
        }
    })
}

/// Retain and attribute bytes the guest wrote into another process's address
/// space. Opt-in with the submitted request's carve configuration, user-mode
/// only, bounded by the single-artifact cap; an all-zero payload is not an
/// artifact. This records what was injected, never that it executed.
pub(super) fn carve_remote_write(
    engine: &mut Unicorn<Trace>,
    target_process_id: u64,
    destination: u64,
    bytes: Vec<u8>,
) {
    if !engine.get_data().carve_executable_regions || engine.get_data().apis.kernel_mode {
        return;
    }
    if bytes.is_empty()
        || bytes.len() > emumee_core::pe_carve::MAX_ARTIFACT_BYTES
        || bytes.iter().all(|byte| *byte == 0)
    {
        return;
    }
    let context = serde_json::json!({
        "transition": "remote_write",
        "guest_base": destination,
        "region_bytes": bytes.len() as u64,
        "target_process_id": target_process_id,
        "capture_boundary": "api_call",
    });
    let context = context.as_object().expect("object literal").clone();
    let _ = emumee_core::artifact_bridge::capture_remote_write(
        &mut engine.get_data_mut().apis.captures,
        bytes,
        "remote_write",
        context,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn user_runtime_getvalue2_preserves_last_error_for_zero_valid_and_invalid_results() {
        for arch in [Architecture::X86, Architecture::X64] {
            let mut engine = crate::new_engine(arch).unwrap();
            let mut observed = Vec::new();
            for fiber in [false, true] {
                for allocated in [false, true] {
                    let index = if allocated {
                        engine
                            .get_data_mut()
                            .apis
                            .user_runtime
                            .slots
                            .allocate(fiber, 1)
                            .unwrap()
                    } else {
                        u32::MAX
                    };
                    engine.get_data_mut().apis.last_error = 0x12345678;
                    let value = invoke(
                        &mut engine,
                        &[index.into()],
                        Call::SlotGet {
                            fiber,
                            preserve_error: true,
                        },
                    )
                    .unwrap();
                    observed.push((value, engine.get_data().apis.last_error));
                }
            }
            drop(engine);
            assert_eq!(observed, vec![(0, 0x12345678); 4], "{arch:?}");
        }
    }
}
