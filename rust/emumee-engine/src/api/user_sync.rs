//! Win32 dispatcher APIs over guest-owned objects and virtual time.
use super::*;
use emumee_core::user_sync::{Object, TimerApc};

#[derive(Clone, Copy)]
pub(super) enum Call {
    Create(u8, bool),
    /// `CreateMutexEx` and `CreateWaitableTimerEx`: flags and access follow the name.
    CreateEx(u8, bool),
    Open(u8, bool),
    SetTimer,
    CancelTimer,
    Event(bool),
    MutexRelease,
    SemaphoreRelease,
    Wait(bool, bool),
    Sleep(bool),
}
pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize, T)> {
    if !matches!(module, "kernel32" | "kernelbase") && !module.starts_with("api-ms-win-core-synch-")
    {
        return None;
    }
    Some(match name {
        "CreateEventA" | "CreateEventW" => (Call::Create(0, name.ends_with('W')), 4, T::Pointer),
        "CreateMutexA" | "CreateMutexW" => (Call::Create(1, name.ends_with('W')), 3, T::Pointer),
        "CreateSemaphoreA" | "CreateSemaphoreW" => {
            (Call::Create(2, name.ends_with('W')), 4, T::Pointer)
        }
        "CreateWaitableTimerA" | "CreateWaitableTimerW" => {
            (Call::Create(3, name.ends_with('W')), 3, T::Pointer)
        }
        "CreateMutexExA" | "CreateMutexExW" => {
            (Call::CreateEx(1, name.ends_with('W')), 4, T::Pointer)
        }
        "CreateWaitableTimerExA" | "CreateWaitableTimerExW" => {
            (Call::CreateEx(3, name.ends_with('W')), 4, T::Pointer)
        }
        "OpenWaitableTimerA" | "OpenWaitableTimerW" => {
            (Call::Open(3, name.ends_with('W')), 3, T::Pointer)
        }
        "SetWaitableTimer" => (Call::SetTimer, 6, T::U32),
        "CancelWaitableTimer" => (Call::CancelTimer, 1, T::U32),
        "OpenEventA" | "OpenEventW" => (Call::Open(0, name.ends_with('W')), 3, T::Pointer),
        "OpenMutexA" | "OpenMutexW" => (Call::Open(1, name.ends_with('W')), 3, T::Pointer),
        "OpenSemaphoreA" | "OpenSemaphoreW" => (Call::Open(2, name.ends_with('W')), 3, T::Pointer),
        "SetEvent" => (Call::Event(true), 1, T::U32),
        "ResetEvent" => (Call::Event(false), 1, T::U32),
        "ReleaseMutex" => (Call::MutexRelease, 1, T::U32),
        "ReleaseSemaphore" => (Call::SemaphoreRelease, 3, T::U32),
        "WaitForSingleObject" => (Call::Wait(false, false), 2, T::U32),
        "WaitForSingleObjectEx" => (Call::Wait(false, true), 3, T::U32),
        "WaitForMultipleObjects" => (Call::Wait(true, false), 4, T::U32),
        "WaitForMultipleObjectsEx" => (Call::Wait(true, true), 5, T::U32),
        "Sleep" => (Call::Sleep(false), 1, T::U32),
        "SleepEx" => (Call::Sleep(true), 2, T::U32),
        _ => return None,
    })
}
fn fail(engine: &mut Unicorn<Trace>, error: u32, value: u64) -> u64 {
    engine.get_data_mut().apis.last_error = error;
    value
}
fn object(kind: u8) -> Object {
    match kind {
        0 => Object::Event {
            manual: false,
            signaled: false,
        },
        1 => Object::Mutex {
            owner: None,
            recursion: 0,
            abandoned: false,
        },
        2 => Object::Semaphore {
            count: 0,
            maximum: 1,
        },
        _ => timer(false),
    }
}
fn timer(manual: bool) -> Object {
    Object::Timer {
        manual,
        signaled: false,
        due: None,
        period: 0,
        apc: None,
    }
}
/// An empty name creates an unnamed object, as a null one does.
fn object_name(engine: &Unicorn<Trace>, address: u64, wide: bool) -> Result<Option<String>> {
    if address == 0 {
        return Ok(None);
    }
    Ok(Some(files::path(engine, address, wide)?).filter(|name| !name.is_empty()))
}
/// Create or open `value`; `access` is the Ex form's request (the plain forms get full access).
fn create(
    engine: &mut Unicorn<Trace>,
    value: Object,
    name: Option<String>,
    inherit: bool,
    access: Option<u32>,
) -> Result<u64> {
    let state = &mut engine.get_data_mut().apis.user_sync;
    let (handle, exists) = match state.create(value, name) {
        Ok(created) => created,
        Err(error) => return Ok(fail(engine, error, 0)),
    };
    if let Some(access) = access
        && let Err(error) = state.request(handle, access, !exists)
    {
        state.close(handle);
        return Ok(fail(engine, error, 0));
    }
    state
        .set_flags(handle, 1, u32::from(inherit))
        .map_err(|e| anyhow::anyhow!("New synchronization handle flags: {e}"))?;
    engine.get_data_mut().apis.last_error = if exists { 183 } else { 0 };
    Ok(handle)
}
/// Signal the timers that are due and queue their completion routines.
pub(super) fn expire_timers(engine: &mut Unicorn<Trace>) -> Result<()> {
    engine.get_data_mut().clock.flush_cycles()?;
    let (now, utc) = {
        let clock = &engine.get_data().clock;
        (clock.qpc(), clock.utc_filetime)
    };
    let expired = engine
        .get_data_mut()
        .apis
        .user_sync
        .expire_timers(now);
    for expiry in expired {
        // The routine receives the UTC time at which its timer was signaled.
        let time = utc.saturating_sub(now - expiry.due);
        ensure!(
            user_threads::scheduling::queue_timer_apc(engine, &expiry, time),
            "Waitable timer completion queue is full"
        );
    }
    Ok(())
}
pub(super) fn security_attributes(
    engine: &Unicorn<Trace>,
    address: u64,
) -> std::result::Result<bool, u32> {
    if address == 0 {
        return Ok(false);
    }
    let size = if engine.get_data().architecture == Architecture::X64 {
        24
    } else {
        12
    };
    // Windows ignores nLength; only the inherit flag (and descriptor) are read.
    let bytes = read(engine, address, size).map_err(|_| 998u32)?;
    let at = if size == 24 { 16 } else { 8 };
    Ok(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 0)
}
pub(super) fn invoke(engine: &mut Unicorn<Trace>, call: Call, args: &[u64]) -> Result<u64> {
    let thread = user_threads::current_id(engine);
    match call {
        Call::Create(kind, wide) => {
            let inherit = match security_attributes(engine, args[0]) {
                Ok(v) => v,
                Err(e) => return Ok(fail(engine, e, 0)),
            };
            let name_at = args[if matches!(kind, 1 | 3) { 2 } else { 3 }];
            let name = object_name(engine, name_at, wide)?;
            let value = match kind {
                0 => Object::Event {
                    manual: args[1] != 0,
                    signaled: args[2] != 0,
                },
                1 => Object::Mutex {
                    owner: (args[1] != 0).then_some(thread),
                    recursion: u32::from(args[1] != 0),
                    abandoned: false,
                },
                3 => timer(args[1] != 0),
                _ => {
                    if args[2] as u32 == 0
                        || args[2] as u32 > i32::MAX as u32
                        || args[1] as u32 > args[2] as u32
                    {
                        return Ok(fail(engine, 87, 0));
                    }
                    Object::Semaphore {
                        count: args[1] as u32,
                        maximum: args[2] as u32,
                    }
                }
            };
            create(engine, value, name, inherit, None)
        }
        Call::CreateEx(kind, wide) => {
            let inherit = match security_attributes(engine, args[0]) {
                Ok(v) => v,
                Err(e) => return Ok(fail(engine, e, 0)),
            };
            let flags = args[2] as u32;
            let name = object_name(engine, args[1], wide)?;
            let value = if kind == 1 {
                // CREATE_MUTEX_INITIAL_OWNER is the only flag.
                if flags & !1 != 0 {
                    return Ok(fail(engine, 87, 0));
                }
                Object::Mutex {
                    owner: (flags != 0).then_some(thread),
                    recursion: flags,
                    abandoned: false,
                }
            } else {
                // Manual reset (1) and high resolution (2); a high-resolution timer has no name.
                if flags & !3 != 0 || flags & 2 != 0 && name.is_some() {
                    return Ok(fail(engine, 87, 0));
                }
                timer(flags & 1 != 0)
            };
            create(engine, value, name, inherit, Some(args[3] as u32))
        }
        Call::Open(kind, wide) => {
            if args[2] == 0 {
                return Ok(fail(engine, 87, 0));
            }
            let name = files::path(engine, args[2], wide)?;
            if name.is_empty() {
                return Ok(fail(engine, 6, 0));
            }
            Ok(
                match engine
                    .get_data_mut()
                    .apis
                    .user_sync
                    .open(&name, &object(kind))
                {
                    Ok(handle) => {
                        // A found object opened for no access at all is refused.
                        let restricted = engine
                            .get_data_mut()
                            .apis
                            .user_sync
                            .request(handle, args[0] as u32, false);
                        if let Err(e) = restricted {
                            engine.get_data_mut().apis.user_sync.close(handle);
                            return Ok(fail(engine, e, 0));
                        }
                        engine
                            .get_data_mut()
                            .apis
                            .user_sync
                            .set_flags(handle, 1, u32::from(args[1] != 0))
                            .map_err(|e| {
                                anyhow::anyhow!("Opened synchronization handle flags: {e}")
                            })?;
                        handle
                    }
                    Err(error) => fail(engine, error, 0),
                },
            )
        }
        Call::Event(set) => Ok(
            match engine.get_data_mut().apis.user_sync.event(args[0], set) {
                Ok(()) => 1,
                Err(error) => fail(engine, error, 0),
            },
        ),
        Call::SetTimer => {
            let period = args[2] as u32;
            if args[1] == 0 || period > i32::MAX as u32 {
                return Ok(fail(engine, 87, 0));
            }
            let due = i64::from_le_bytes(read(engine, args[1], 8)?.try_into().unwrap());
            engine.get_data_mut().clock.flush_cycles()?;
            let (now, utc) = {
                let clock = &engine.get_data().clock;
                (clock.qpc(), clock.utc_filetime)
            };
            // Negative is relative; anything else is an absolute UTC time, already due when past.
            let delay = if due < 0 {
                due.unsigned_abs()
            } else {
                (due as u64).saturating_sub(utc)
            };
            let apc = (args[3] != 0).then_some(TimerApc {
                thread,
                target: args[3],
                argument: args[4],
            });
            match engine.get_data_mut().apis.user_sync.set_timer(
                args[0],
                now.saturating_add(delay),
                u64::from(period) * 10_000,
                apc,
            ) {
                Ok(timer) => {
                    user_threads::scheduling::cancel_timer_apc(engine, timer);
                    expire_timers(engine)?;
                    engine.get_data_mut().apis.last_error = 0;
                    Ok(1)
                }
                Err(error) => Ok(fail(engine, error, 0)),
            }
        }
        Call::CancelTimer => {
            // A timer already due keeps its signal; only its queued routine is dropped.
            expire_timers(engine)?;
            match engine.get_data_mut().apis.user_sync.cancel_timer(args[0]) {
                Ok(timer) => {
                    user_threads::scheduling::cancel_timer_apc(engine, timer);
                    Ok(1)
                }
                Err(error) => Ok(fail(engine, error, 0)),
            }
        }
        Call::MutexRelease => Ok(
            match engine
                .get_data_mut()
                .apis
                .user_sync
                .release_mutex(args[0], thread)
            {
                Ok(()) => 1,
                Err(error) => fail(engine, error, 0),
            },
        ),
        Call::SemaphoreRelease => {
            if args[2] != 0 && require(engine, args[2], 4, P::WRITE).is_err() {
                return Ok(fail(engine, 998, 0));
            }
            match engine
                .get_data_mut()
                .apis
                .user_sync
                .release_semaphore(args[0], args[1] as u32)
            {
                Ok(previous) => {
                    if args[2] != 0 {
                        crate::cpu::write(engine, args[2], &previous.to_le_bytes())?;
                    }
                    Ok(1)
                }
                Err(error) => Ok(fail(engine, error, 0)),
            }
        }
        Call::Wait(many, extended) => {
            let alertable = extended && args[if many { 4 } else { 2 }] != 0;
            let (handles, all, timeout, argc) = if many {
                let count = args[0] as u32 as usize;
                if count == 0 || count > emumee_core::user_sync::MAX_WAIT {
                    return Ok(fail(engine, 87, u32::MAX as u64));
                }
                let width = engine.get_data().architecture.width();
                let bytes = match read(engine, args[1], (count * width) as u64) {
                    Ok(bytes) => bytes,
                    Err(_) => return Ok(fail(engine, 998, u32::MAX as u64)),
                };
                let handles = bytes
                    .chunks_exact(width)
                    .map(|b| {
                        let mut value = [0; 8];
                        value[..width].copy_from_slice(b);
                        u64::from_le_bytes(value)
                    })
                    .collect::<Vec<_>>();
                (
                    handles,
                    args[2] != 0,
                    args[3] as u32,
                    if extended { 5 } else { 4 },
                )
            } else {
                (
                    vec![args[0]],
                    false,
                    args[1] as u32,
                    if extended { 3 } else { 2 },
                )
            };
            if !many {
                let width = engine.get_data().architecture.width();
                let mask = if width == 8 { u64::MAX } else { u64::from(u32::MAX) };
                // The current process and thread pseudo handles are never signaled while the caller runs.
                if args[0] & mask == mask || args[0] & mask == mask - 1 {
                    ensure!(
                        timeout == 0,
                        "Waiting on the current process or thread with a timeout is not modeled"
                    );
                    return Ok(0x102);
                }
            }
            if let Err(error) = user_threads::wait_access(engine, &handles, all) {
                return Ok(fail(engine, error, u32::MAX as u64));
            }
            expire_timers(engine)?;
            // A queued routine ends an alertable wait before a signaled object does.
            if alertable && user_threads::scheduling::apc_queued(engine, thread) {
                return user_threads::scheduling::alertable_wait(
                    engine,
                    user_threads::Wait::Objects { handles, all },
                    timeout,
                    argc,
                    alertable,
                );
            }
            let external = user_threads::scheduling::external(engine);
            match engine
                .get_data_mut()
                .apis
                .user_sync
                .wait(&handles, all, thread, &external)
            {
                Err(error) => Ok(fail(engine, error, u32::MAX as u64)),
                Ok(Some(value)) => Ok(value as u64),
                Ok(None) if timeout == 0 => Ok(0x102),
                Ok(None) => user_threads::scheduling::alertable_wait(
                    engine,
                    user_threads::Wait::Objects { handles, all },
                    timeout,
                    argc,
                    alertable,
                ),
            }
        }
        Call::Sleep(extended) => {
            let alertable = extended && args[1] != 0;
            if engine.get_data().apis.user_bootstrap.is_none() {
                engine
                    .get_data_mut()
                    .clock
                    .advance_milliseconds(args[0] as u32)?;
                return Ok(0);
            }
            user_threads::scheduling::alertable_wait(
                engine,
                user_threads::Wait::Sleep,
                args[0] as u32,
                if extended { 2 } else { 1 },
                alertable,
            )
        }
    }
}
