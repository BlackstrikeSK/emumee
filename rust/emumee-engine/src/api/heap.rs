//! Apply guest heap plans; never call a host allocator or expose a host pointer.
use super::*;
use emumee_core::heap::{HeapError, PROCESS_HEAP, Plan};
/// ERROR_INVALID_HANDLE: the process heap cannot be destroyed.
const INVALID_HANDLE: u32 = 6;
#[derive(Clone, Copy)]
pub(super) enum Call {
    Process,
    Create,
    Allocate,
    Reallocate,
    Size,
    Free,
    Destroy,
}
/// Allocate `size` bytes on the process heap and return the guest address, for
/// owned models (BSTR, CoTaskMem, UUID strings) that hand the guest memory.
pub(super) fn alloc(engine: &mut Unicorn<Trace>, size: u64) -> Result<u64> {
    let state = &engine.get_data().apis;
    let plan = state
        .heaps
        .allocate(&state.allocations, &state.memory, PROCESS_HEAP, 0, size);
    finish(engine, plan, false)
}

/// Resize a process-heap allocation handed out by [`alloc`].
pub(super) fn realloc(engine: &mut Unicorn<Trace>, address: u64, size: u64) -> Result<u64> {
    if address == 0 {
        return alloc(engine, size);
    }
    let state = &engine.get_data().apis;
    let plan = state.heaps.reallocate(
        &state.allocations,
        &state.memory,
        PROCESS_HEAP,
        0,
        address,
        size,
    );
    finish(engine, plan, false)
}

/// The usable size of a process-heap allocation.
pub(super) fn size_of(engine: &Unicorn<Trace>, address: u64) -> Result<u64> {
    Ok(engine.get_data().apis.heaps.size(PROCESS_HEAP, 0, address)?)
}

/// Free a process-heap allocation handed out by [`alloc`]. A null address is a
/// no-op, as the allocator's own free contracts allow.
pub(super) fn release(engine: &mut Unicorn<Trace>, address: u64) -> Result<()> {
    if address == 0 {
        return Ok(());
    }
    let state = &engine.get_data().apis;
    let plan = state
        .heaps
        .free(&state.allocations, &state.memory, PROCESS_HEAP, 0, address);
    finish(engine, plan, false)?;
    Ok(())
}

pub(super) fn finish(
    engine: &mut Unicorn<Trace>,
    result: std::result::Result<Plan, HeapError>,
    set_error: bool,
) -> Result<u64> {
    let plan = match result {
        Ok(plan) => plan,
        Err(HeapError::Limit) => {
            if set_error {
                engine.get_data_mut().apis.last_error = 8;
            }
            return Ok(0);
        }
        Err(error) => return Err(error.into()),
    };
    let copy = if let Some((source, target, size)) = plan.copy {
        Some((target, read(engine, source, size)?))
    } else {
        None
    };
    let result = allocation::apply(engine, plan.memory)?;
    if let Some((target, data)) = copy {
        if !data.is_empty() {
            crate::cpu::write(engine, target, &data)?;
        }
    }
    if let Some((start, size)) = plan.zero {
        let block = [0u8; 4096];
        let mut offset = 0;
        while offset < size {
            let count = (size - offset).min(4096);
            crate::cpu::write(engine, start + offset, &block[..count as usize])?;
            offset += count;
        }
    }
    engine.get_data_mut().apis.heaps = plan.state;
    Ok(result)
}
pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    ensure!(
        !engine.get_data().apis.kernel_mode,
        "User heap API is outside the kernel target profile"
    );
    if !matches!(call, Call::Process | Call::Create) {
        ensure!(
            !crt_alloc::owns_heap(engine, args[0]),
            "Win32 heap API cannot mutate CRT-owned heap state"
        );
    }
    match call {
        Call::Process => Ok(PROCESS_HEAP),
        Call::Create => {
            match engine
                .get_data_mut()
                .apis
                .heaps
                .create(args[0] as u32, args[1], args[2])
            {
                Ok(handle) => Ok(handle),
                Err(HeapError::Limit) => {
                    engine.get_data_mut().apis.last_error = 8;
                    Ok(0)
                }
                Err(error) => Err(error.into()),
            }
        }
        Call::Size => Ok(engine
            .get_data()
            .apis
            .heaps
            .size(args[0], args[1] as u32, args[2])?),
        Call::Allocate => {
            let state = &engine.get_data().apis;
            let plan = state.heaps.allocate(
                &state.allocations,
                &state.memory,
                args[0],
                args[1] as u32,
                args[2],
            );
            // A failed allocation reports ERROR_NOT_ENOUGH_MEMORY.
            finish(engine, plan, true)
        }
        Call::Reallocate => {
            if args[2] == 0 {
                // Windows returns NULL for a null block and clears the last error.
                engine.get_data_mut().apis.last_error = 0;
                return Ok(0);
            }
            let state = &engine.get_data().apis;
            let plan = state.heaps.reallocate(
                &state.allocations,
                &state.memory,
                args[0],
                args[1] as u32,
                args[2],
                args[3],
            );
            finish(engine, plan, true)
        }
        Call::Free => {
            let state = &engine.get_data().apis;
            let plan = state.heaps.free(
                &state.allocations,
                &state.memory,
                args[0],
                args[1] as u32,
                args[2],
            );
            finish(engine, plan, true)
        }
        Call::Destroy => {
            if args[0] == 0 {
                return Ok(1);
            }
            if args[0] == PROCESS_HEAP {
                engine.get_data_mut().apis.last_error = INVALID_HANDLE;
                return Ok(0);
            }
            let state = &engine.get_data().apis;
            let plan = state
                .heaps
                .destroy(&state.allocations, &state.memory, args[0]);
            finish(engine, plan, true)
        }
    }
}
