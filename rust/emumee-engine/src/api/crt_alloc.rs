//! Bounded CRT allocations on the existing guest heap planner. Runtime families
//! own distinct heaps; no host allocator, pointer or libc call reaches the guest.
use super::*;
use emumee_core::heap::HeapError;

#[derive(Clone, Copy)]
enum Operation {
    Allocate,
    Zero,
    Free,
}
/// ENOMEM, the only error these exports report through errno.
const ENOMEM: u32 = 12;
#[derive(Clone, Copy)]
pub(super) struct Call {
    family: usize,
    operation: Operation,
}
#[derive(Default)]
pub(super) struct State {
    heaps: [Option<u64>; 2],
}
pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize, T)> {
    let family = match module {
        "msvcrt" => 0,
        "ucrtbase" | "api-ms-win-crt-heap-l1-1-0" => 1,
        _ => return None,
    };
    let name = if family == 1 {
        name.strip_prefix("_o_").unwrap_or(name)
    } else {
        name
    };
    let (operation, count, returns) = match name {
        "malloc" => (Operation::Allocate, 1, T::Pointer),
        "calloc" => (Operation::Zero, 2, T::Pointer),
        "free" => (Operation::Free, 1, T::Void),
        "??2@YAPAXI@Z" if family == 0 => (Operation::Allocate, 1, T::Pointer),
        "??3@YAXPAX@Z" | "??3@YAXPEAX@Z" if family == 0 => (Operation::Free, 1, T::Void),
        _ => return None,
    };
    Some((Call { family, operation }, count, returns))
}
pub(super) fn owns_heap(engine: &Unicorn<Trace>, handle: u64) -> bool {
    engine
        .get_data()
        .apis
        .crt_alloc
        .heaps
        .contains(&Some(handle))
}
pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    ensure!(
        !engine.get_data().apis.kernel_mode,
        "CRT allocation requires a user process"
    );
    if matches!(call.operation, Operation::Free) && args[0] == 0 {
        return Ok(0);
    }
    let size = match call.operation {
        Operation::Zero => args[0].checked_mul(args[1]),
        _ => Some(args[0]),
    };
    // The CRT refuses a larger request itself, so the last error stays as it was.
    let most = match engine.get_data().architecture {
        Architecture::X86 => 0xffff_ffe0,
        Architecture::X64 => 0xffff_ffff_ffff_ffe0,
    };
    let allocates = !matches!(call.operation, Operation::Free);
    let Some(size) = size.filter(|size| !allocates || *size <= most) else {
        return refuse(engine, false);
    };
    let heap = match engine.get_data().apis.crt_alloc.heaps[call.family] {
        Some(heap) => heap,
        None => {
            ensure!(
                !matches!(call.operation, Operation::Free),
                "CRT free has no owned allocation"
            );
            let heap = match engine.get_data_mut().apis.heaps.create(0, 0, 0) {
                Ok(heap) => heap,
                Err(HeapError::Limit) => return refuse(engine, true),
                Err(error) => return Err(error.into()),
            };
            engine.get_data_mut().apis.crt_alloc.heaps[call.family] = Some(heap);
            heap
        }
    };
    let state = &engine.get_data().apis;
    let plan = if matches!(call.operation, Operation::Free) {
        state
            .heaps
            .free(&state.allocations, &state.memory, heap, 0, args[0])
    } else {
        state
            .heaps
            .allocate(&state.allocations, &state.memory, heap, 8, size)
    };
    if matches!(plan, Err(HeapError::Limit)) {
        return refuse(engine, true);
    }
    heap::finish(engine, plan, false)
}
/// A failed allocation is NULL with ENOMEM. The heap's own refusal also leaves
/// ERROR_NOT_ENOUGH_MEMORY.
fn refuse(engine: &mut Unicorn<Trace>, by_heap: bool) -> Result<u64> {
    crt_stdio::set_errno(engine, ENOMEM)?;
    if by_heap {
        engine.get_data_mut().apis.last_error = 8;
    }
    Ok(0)
}
