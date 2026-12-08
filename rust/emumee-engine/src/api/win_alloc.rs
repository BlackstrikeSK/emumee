//! Win32 Global/Local wrappers, heap validation and address-range predicates.
//! Everything here reuses the existing process heap and private reservation
//! models; no host allocator, host pointer or host probe reaches the guest.
use super::*;
use anyhow::Context;
use emumee_core::{heap::PROCESS_HEAP, virtual_memory as vm};

/// GMEM_VALID_FLAGS: other allocation bits fail with ERROR_INVALID_PARAMETER.
const VALID_FLAGS: u64 = 0x7f72;
const MOVEABLE: u64 = 0x2;
const ZEROINIT: u64 = 0x40;
const MODIFY: u64 = 0x80;
const DISCARDABLE: u64 = 0x100;

/// A moveable Global/Local block. Its handle points at the pointer field of
/// a handle-table entry, as on Windows, so `*(void **)handle` is the block.
#[derive(Clone, Debug)]
struct Moveable {
    /// The heap block holding the handle-table entry.
    entry: u64,
    /// The data block, or 0 once the block is discarded (zero bytes).
    block: u64,
    locks: u32,
}
#[derive(Default)]
pub(crate) struct State {
    moveable: BTreeMap<u64, Moveable>,
}
/// What a Global/Local handle names.
enum Target {
    Fixed(u64),
    Moveable(u64, Moveable),
    Unknown,
}
fn target(engine: &Unicorn<Trace>, handle: u64) -> Target {
    if let Some(entry) = engine.get_data().apis.win_alloc.moveable.get(&handle) {
        return Target::Moveable(handle, entry.clone());
    }
    if handle != 0 && block(engine, handle).is_some() && !is_entry(engine, handle) {
        return Target::Fixed(handle);
    }
    Target::Unknown
}
/// Handle-table entries are heap blocks but not Global/Local blocks.
fn is_entry(engine: &Unicorn<Trace>, address: u64) -> bool {
    engine
        .get_data()
        .apis
        .win_alloc
        .moveable
        .values()
        .any(|entry| entry.entry == address)
}
fn heap_allocate(engine: &mut Unicorn<Trace>, flags: u32, size: u64) -> Result<u64> {
    let state = &engine.get_data().apis;
    let plan = state.heaps.allocate(
        &state.allocations,
        &state.memory,
        PROCESS_HEAP,
        flags,
        size,
    );
    heap::finish(engine, plan, true)
}
fn heap_free(engine: &mut Unicorn<Trace>, address: u64) -> Result<()> {
    crt_startup::require_allocation_change(engine, address, 1)?;
    let state = &engine.get_data().apis;
    let plan = state
        .heaps
        .free(&state.allocations, &state.memory, PROCESS_HEAP, 0, address);
    heap::finish(engine, plan, true)?;
    Ok(())
}
fn set_entry(engine: &mut Unicorn<Trace>, handle: u64, block: u64) -> Result<()> {
    let width = engine.get_data().architecture.width();
    crate::cpu::write(engine, handle, &block.to_le_bytes()[..width])?;
    engine
        .get_data_mut()
        .apis
        .win_alloc
        .moveable
        .get_mut(&handle)
        .context("moveable entry")?
        .block = block;
    Ok(())
}
/// IsBadStringPtr scans at most this many characters before stopping explicitly.
const MAX_SCAN: u64 = 1 << 20;

#[derive(Clone, Copy)]
pub(super) enum Call {
    Alloc,
    Free,
    Size,
    Flags,
    Handle,
    Lock,
    Unlock,
    Reallocate,
    Validate,
    RtlSize,
    SetInformation,
    Query,
    AllocExNuma,
    Bad(bool),
    BadString(bool),
}
pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize, T)> {
    let heap_set = matches!(
        module,
        "kernel32" | "kernelbase" | "api-ms-win-core-heap-l1-1-0"
    );
    Some(match (module, name) {
        ("kernel32" | "kernelbase", "GlobalAlloc" | "LocalAlloc") => (Call::Alloc, 2, T::Pointer),
        ("kernel32" | "kernelbase", "GlobalFree" | "LocalFree") => (Call::Free, 1, T::Pointer),
        ("kernel32" | "kernelbase", "GlobalSize" | "LocalSize") => (Call::Size, 1, T::Pointer),
        ("kernel32" | "kernelbase", "GlobalFlags" | "LocalFlags") => (Call::Flags, 1, T::U32),
        ("kernel32" | "kernelbase", "GlobalHandle" | "LocalHandle") => {
            (Call::Handle, 1, T::Pointer)
        }
        ("kernel32" | "kernelbase", "GlobalLock" | "LocalLock") => (Call::Lock, 1, T::Pointer),
        ("kernel32" | "kernelbase", "GlobalUnlock" | "LocalUnlock") => (Call::Unlock, 1, T::U32),
        ("kernel32" | "kernelbase", "LocalReAlloc") => (Call::Reallocate, 3, T::Pointer),
        ("kernel32" | "kernelbase", "HeapSetInformation") => (Call::SetInformation, 4, T::U32),
        ("kernel32" | "kernelbase", "VirtualQuery") => (Call::Query, 3, T::Pointer),
        ("kernel32" | "kernelbase", "VirtualAllocExNuma") => (Call::AllocExNuma, 6, T::Pointer),
        ("kernel32" | "kernelbase", "IsBadReadPtr") => (Call::Bad(false), 2, T::U32),
        ("kernel32" | "kernelbase", "IsBadWritePtr") => (Call::Bad(true), 2, T::U32),
        ("kernel32" | "kernelbase", "IsBadStringPtrA") => (Call::BadString(false), 2, T::U32),
        ("kernel32" | "kernelbase", "IsBadStringPtrW") => (Call::BadString(true), 2, T::U32),
        (_, "HeapValidate") if heap_set => (Call::Validate, 3, T::U32),
        ("ntdll", "RtlSizeHeap") => (Call::RtlSize, 3, T::Pointer),
        _ => return None,
    })
}
fn invalid_size(engine: &Unicorn<Trace>) -> u64 {
    match engine.get_data().architecture {
        Architecture::X86 => u32::MAX as u64,
        _ => u64::MAX,
    }
}
/// The size of a live process-heap block, or nothing for every other value.
fn block(engine: &Unicorn<Trace>, handle: u64) -> Option<u64> {
    engine
        .get_data()
        .apis
        .heaps
        .size(PROCESS_HEAP, 0, handle)
        .ok()
}
fn fail(engine: &mut Unicorn<Trace>, error: u32, value: u64) -> Result<u64> {
    engine.get_data_mut().apis.last_error = error;
    Ok(value)
}
fn mapped(engine: &Unicorn<Trace>, address: u64) -> bool {
    engine.get_data().apis.memory.allows(address, 1, P::READ)
}
fn block_size(engine: &Unicorn<Trace>, address: u64) -> u64 {
    block(engine, address).unwrap_or(0)
}
fn accessible(engine: &Unicorn<Trace>, address: u64, size: u64, write: bool) -> bool {
    address != 0
        && address.checked_add(size).is_some()
        && engine
            .get_data()
            .apis
            .memory
            .allows(address, size, if write { P::RW } else { P::READ })
}
fn mbi_size(engine: &Unicorn<Trace>) -> u64 {
    if engine.get_data().architecture == Architecture::X86 {
        28
    } else {
        48
    }
}
/// MEMORY_BASIC_INFORMATION exactly as Windows lays it out, including the two
/// x64 alignment holes, so compiler-produced callers see the size they expect.
fn encode(engine: &Unicorn<Trace>, query: &vm::Query) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(48);
    if engine.get_data().architecture == Architecture::X86 {
        for value in [query.base, query.allocation_base] {
            bytes.extend((value as u32).to_le_bytes());
        }
        bytes.extend(query.allocation_protect.to_le_bytes());
        bytes.extend((query.size as u32).to_le_bytes());
        for value in [query.state, query.protect, query.kind] {
            bytes.extend(value.to_le_bytes());
        }
    } else {
        for value in [query.base, query.allocation_base] {
            bytes.extend(value.to_le_bytes());
        }
        bytes.extend(query.allocation_protect.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(query.size.to_le_bytes());
        for value in [query.state, query.protect, query.kind] {
            bytes.extend(value.to_le_bytes());
        }
        bytes.extend(0u32.to_le_bytes());
    }
    bytes
}
/// Stops at the terminator, as Windows does, instead of demanding that the whole
/// character maximum be readable. Work stays bounded by MAX_SCAN characters.
fn bad_string(engine: &Unicorn<Trace>, address: u64, maximum: u64, wide: bool) -> Result<u64> {
    let width = if wide { 2 } else { 1 };
    // A zero maximum reads nothing, so even a null string is good.
    if maximum == 0 {
        return Ok(0);
    }
    if address == 0 {
        return Ok(1);
    }
    ensure!(
        maximum <= MAX_SCAN,
        "IsBadStringPtr character maximum {maximum} exceeds bounded work"
    );
    for index in 0..maximum {
        let Some(at) = address.checked_add(index * width) else {
            return Ok(1);
        };
        if !accessible(engine, at, width, false) {
            return Ok(1);
        }
        if read(engine, at, width)?.iter().all(|byte| *byte == 0) {
            return Ok(0);
        }
    }
    Ok(0)
}
pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    ensure!(
        !engine.get_data().apis.kernel_mode,
        "Win32 allocation APIs are outside the kernel target profile"
    );
    match call {
        Call::Alloc => {
            if args[0] & !VALID_FLAGS != 0 {
                return fail(engine, 87, 0);
            }
            ensure!(
                args[0] & DISCARDABLE == 0,
                "Global/Local discardable allocation flags 0x{:x} are not modeled",
                args[0]
            );
            let zero = if args[0] & ZEROINIT != 0 { 8 } else { 0 };
            if args[0] & MOVEABLE == 0 {
                // Success leaves the last error untouched.
                return heap_allocate(engine, zero, args[1]);
            }
            let block = if args[1] == 0 {
                0
            } else {
                match heap_allocate(engine, zero, args[1])? {
                    0 => return Ok(0),
                    block => block,
                }
            };
            let width = engine.get_data().architecture.width() as u64;
            let entry = heap_allocate(engine, 8, 2 * width)?;
            if entry == 0 {
                if block != 0 {
                    heap_free(engine, block)?;
                }
                return Ok(0);
            }
            let handle = entry + width;
            engine.get_data_mut().apis.win_alloc.moveable.insert(
                handle,
                Moveable {
                    entry,
                    block,
                    locks: 0,
                },
            );
            set_entry(engine, handle, block)?;
            Ok(handle)
        }
        Call::Free => match target(engine, args[0]) {
            _ if args[0] == 0 => Ok(0),
            Target::Fixed(block) => {
                heap_free(engine, block)?;
                Ok(0)
            }
            // A locked block is freed too; Global/LocalFree return NULL.
            Target::Moveable(handle, entry) => {
                if entry.block != 0 {
                    heap_free(engine, entry.block)?;
                }
                heap_free(engine, entry.entry)?;
                engine.get_data_mut().apis.win_alloc.moveable.remove(&handle);
                Ok(0)
            }
            // Mapped memory that is no Global/Local block (another heap's
            // block, an interior or CRT-owned pointer) keeps the explicit
            // heap refusal; an unmapped value is an invalid handle.
            Target::Unknown if mapped(engine, args[0]) => {
                heap_free(engine, args[0])?;
                Ok(0)
            }
            Target::Unknown => fail(engine, 6, args[0]),
        },
        Call::Reallocate => {
            let flags = args[2];
            let (size, zero) = (args[1], if flags & ZEROINIT != 0 { 8 } else { 0 });
            match target(engine, args[0]) {
                _ if args[0] == 0 => fail(engine, 8, 0),
                Target::Unknown => fail(engine, 6, 0),
                // LMEM_MODIFY changes only the block's attributes.
                _ if flags & MODIFY != 0 => Ok(args[0]),
                Target::Fixed(block) => {
                    // Without LMEM_MOVEABLE a fixed block may not be relocated.
                    let in_place = if flags & MOVEABLE != 0 { 0 } else { 0x10 };
                    let state = &engine.get_data().apis;
                    let plan = state.heaps.reallocate(
                        &state.allocations,
                        &state.memory,
                        PROCESS_HEAP,
                        zero | in_place,
                        block,
                        size,
                    );
                    heap::finish(engine, plan, true)
                }
                Target::Moveable(handle, entry) => {
                    let block = if entry.block == 0 {
                        if size == 0 {
                            0
                        } else {
                            heap_allocate(engine, zero, size)?
                        }
                    } else {
                        let state = &engine.get_data().apis;
                        let plan = state.heaps.reallocate(
                            &state.allocations,
                            &state.memory,
                            PROCESS_HEAP,
                            zero,
                            entry.block,
                            size,
                        );
                        heap::finish(engine, plan, true)?
                    };
                    if block == 0 && size != 0 {
                        return Ok(0);
                    }
                    set_entry(engine, handle, block)?;
                    Ok(handle)
                }
            }
        }
        Call::Size => match target(engine, args[0]) {
            Target::Fixed(block) => Ok(block_size(engine, block)),
            Target::Moveable(_, entry) if entry.block == 0 => Ok(0),
            Target::Moveable(_, entry) => Ok(block_size(engine, entry.block)),
            Target::Unknown => fail(engine, 6, 0),
        },
        // GlobalFlags: the lock count in the low byte, GMEM_DISCARDED for a
        // discarded block and GMEM_INVALID_HANDLE for everything else.
        Call::Flags => match target(engine, args[0]) {
            Target::Fixed(_) => Ok(0),
            Target::Moveable(_, entry) => {
                Ok(u64::from(entry.locks.min(0xff)) | if entry.block == 0 { 0x4000 } else { 0 })
            }
            Target::Unknown => fail(engine, 6, 0x8000),
        },
        Call::Handle => {
            if let Some((handle, _)) = engine
                .get_data()
                .apis
                .win_alloc
                .moveable
                .iter()
                .find(|(_, entry)| entry.block != 0 && entry.block == args[0])
            {
                return Ok(*handle);
            }
            match target(engine, args[0]) {
                Target::Fixed(block) => Ok(block),
                Target::Moveable(handle, _) => Ok(handle),
                Target::Unknown => fail(engine, 6, 0),
            }
        }
        Call::Lock => match target(engine, args[0]) {
            _ if args[0] == 0 => Ok(0),
            Target::Fixed(block) => Ok(block),
            Target::Moveable(_, entry) if entry.block == 0 => fail(engine, 157, 0),
            Target::Moveable(handle, entry) => {
                engine
                    .get_data_mut()
                    .apis
                    .win_alloc
                    .moveable
                    .get_mut(&handle)
                    .context("moveable entry")?
                    .locks += 1;
                Ok(entry.block)
            }
            Target::Unknown => fail(engine, 6, 0),
        },
        Call::Unlock => match target(engine, args[0]) {
            _ if args[0] == 0 => Ok(1),
            Target::Fixed(_) => Ok(1),
            Target::Moveable(_, entry) if entry.locks == 0 => fail(engine, 158, 0),
            Target::Moveable(handle, _) => {
                let entry = engine
                    .get_data_mut()
                    .apis
                    .win_alloc
                    .moveable
                    .get_mut(&handle)
                    .context("moveable entry")?;
                entry.locks -= 1;
                if entry.locks == 0 {
                    // The last unlock returns FALSE with NO_ERROR.
                    return fail(engine, 0, 0);
                }
                Ok(1)
            }
            Target::Unknown => fail(engine, 6, 0),
        },
        Call::Validate => {
            let [heap, flags, address] = [args[0], args[1], args[2]];
            let readable = address == 0 || accessible(engine, address, 1, false);
            Ok(u64::from(
                readable
                    && engine
                        .get_data()
                        .apis
                        .heaps
                        .validate(heap, flags as u32, address),
            ))
        }
        Call::RtlSize => {
            let address = args[2];
            let size = engine
                .get_data()
                .apis
                .heaps
                .any_size(args[0], args[1] as u32, address);
            Ok(size
                .filter(|_| accessible(engine, address, 1, false))
                .unwrap_or_else(|| invalid_size(engine)))
        }
        // The synthetic heaps carry no compatibility, corruption-termination or
        // resource-optimization state, so a recognized request changes nothing.
        Call::SetInformation => {
            let known = match args[1] {
                0 => args[3] == 4 && accessible(engine, args[2], 4, false),
                1 => args[2] == 0 && args[3] == 0,
                2 => args[3] == 8 && accessible(engine, args[2], 8, false),
                _ => false,
            };
            if !known || (args[0] != 0 && !engine.get_data().apis.heaps.validate(args[0], 0, 0)) {
                return fail(engine, 87, 0);
            }
            engine.get_data_mut().apis.last_error = 0;
            Ok(1)
        }
        Call::Query => {
            // Success leaves the last error untouched, as the installed Windows does.
            let size = mbi_size(engine);
            if args[2] < size {
                return fail(engine, 24, 0);
            }
            let x86 = engine.get_data().architecture == Architecture::X86;
            // The WoW64 query skips a null x86 buffer; the native x64 query probes it.
            if !(x86 && args[1] == 0 || accessible(engine, args[1], size, true)) {
                return fail(engine, 998, 0);
            }
            let state = &engine.get_data().apis;
            let Ok(query) = state.allocations.query(&state.memory, args[0]) else {
                return fail(engine, 87, 0);
            };
            if args[1] != 0 {
                let bytes = encode(engine, &query);
                crate::cpu::write(engine, args[1], &bytes)?;
            }
            Ok(size)
        }
        Call::AllocExNuma => {
            // Only the current-process pseudo handle, at the guest's own width.
            let width = engine.get_data().architecture.width() as u32;
            if args[0] != u64::MAX >> (64 - 8 * width) {
                return fail(engine, 6, 0);
            }
            if args[5] != 0 && args[5] != u32::MAX as u64 {
                return fail(engine, 87, 0);
            }
            allocation::allocate(engine, &args[1..5])
        }
        Call::Bad(write) => Ok(u64::from(
            args[0] == 0 || args[1] == 0 || !accessible(engine, args[0], args[1], write),
        )),
        Call::BadString(wide) => bad_string(engine, args[0], args[1], wide),
    }
}
