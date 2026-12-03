//! Process-owned Win32 slots and critical-section state. No host handles/locks.
use std::collections::BTreeMap;
pub const MAX_TLS: usize = 1088;
/// FLS indices run from 1 to 4079; index 0 is never handed out and is out of range.
pub const MAX_FLS: usize = 4080;
/// The installed library keeps FLS indices in chunks of these sizes, which add up to `MAX_FLS`.
const FLS_CHUNKS: [usize; 8] = [16, 32, 64, 128, 256, 512, 1024, 2048];
/// TLS indices Windows' own DLLs hold before the program runs, measured in a process that loads only
/// ntdll, kernel32, kernelbase and apphelp.
const HELD_TLS: [usize; 2] = [0, 16];
/// Thread-local and fiber-local slots, as the installed kernel32 keeps them.
///
/// Values are kept per thread and per index whether or not the index is allocated: a set at an
/// unallocated in-range index succeeds and a later get returns it. A thread has FLS storage only
/// after its first successful `FlsSetValue`; until then `FlsGetValue` fails for every index.
pub struct Slots {
    tls: Vec<bool>,
    fls: Vec<bool>,
    tls_values: BTreeMap<u64, BTreeMap<u32, u64>>,
    fls_values: BTreeMap<u64, BTreeMap<u32, u64>>,
}
impl Default for Slots {
    fn default() -> Self {
        let mut tls = vec![false; MAX_TLS];
        for index in HELD_TLS {
            tls[index] = true;
        }
        let mut fls = vec![false; MAX_FLS];
        fls[0] = true;
        Self {
            tls,
            fls,
            tls_values: BTreeMap::new(),
            fls_values: BTreeMap::new(),
        }
    }
}
impl Slots {
    fn in_range(fiber: bool, index: u32) -> bool {
        let index = index as usize;
        if fiber {
            (1..MAX_FLS).contains(&index)
        } else {
            index < MAX_TLS
        }
    }
    /// Clear values before callbacks run, allowing reentrant slot writes without
    /// invoking the same destructor forever. Retirement has its own pass bound.
    /// Values come back in thread order, so the main thread's comes first.
    pub fn take_fls(&mut self, index: u32, thread: Option<u64>) -> Option<Vec<u64>> {
        if !self.fls.get(index as usize).copied().unwrap_or(false) {
            return None;
        }
        Some(
            self.fls_values
                .iter_mut()
                .filter(|(id, _)| thread.is_none_or(|t| **id == t))
                .filter_map(|(_, values)| values.remove(&index))
                .filter(|v| *v != 0)
                .collect(),
        )
    }
    pub fn retire_thread(&mut self, thread: u64) {
        self.tls_values.remove(&thread);
        self.fls_values.remove(&thread);
    }
    /// TLS takes the lowest free index and clears the caller's value there, and only the
    /// caller's. FLS takes the first chunk with a free index and searches it from the offset equal
    /// to the number of indices in use in that chunk, wrapping to the chunk's start; it keeps
    /// every value.
    pub fn allocate(&mut self, fiber: bool, thread: u64) -> Option<u32> {
        if fiber {
            let mut start = 0;
            for size in FLS_CHUNKS {
                let chunk = &mut self.fls[start..start + size];
                let used = chunk.iter().filter(|allocated| **allocated).count();
                if let Some(offset) = (used..size).chain(0..used).find(|offset| !chunk[*offset]) {
                    chunk[offset] = true;
                    return Some((start + offset) as u32);
                }
                start += size;
            }
            return None;
        }
        let index = self.tls.iter().position(|allocated| !allocated)?;
        self.tls[index] = true;
        if let Some(values) = self.tls_values.get_mut(&thread) {
            values.remove(&(index as u32));
        }
        Some(index as u32)
    }
    /// Release an allocated index and clear its value in every thread.
    pub fn free(&mut self, fiber: bool, index: u32) -> bool {
        let (slots, values) = if fiber {
            (&mut self.fls, &mut self.fls_values)
        } else {
            (&mut self.tls, &mut self.tls_values)
        };
        match slots.get_mut(index as usize) {
            Some(allocated) if *allocated && Self::in_range(fiber, index) => {
                *allocated = false;
                for thread in values.values_mut() {
                    thread.remove(&index);
                }
                true
            }
            _ => false,
        }
    }
    pub fn set(&mut self, fiber: bool, index: u32, thread: u64, value: u64) -> bool {
        if !Self::in_range(fiber, index) {
            return false;
        }
        let values = if fiber {
            &mut self.fls_values
        } else {
            &mut self.tls_values
        };
        values.entry(thread).or_default().insert(index, value);
        true
    }
    /// `None` is the native invalid-parameter failure: an index out of range, or FLS on a
    /// thread that has no FLS storage yet.
    pub fn get(&self, fiber: bool, index: u32, thread: u64) -> Option<u64> {
        if !Self::in_range(fiber, index) {
            return None;
        }
        let values = if fiber {
            self.fls_values.get(&thread)?
        } else {
            match self.tls_values.get(&thread) {
                Some(values) => values,
                None => return Some(0),
            }
        };
        Some(values.get(&index).copied().unwrap_or(0))
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CriticalSection {
    pub owner: Option<u64>,
    pub recursion: u32,
    pub spin: u32,
}
/// SpinCount of a section initialized without a usable count: the dynamic-spin flag and 2000.
pub const DEFAULT_CRITICAL_SPIN: u32 = 0x0200_07d0;
/// The SpinCount word `InitializeCriticalSection` (kind 0), `...AndSpinCount` (1) or `...Ex` (2) stores,
/// or `None` when `InitializeCriticalSectionEx` fails with ERROR_INVALID_PARAMETER.
pub fn critical_spin(kind: u8, spin: u32, flags: u32) -> Option<u32> {
    let count = spin & 0x00ff_ffff;
    let base = if count == 0 { DEFAULT_CRITICAL_SPIN } else { count };
    match kind {
        0 => Some(DEFAULT_CRITICAL_SPIN),
        1 => Some(base),
        _ if spin & 0xff00_0000 != 0
            || flags & 0xe000_0000 != 0
            || flags & 0x1100_0000 == 0x1100_0000 =>
        {
            None
        }
        // The dynamic-spin flag replaces any count; no-debug-info and resource-type flags stay set.
        _ if flags & 0x0200_0000 != 0 => Some(DEFAULT_CRITICAL_SPIN | (flags & 0x0900_0000)),
        _ => Some(base | (flags & 0x0900_0000)),
    }
}
impl CriticalSection {
    /// `SetCriticalSectionSpinCount`: replace the low 24 bits and return the previous count.
    pub fn set_spin(&mut self, spin: u32) -> u32 {
        let old = self.spin;
        self.spin = (old & 0xff00_0000) | (spin & 0x00ff_ffff);
        old & 0x00ff_ffff
    }
    pub fn enter(&mut self, thread: u64) -> Result<bool, &'static str> {
        if self.owner.is_some_and(|owner| owner != thread) {
            return Ok(false);
        }
        self.recursion = self
            .recursion
            .checked_add(1)
            .ok_or("Critical-section recursion overflow")?;
        self.owner = Some(thread);
        Ok(true)
    }
    pub fn leave(&mut self, thread: u64) -> Result<(), &'static str> {
        if self.owner != Some(thread) || self.recursion == 0 {
            return Err("Critical section released by nonowner");
        }
        self.recursion -= 1;
        if self.recursion == 0 {
            self.owner = None;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn user_slots_follow_the_installed_library() {
        let mut slots = Slots::default();
        // TLS: indices 0 and 16 are held; values live per thread whether or not the index is
        // allocated.
        assert!(slots.set(false, 1, 2, 0x99));
        assert!(slots.set(false, 1, 1, 0x98));
        assert_eq!(slots.allocate(false, 1), Some(1));
        assert_eq!(slots.get(false, 1, 1), Some(0));
        assert_eq!(slots.get(false, 1, 2), Some(0x99));
        assert!(slots.set(false, 5, 1, 7));
        assert_eq!(slots.get(false, 5, 1), Some(7));
        assert_eq!(slots.get(false, 1087, 3), Some(0));
        assert_eq!(slots.get(false, 1088, 1), None);
        assert!(!slots.set(false, 1088, 1, 1));
        assert!(!slots.free(false, 5));
        assert!(slots.free(false, 1));
        assert_eq!(slots.get(false, 1, 2), Some(0));
        assert!(!slots.free(false, 1));
        assert!(slots.free(false, 0));
        assert_eq!(slots.allocate(false, 1), Some(0));
        let allocated = (0..).map_while(|_| slots.allocate(false, 1)).collect::<Vec<_>>();
        assert_eq!(allocated.len(), MAX_TLS - 2);
        assert!(!allocated.contains(&16));
        assert_eq!(allocated.last(), Some(&1087));
        // FLS: no storage before the first set; index 0 is out of range; allocation keeps values.
        assert_eq!(slots.get(true, 1, 1), None);
        assert!(!slots.set(true, 0, 1, 5));
        assert!(!slots.set(true, 4080, 1, 5));
        assert_eq!(slots.get(true, 1, 1), None);
        assert!(slots.set(true, 1, 1, 9));
        assert_eq!(slots.get(true, 4000, 1), Some(0));
        assert_eq!(slots.get(true, 0, 1), None);
        assert_eq!(slots.get(true, 4080, 1), None);
        assert_eq!(slots.allocate(true, 1), Some(1));
        assert_eq!(slots.get(true, 1, 1), Some(9));
        assert!(slots.set(true, 1, 2, 0x66));
        assert_eq!(slots.take_fls(2, None), None);
        assert_eq!(slots.take_fls(1, None), Some(vec![9, 0x66]));
        assert_eq!(slots.get(true, 1, 1), Some(0));
        assert!(slots.set(true, 1, 2, 0x77));
        slots.retire_thread(2);
        assert_eq!(slots.get(true, 1, 2), None);
        assert!(slots.free(true, 1));
        assert!(!slots.free(true, 1));
        assert!(!slots.free(true, 0));
        // Freeing 2 of 1..4 leaves the search starting past the chunk's used count: 5..15, then
        // the wrap finds 2, and the next chunk starts at 16.
        assert_eq!(
            (0..4).map_while(|_| slots.allocate(true, 1)).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        assert!(slots.free(true, 2));
        assert_eq!(
            (0..13).map_while(|_| slots.allocate(true, 1)).collect::<Vec<_>>(),
            [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 2, 16]
        );
        // In the second chunk, with 9 freed, the first chunk's free index comes first.
        assert!(slots.free(true, 9));
        assert!(slots.free(true, 7));
        assert_eq!(slots.allocate(true, 1), Some(7));
        // 1..=16 except 9 are in use; 9 comes back when the first chunk is searched again.
        let rest = (0..).map_while(|_| slots.allocate(true, 1)).collect::<Vec<_>>();
        assert_eq!(rest[0], 9);
        assert_eq!(rest.len(), MAX_FLS - 1 - 15);
    }
    #[test]
    fn critical_spin_follows_the_installed_library() {
        assert_eq!(critical_spin(0, 0, 0), Some(DEFAULT_CRITICAL_SPIN));
        assert_eq!(critical_spin(1, 0, 0), Some(DEFAULT_CRITICAL_SPIN));
        assert_eq!(critical_spin(1, 0x0100_0000, 0), Some(DEFAULT_CRITICAL_SPIN));
        assert_eq!(critical_spin(1, 0x8000_0fa0, 0), Some(0xfa0));
        assert_eq!(critical_spin(1, u32::MAX, 0), Some(0x00ff_ffff));
        assert_eq!(critical_spin(2, 0xfa0, 0), Some(0xfa0));
        assert_eq!(critical_spin(2, 0, 0x0100_0000), Some(0x0300_07d0));
        assert_eq!(critical_spin(2, 0xfa0, 0x0100_0000), Some(0x0100_0fa0));
        assert_eq!(critical_spin(2, 0xfa0, 0x0200_0000), Some(DEFAULT_CRITICAL_SPIN));
        assert_eq!(critical_spin(2, 0xfa0, 0x0800_0000), Some(0x0800_0fa0));
        assert_eq!(critical_spin(2, 0xfa0, 0x0080_0001), Some(0xfa0));
        assert_eq!(critical_spin(2, 0x0100_0000, 0), None);
        assert_eq!(critical_spin(2, 0xfa0, 0x2000_0000), None);
        assert_eq!(critical_spin(2, 0xfa0, 0x1100_0000), None);
        let mut cs = CriticalSection { spin: DEFAULT_CRITICAL_SPIN, ..Default::default() };
        assert_eq!(cs.set_spin(77), 2000);
        assert_eq!(cs.spin, 0x0200_004d);
        assert_eq!(cs.set_spin(0x89ab_cdef), 77);
        assert_eq!(cs.spin, 0x02ab_cdef);
    }
    #[test]
    fn critical_sections_track_recursive_ownership_without_stealing_a_contended_lock() {
        let mut cs = CriticalSection::default();
        assert_eq!(cs.enter(1), Ok(true));
        assert_eq!(cs.enter(1), Ok(true));
        let before = cs.clone();
        assert_eq!(cs.enter(2), Ok(false));
        assert_eq!(cs, before);
        assert!(cs.leave(2).is_err());
        cs.leave(1).unwrap();
        assert_eq!(cs.owner, Some(1));
        cs.leave(1).unwrap();
        assert_eq!(cs.owner, None);
    }
}
