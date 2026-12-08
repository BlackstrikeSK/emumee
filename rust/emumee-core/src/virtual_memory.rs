//! Private guest reservations and page commitment. Never allocates host memory.
use crate::{
    memory::{AddressSpace, PAGE, Permissions},
    pe::Architecture,
};
use std::collections::BTreeMap;
use thiserror::Error;

pub const COMMIT: u32 = 0x1000;
pub const RESERVE: u32 = 0x2000;
pub const DECOMMIT: u32 = 0x4000;
pub const RELEASE: u32 = 0x8000;
pub const RESET: u32 = 0x80000;
pub const TOP_DOWN: u32 = 0x100000;
pub const WRITECOPY: u32 = 0x8;
pub const EXECUTE_WRITECOPY: u32 = 0x80;
const GUARD: u32 = 0x100;
const NOCACHE: u32 = 0x200;
const WRITECOMBINE: u32 = 0x400;
const GRANULARITY: u64 = 65536;
const MAX_RESERVED: u64 = 128 * 1024 * 1024;
const MAX_ALLOCATIONS: usize = 4096;

#[derive(Debug, Error)]
#[error("Guest virtual memory: {reason} (Win32 {win32})")]
pub struct VmError {
    pub win32: u32,
    pub reason: &'static str,
}
fn error(win32: u32, reason: &'static str) -> VmError {
    VmError { win32, reason }
}
type Result<T> = std::result::Result<T, VmError>;

/// Page permissions for a Win32 protection, validated as the installed Windows
/// does: exactly one base protection, plus GUARD, NOCACHE or WRITECOMBINE only
/// on an accessible base (NOCACHE and WRITECOMBINE exclude each other). A
/// guard page is mapped inaccessible, so its first touch faults; the one-shot
/// STATUS_GUARD_PAGE_VIOLATION and guard clearing are not modeled.
pub fn permissions(protection: u32) -> Result<Permissions> {
    let base = protection & 0xff;
    let modifiers = protection & !0xff;
    let permissions = match base {
        1 => Permissions::NONE,
        2 => Permissions::READ,
        4 | WRITECOPY => Permissions::RW,
        0x10 => Permissions::EXECUTE,
        0x20 => Permissions::RX,
        0x40 | EXECUTE_WRITECOPY => Permissions::ALL,
        _ => return Err(error(87, "invalid page protection")),
    };
    if modifiers & !(GUARD | NOCACHE | WRITECOMBINE) != 0
        || modifiers & (NOCACHE | WRITECOMBINE) == NOCACHE | WRITECOMBINE
        || (base == 1 && modifiers != 0)
    {
        return Err(error(87, "invalid page protection modifiers"));
    }
    Ok(if modifiers & GUARD != 0 {
        Permissions::NONE
    } else {
        permissions
    })
}
/// Private memory has no copy-on-write protection.
fn private_permissions(protection: u32) -> Result<Permissions> {
    if matches!(protection & 0xff, WRITECOPY | EXECUTE_WRITECOPY) {
        return Err(error(87, "copy-on-write protection on private memory"));
    }
    permissions(protection)
}
/// The protection Windows reports for an image page it mapped: writable
/// sections are copy-on-write until written. Pages are never marked written,
/// so a writable image page keeps reporting copy-on-write protection.
fn image_protection_of(permissions: Permissions) -> u32 {
    match protection_of(permissions) {
        4 => WRITECOPY,
        0x40 => EXECUTE_WRITECOPY,
        other => other,
    }
}
pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_FREE: u32 = 0x10000;
pub const MEM_PRIVATE: u32 = 0x20000;
pub const MEM_IMAGE: u32 = 0x1000000;
/// Win32 protection for mapped backing this model did not reserve itself, such
/// as the guest image or a fixture mapping. Write-only backing does not exist on
/// Windows, so a writable page reports PAGE_READWRITE or PAGE_EXECUTE_READWRITE.
pub fn protection_of(permissions: Permissions) -> u32 {
    let execute = permissions.contains(Permissions::EXECUTE);
    if permissions.contains(Permissions::WRITE) {
        if execute { 0x40 } else { 4 }
    } else if permissions.contains(Permissions::READ) {
        if execute { 0x20 } else { 2 }
    } else if execute {
        0x10
    } else {
        1
    }
}
/// One MEMORY_BASIC_INFORMATION record. The engine encodes it per architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Query {
    pub base: u64,
    pub size: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Allocation {
    size: u64,
    /// Protection requested when this reservation was made, reported as
    /// AllocationProtect. Page protection lives in `pages`.
    protection: u32,
    pages: Vec<Option<u32>>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualMemory {
    architecture: Architecture,
    allocations: BTreeMap<u64, Allocation>,
    reserved: u64,
    /// Win32 protection set by VirtualProtect on image pages, keyed by page.
    image_pages: BTreeMap<u64, u32>,
}
#[derive(Clone, Debug)]
pub enum Change {
    Map {
        base: u64,
        size: u64,
    },
    Protect {
        base: u64,
        size: u64,
        permissions: Permissions,
    },
    Zero {
        base: u64,
        size: u64,
    },
    Unmap {
        base: u64,
        size: u64,
    },
}
pub struct Plan {
    pub memory: AddressSpace,
    pub state: VirtualMemory,
    pub changes: Vec<Change>,
    pub result: u64,
    pub old_protection: Option<u32>,
}
fn rounded_end(address: u64, size: u64) -> Result<u64> {
    if size == 0 {
        return Err(error(87, "empty range"));
    }
    address
        .checked_add(size)
        .and_then(|n| n.checked_add(PAGE - 1))
        .map(|n| n & !(PAGE - 1))
        .ok_or_else(|| error(87, "range overflow"))
}
impl VirtualMemory {
    pub fn new(architecture: Architecture) -> Self {
        Self {
            architecture,
            allocations: BTreeMap::new(),
            reserved: 0,
            image_pages: BTreeMap::new(),
        }
    }
    /// The highest size a reservation may request before Windows reports an
    /// invalid parameter rather than exhausted address space.
    fn span(&self) -> u64 {
        if self.architecture == Architecture::X86 {
            0xfffe0000
        } else {
            0x7fff_fffe_0000
        }
    }
    fn image_page_protection(&self, memory: &AddressSpace, page: u64) -> Option<u32> {
        let region = memory.region(page)?;
        if !region.tag.contains("image") {
            return None;
        }
        Some(
            self.image_pages
                .get(&page)
                .copied()
                .unwrap_or_else(|| image_protection_of(region.permissions)),
        )
    }
    /// VirtualProtect on pages of one mapped image: RW and RWX requests become
    /// copy-on-write, and the old value is the first page's current protection.
    fn protect_image(
        &self,
        memory: &AddressSpace,
        base: u64,
        extent: u64,
        protection: u32,
    ) -> Result<Option<Plan>> {
        let Some(old) = self.image_page_protection(memory, base) else {
            return Ok(None);
        };
        let Some((_, end)) = memory.mapping_extent(base) else {
            return Ok(None);
        };
        if base.checked_add(extent).is_none_or(|last| last > end) {
            return Ok(None);
        }
        let stored = match protection & 0xff {
            4 => (protection & !0xff) | WRITECOPY,
            0x40 => (protection & !0xff) | EXECUTE_WRITECOPY,
            _ => protection,
        };
        let prot = permissions(stored)?;
        let mut plan = self.plan(memory);
        plan.old_protection = Some(old);
        for page in (base..base + extent).step_by(PAGE as usize) {
            plan.state.image_pages.insert(page, stored);
        }
        plan.memory
            .protect(base, extent, prot)
            .map_err(|_| error(487, "image protection metadata rejected"))?;
        plan.changes.push(Change::Protect {
            base,
            size: extent,
            permissions: prot,
        });
        plan.result = 1;
        Ok(Some(plan))
    }
    /// MEM_RESET alone: the range must be committed private memory; its
    /// contents stay (the model never discards reset pages).
    fn reset(&self, memory: &AddressSpace, address: u64, size: u64) -> Result<Plan> {
        let base = address & !(PAGE - 1);
        let extent = rounded_end(address, size)?
            .checked_sub(base)
            .ok_or_else(|| error(87, "range overflow"))?;
        if address == 0 {
            return Err(error(487, "reset requires an address"));
        }
        let (owner, allocation) = self.allocation(base, extent)?;
        let first = ((base - owner) / PAGE) as usize;
        if allocation.pages[first..first + (extent / PAGE) as usize]
            .iter()
            .any(Option::is_none)
        {
            return Err(error(487, "reset range contains uncommitted pages"));
        }
        let mut plan = self.plan(memory);
        plan.result = base;
        Ok(plan)
    }
    fn plan(&self, memory: &AddressSpace) -> Plan {
        Plan {
            memory: memory.clone(),
            state: self.clone(),
            changes: vec![],
            result: 0,
            old_protection: None,
        }
    }
    fn allocation(&self, address: u64, size: u64) -> Result<(u64, &Allocation)> {
        let end = address
            .checked_add(size)
            .ok_or_else(|| error(487, "range overflow"))?;
        self.allocations
            .range(..=address)
            .next_back()
            .filter(|(base, a)| end <= **base + a.size)
            .map(|(base, a)| (*base, a))
            .ok_or_else(|| error(487, "range is not in one private reservation"))
    }
    fn free_base(&self, memory: &AddressSpace, size: u64) -> Result<u64> {
        let mut base = 0x10000000u64;
        let limit = if self.architecture == Architecture::X86 {
            0x7fff0000
        } else {
            0x00007fff00000000
        };
        for region in memory.regions() {
            if region.base + region.size <= base {
                continue;
            }
            if base
                .checked_add(size)
                .is_some_and(|end| end <= region.base && end <= limit)
            {
                return Ok(base);
            }
            base = (region.base + region.size)
                .checked_add(GRANULARITY - 1)
                .map(|n| n & !(GRANULARITY - 1))
                .ok_or_else(|| error(8, "guest address space exhausted"))?;
        }
        if base.checked_add(size).is_some_and(|end| end <= limit) {
            Ok(base)
        } else {
            Err(error(8, "guest address space exhausted"))
        }
    }
    pub fn allocate(
        &self,
        memory: &AddressSpace,
        address: u64,
        size: u64,
        flags: u32,
        protection: u32,
    ) -> Result<Plan> {
        if flags & RESET != 0 {
            if flags != RESET {
                return Err(error(87, "MEM_RESET combines with no other allocation type"));
            }
            return self.reset(memory, address, size);
        }
        // MEM_TOP_DOWN is accepted; the model places reservations bottom-up.
        let flags = flags & !TOP_DOWN;
        if ![COMMIT, RESERVE, COMMIT | RESERVE].contains(&flags) {
            return Err(error(87, "invalid allocation type"));
        }
        let prot = private_permissions(protection)?;
        if size > self.span() {
            return Err(error(87, "size exceeds the user address range"));
        }
        let reserve = flags & RESERVE != 0 || address == 0;
        let base = if reserve {
            address & !(GRANULARITY - 1)
        } else {
            address & !(PAGE - 1)
        };
        let extent = rounded_end(address, size)?
            .checked_sub(base)
            .ok_or_else(|| error(87, "range overflow"))?;
        if extent > MAX_RESERVED {
            return Err(error(8, "reservation exceeds guest memory bound"));
        }
        let mut plan = self.plan(memory);
        let result = if reserve {
            if self.allocations.len() >= MAX_ALLOCATIONS
                || self
                    .reserved
                    .checked_add(extent)
                    .is_none_or(|n| n > MAX_RESERVED)
            {
                return Err(error(8, "guest reservation limit"));
            }
            let base = if address == 0 {
                self.free_base(memory, extent)?
            } else {
                base
            };
            let limit = if self.architecture == Architecture::X86 {
                0x7fff0000
            } else {
                0x00007fff00000000
            };
            if base < GRANULARITY || base.checked_add(extent).is_none_or(|end| end > limit) {
                return Err(error(487, "outside guest application address range"));
            }
            plan.memory
                .map(
                    base,
                    extent,
                    Permissions::NONE,
                    Some(1024),
                    "private virtual allocation",
                )
                .map_err(|_| error(487, "reservation overlaps mapped memory"))?;
            plan.state.allocations.insert(
                base,
                Allocation {
                    size: extent,
                    protection,
                    pages: vec![None; (extent / PAGE) as usize],
                },
            );
            plan.state.reserved += extent;
            plan.changes.push(Change::Map { base, size: extent });
            base
        } else {
            self.allocation(base, extent)?;
            base
        };
        if flags & COMMIT != 0 {
            let (owner, _) = plan.state.allocation(result, extent)?;
            let a = plan.state.allocations.get_mut(&owner).unwrap();
            let first = ((result - owner) / PAGE) as usize;
            let last = first + (extent / PAGE) as usize;
            // Native Windows reference: recommit preserves bytes and reapplies
            // protection. Fresh/decommitted backing is already zeroed.
            a.pages[first..last].fill(Some(protection));
            plan.memory
                .protect(result, extent, prot)
                .map_err(|_| error(487, "commit metadata rejected"))?;
            plan.changes.push(Change::Protect {
                base: result,
                size: extent,
                permissions: prot,
            });
        }
        plan.result = result;
        Ok(plan)
    }
    pub fn protect(
        &self,
        memory: &AddressSpace,
        address: u64,
        size: u64,
        protection: u32,
    ) -> Result<Plan> {
        permissions(protection)?;
        let base = address & !(PAGE - 1);
        let extent = rounded_end(address, size)?
            .checked_sub(base)
            .ok_or_else(|| error(87, "range overflow"))?;
        let (owner, allocation) = match self.allocation(base, extent) {
            Ok(found) => found,
            Err(missing) => {
                return self
                    .protect_image(memory, base, extent, protection)?
                    .ok_or(missing);
            }
        };
        let prot = private_permissions(protection)?;
        let first = ((base - owner) / PAGE) as usize;
        let last = first + (extent / PAGE) as usize;
        if allocation.pages[first..last].iter().any(Option::is_none) {
            return Err(error(487, "protection range contains uncommitted pages"));
        }
        let mut plan = self.plan(memory);
        plan.old_protection = allocation.pages[first];
        plan.state.allocations.get_mut(&owner).unwrap().pages[first..last].fill(Some(protection));
        plan.memory
            .protect(base, extent, prot)
            .map_err(|_| error(487, "protection metadata rejected"))?;
        plan.changes.push(Change::Protect {
            base,
            size: extent,
            permissions: prot,
        });
        plan.result = 1;
        Ok(plan)
    }
    pub fn free(&self, memory: &AddressSpace, address: u64, size: u64, flags: u32) -> Result<Plan> {
        let mut plan = self.plan(memory);
        if flags == RELEASE {
            if size != 0 {
                return Err(error(87, "release requires zero size"));
            }
            let Some(a) = self.allocations.get(&address) else {
                // Windows refuses to release a mapped image view as a parameter error.
                if self.reservation(address).is_none() && self.image_page_protection(memory, address).is_some() {
                    return Err(error(87, "a mapped image is not a private allocation"));
                }
                return Err(error(487, "release requires original allocation base"));
            };
            plan.memory
                .unmap(address, a.size)
                .map_err(|_| error(487, "release metadata rejected"))?;
            plan.state.allocations.remove(&address);
            plan.state.reserved -= a.size;
            plan.changes.push(Change::Unmap {
                base: address,
                size: a.size,
            });
        } else if flags == DECOMMIT {
            let (base, extent) = if size == 0 {
                let a = self
                    .allocations
                    .get(&address)
                    .ok_or_else(|| error(487, "zero-sized decommit requires allocation base"))?;
                (address, a.size)
            } else {
                let base = address & !(PAGE - 1);
                (base, rounded_end(address, size)? - base)
            };
            let (owner, reserved) = self
                .reservation(base)
                .ok_or_else(|| error(487, "decommit address is not in a private reservation"))?;
            if base.checked_add(extent).is_none_or(|end| end > owner + reserved) {
                return Err(error(87, "decommit range extends past its reservation"));
            }
            let a = plan.state.allocations.get_mut(&owner).unwrap();
            let first = ((base - owner) / PAGE) as usize;
            a.pages[first..first + (extent / PAGE) as usize].fill(None);
            plan.memory
                .protect(base, extent, Permissions::NONE)
                .map_err(|_| error(487, "decommit metadata rejected"))?;
            plan.changes.push(Change::Protect {
                base,
                size: extent,
                permissions: Permissions::NONE,
            });
            plan.changes.push(Change::Zero { base, size: extent });
        } else {
            return Err(error(87, "free flags are not modeled"));
        }
        plan.result = 1;
        Ok(plan)
    }
    fn limit(&self) -> u64 {
        if self.architecture == Architecture::X86 {
            0x7fff0000
        } else {
            0x00007fff00000000
        }
    }
    /// Describes the run of pages holding the queried address, as VirtualQuery
    /// reports it. Runs stop at reservation boundaries and wherever commitment
    /// or protection changes. Backing this model did not reserve is reported as
    /// one committed region, MEM_IMAGE when its mapping is an image.
    /// Committed private page runs as `(base, bytes)` in address order. Capture
    /// scans a sample's own live reservations through this; it is never a claim
    /// that a run holds meaningful data or executed.
    pub fn committed_runs(&self) -> Vec<(u64, u64)> {
        let mut runs = Vec::new();
        for (owner, allocation) in &self.allocations {
            let mut index = 0usize;
            while index < allocation.pages.len() {
                if allocation.pages[index].is_none() {
                    index += 1;
                    continue;
                }
                let start = index;
                while index < allocation.pages.len() && allocation.pages[index].is_some() {
                    index += 1;
                }
                runs.push((
                    owner + start as u64 * PAGE,
                    (index - start) as u64 * PAGE,
                ));
            }
        }
        runs
    }
    /// The reservation containing `address` as `(base, bytes)`, if any.
    pub fn reservation(&self, address: u64) -> Option<(u64, u64)> {
        self.allocations
            .range(..=(address & !(PAGE - 1)))
            .next_back()
            .filter(|(owner, a)| address < **owner + a.size)
            .map(|(owner, a)| (*owner, a.size))
    }
    /// True when any committed page overlapping `[address, size)` carries
    /// executable protection.
    pub fn executable_within(&self, address: u64, size: u64) -> bool {
        let Ok(end) = rounded_end(address, size) else {
            return false;
        };
        let start = address & !(PAGE - 1);
        self.allocations.iter().any(|(owner, allocation)| {
            allocation.pages.iter().enumerate().any(|(index, page)| {
                let page_base = owner + index as u64 * PAGE;
                page_base >= start
                    && page_base < end
                    && page.is_some_and(|protection| {
                        permissions(protection)
                            .is_ok_and(|perm| perm.contains(Permissions::EXECUTE))
                    })
            })
        })
    }
    pub fn query(&self, memory: &AddressSpace, address: u64) -> Result<Query> {
        let limit = self.limit();
        if address >= limit {
            return Err(error(87, "query address is outside the application range"));
        }
        let base = address & !(PAGE - 1);
        if let Some((owner, allocation)) = self
            .allocations
            .range(..=base)
            .next_back()
            .filter(|(owner, a)| base < **owner + a.size)
            .map(|(owner, a)| (*owner, a))
        {
            let first = ((base - owner) / PAGE) as usize;
            let page = allocation.pages[first];
            let run = allocation.pages[first..]
                .iter()
                .take_while(|state| **state == page)
                .count() as u64;
            return Ok(Query {
                base,
                size: run * PAGE,
                allocation_base: owner,
                allocation_protect: allocation.protection,
                state: if page.is_some() { MEM_COMMIT } else { MEM_RESERVE },
                protect: page.unwrap_or(0),
                kind: MEM_PRIVATE,
            });
        }
        if let (Some(protect), Some((start, end))) = (
            self.image_page_protection(memory, base),
            memory.mapping_extent(base),
        ) {
            let mut cursor = base + PAGE;
            while cursor < end && self.image_page_protection(memory, cursor) == Some(protect) {
                cursor += PAGE;
            }
            return Ok(Query {
                base,
                size: cursor - base,
                allocation_base: start,
                allocation_protect: EXECUTE_WRITECOPY,
                state: MEM_COMMIT,
                protect,
                kind: MEM_IMAGE,
            });
        }
        if let Some(region) = memory.region(base) {
            let protect = protection_of(region.permissions);
            return Ok(Query {
                base: region.base,
                size: region.size,
                allocation_base: region.base,
                allocation_protect: protect,
                state: MEM_COMMIT,
                protect,
                kind: if region.tag.contains("image") {
                    MEM_IMAGE
                } else {
                    MEM_PRIVATE
                },
            });
        }
        // Free backing extends to the next mapped or reserved address.
        let next = memory
            .regions()
            .map(|region| region.base)
            .chain(self.allocations.keys().copied())
            .filter(|start| *start > base)
            .min()
            .unwrap_or(limit)
            .max(base + PAGE);
        Ok(Query {
            base,
            size: next - base,
            allocation_base: 0,
            allocation_protect: 0,
            state: MEM_FREE,
            protect: 1,
            kind: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commitment_protection_and_release_preserve_allocation_boundaries() {
        let memory = AddressSpace::new(Architecture::X86);
        let vm = VirtualMemory::new(Architecture::X86);
        let reserve = vm
            .allocate(&memory, 0x10001234, 0x2000, RESERVE, 4)
            .unwrap();
        assert_eq!(reserve.result, 0x10000000);
        assert!(!reserve.memory.allows(reserve.result, 1, Permissions::READ));
        let commit = reserve
            .state
            .allocate(&reserve.memory, 0x10001fff, 2, COMMIT, 4)
            .unwrap();
        assert!(
            commit
                .memory
                .allows(0x10001000, 2 * PAGE, Permissions::WRITE)
        );
        assert!(!commit.memory.allows(0x10000000, 1, Permissions::READ));
        assert!(
            commit
                .state
                .protect(&commit.memory, 0x10000000, 2 * PAGE, 2)
                .is_err()
        );
        let readonly = commit
            .state
            .protect(&commit.memory, 0x10001fff, 2, 2)
            .unwrap();
        assert_eq!(readonly.old_protection, Some(4));
        assert!(!readonly.memory.allows(0x10001000, 1, Permissions::WRITE));
        let decommit = readonly
            .state
            .free(&readonly.memory, 0x10000000, 0, DECOMMIT)
            .unwrap();
        assert!(!decommit.memory.allows(0x10001000, 1, Permissions::READ));
        assert!(
            decommit
                .state
                .free(&decommit.memory, 0x10001000, 0, RELEASE)
                .is_err()
        );
        let release = decommit
            .state
            .free(&decommit.memory, 0x10000000, 0, RELEASE)
            .unwrap();
        assert_eq!(release.memory.regions().count(), 0);
    }
    #[test]
    fn failed_plans_never_mutate_live_state_and_recommit_reapplies_protection() {
        let memory = AddressSpace::new(Architecture::X64);
        let vm = VirtualMemory::new(Architecture::X64);
        let first = vm.allocate(&memory, 0, 8192, COMMIT | RESERVE, 4).unwrap();
        let readonly = first
            .state
            .protect(&first.memory, first.result, 1, 2)
            .unwrap();
        let again = readonly
            .state
            .allocate(&readonly.memory, first.result, 8192, COMMIT, 4)
            .unwrap();
        assert!(again.memory.allows(first.result, 8192, Permissions::WRITE));
        assert_eq!(again.changes.len(), 1);
        let before = again.state.clone();
        for (address, size, flags, prot) in [
            (first.result, 1, RESERVE, 4),
            (u64::MAX, 5, COMMIT, 4),
            (0, 0, RESERVE, 4),
            (0, 1, 0x80000, 4),
            // PAGE_READWRITE | PAGE_GUARD is valid; two base protections are not.
            (0, 1, RESERVE, 0x3),
        ] {
            assert!(
                again
                    .state
                    .allocate(&again.memory, address, size, flags, prot)
                    .is_err()
            );
            assert_eq!(again.state, before);
        }
    }
    #[test]
    fn allocations_skip_images_and_cannot_cross_reservations() {
        let mut memory = AddressSpace::new(Architecture::X86);
        memory
            .map(0x10000000, 65536, Permissions::RX, None, "image")
            .unwrap();
        let vm = VirtualMemory::new(Architecture::X86);
        let first = vm.allocate(&memory, 0, 65536, COMMIT, 4).unwrap();
        assert_eq!(first.result, 0x10010000);
        let second = first
            .state
            .allocate(&first.memory, 0, 65536, COMMIT, 4)
            .unwrap();
        assert_eq!(second.result, 0x10020000);
        assert!(
            second
                .state
                .protect(&second.memory, 0x1001ffff, 2, 2)
                .is_err()
        );
        assert!(
            second
                .state
                .free(&second.memory, first.result, 1, RELEASE)
                .is_err()
        );
        assert!(
            second
                .state
                .allocate(&second.memory, 0x80000000, 4096, RESERVE, 4)
                .is_err()
        );
    }
}
