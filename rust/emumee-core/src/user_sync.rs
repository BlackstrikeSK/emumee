//! Deterministic process-owned dispatcher objects. No host synchronization.
use std::collections::BTreeMap;

pub const MAX_OBJECTS: usize = 256;
pub const MAX_HANDLES: usize = 1024;
pub const MAX_WAIT: usize = 64;
pub const TIMEOUT: u32 = 0x102;
pub const FAILED: u32 = u32::MAX;
const HANDLE_FIRST: u64 = 0x6e000000;
const HANDLE_LIMIT: u64 = 0x6f000000;
const HANDLE_SLOTS: u64 = (HANDLE_LIMIT - HANDLE_FIRST) / 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    Event {
        manual: bool,
        signaled: bool,
    },
    Mutex {
        owner: Option<u64>,
        recursion: u32,
        abandoned: bool,
    },
    Semaphore {
        count: u32,
        maximum: u32,
    },
    /// `due` is a monotonic guest time in 100 ns units.
    Timer {
        manual: bool,
        signaled: bool,
        due: Option<u64>,
        period: u64,
        apc: Option<TimerApc>,
    },
}
/// The completion routine of a timer, queued to the thread that set it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerApc {
    pub thread: u64,
    pub target: u64,
    pub argument: u64,
}
/// A timer whose completion routine became due at `due`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerExpiry {
    pub timer: u64,
    pub due: u64,
    pub apc: TimerApc,
}
#[derive(Default)]
pub struct Dispatcher {
    objects: BTreeMap<u64, Object>,
    handles: BTreeMap<u64, u64>,
    metadata: BTreeMap<u64, (u32, u32)>,
    names: BTreeMap<String, u64>,
    next: u64,
}
impl Dispatcher {
    pub fn create(&mut self, object: Object, name: Option<String>) -> Result<(u64, bool), u32> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(8);
        }
        if let Some(id) = name.as_ref().and_then(|n| self.names.get(n)).copied() {
            if std::mem::discriminant(&self.objects[&id]) != std::mem::discriminant(&object) {
                return Err(6);
            }
            return Ok((self.handle(id)?, true));
        }
        if self.objects.len() >= MAX_OBJECTS {
            return Err(8);
        }
        self.preflight_handles(2)?;
        self.next += 1;
        let id = self.next;
        self.objects.insert(id, object);
        if let Some(name) = name {
            self.names.insert(name, id);
        }
        Ok((self.handle(id)?, false))
    }
    fn preflight_handles(&self, count: u64) -> Result<(), u32> {
        self.next
            .checked_add(count)
            .filter(|next| *next < HANDLE_SLOTS)
            .map(|_| ())
            .ok_or(8)
    }
    fn handle(&mut self, id: u64) -> Result<u64, u32> {
        self.preflight_handles(1)?;
        self.next += 1;
        let handle = HANDLE_FIRST + self.next * 4;
        self.handles.insert(handle, id);
        self.metadata.insert(handle, (0x1fffff, 0));
        Ok(handle)
    }
    pub fn duplicate(&mut self, handle: u64) -> Result<u64, u32> {
        let id = *self.handles.get(&handle).ok_or(6u32)?;
        if self.handles.len() >= MAX_HANDLES {
            return Err(8);
        }
        let access = self.metadata[&handle].0;
        let new = self.handle(id)?;
        self.metadata.insert(new, (access, 0));
        Ok(new)
    }
    pub fn access(&self, handle: u64, desired: u32) -> Result<(), u32> {
        let (access, _) = self.metadata.get(&handle).ok_or(6u32)?;
        if access & desired != desired {
            return Err(5);
        }
        Ok(())
    }
    pub fn flags(&self, handle: u64) -> Result<u32, u32> {
        self.metadata.get(&handle).map(|(_, f)| *f).ok_or(6)
    }
    /// Windows changes only the inherit and protect-from-close bits named by the
    /// mask and ignores every other mask or flag bit.
    pub fn set_flags(&mut self, handle: u64, mask: u32, flags: u32) -> Result<(), u32> {
        let mask = mask & 3;
        let (_, current) = self.metadata.get_mut(&handle).ok_or(6u32)?;
        *current = (*current & !mask) | (flags & mask);
        Ok(())
    }
    /// Map GENERIC_* and MAXIMUM_ALLOWED to the object's specific rights.
    fn generic(&self, handle: u64, desired: u32, granted: u32) -> u32 {
        let Some(object) = self.handles.get(&handle).and_then(|id| self.objects.get(id)) else {
            return desired;
        };
        // (read, write, execute, all) for events, mutexes and semaphores.
        let (read, write, execute, all) = match object {
            Object::Event { .. } | Object::Semaphore { .. } | Object::Timer { .. } => (0x20001, 0x20002, 0x120000, 0x1f0003),
            Object::Mutex { .. } => (0x20001, 0x20000, 0x120000, 0x1f0001),
        };
        let mut specific = desired & 0x00ff_ffff;
        for (bit, rights) in [(0x8000_0000u32, read), (0x4000_0000, write), (0x2000_0000, execute), (0x1000_0000, all)] {
            if desired & bit != 0 {
                specific |= rights;
            }
        }
        if desired & 0x0200_0000 != 0 {
            specific |= granted;
        }
        specific
    }
    pub fn restrict(&mut self, handle: u64, desired: u32) -> Result<(), u32> {
        let (access, _) = self.metadata.get_mut(&handle).ok_or(6u32)?;
        if desired & !*access != 0 {
            return Err(5);
        }
        *access = desired;
        Ok(())
    }
    /// Give a handle the requested access, mapping generic rights. A new object
    /// grants whatever its creator asked for, even nothing; an existing object
    /// refuses a request for no access.
    pub fn request(&mut self, handle: u64, desired: u32, created: bool) -> Result<(), u32> {
        let (granted, _) = *self.metadata.get(&handle).ok_or(6u32)?;
        let specific = self.generic(handle, desired, granted);
        if specific == 0 && !created {
            return Err(5);
        }
        self.restrict(handle, specific)
    }
    pub fn duplicate_access(
        &mut self,
        handle: u64,
        desired: Option<u32>,
        inherit: bool,
    ) -> Result<u64, u32> {
        self.duplicate_flags(handle, desired, u32::from(inherit))
    }
    /// Duplicate with the requested (or same) access and the given handle flags.
    pub fn duplicate_flags(
        &mut self,
        handle: u64,
        desired: Option<u32>,
        flags: u32,
    ) -> Result<u64, u32> {
        let (access, _) = *self.metadata.get(&handle).ok_or(6u32)?;
        let desired = desired.map_or(access, |desired| self.generic(handle, desired, access));
        if desired & !access != 0 {
            return Err(5);
        }
        let new = self.duplicate(handle)?;
        self.metadata.insert(new, (desired, flags & 3));
        Ok(new)
    }
    /// A protected handle refuses to close with ERROR_INVALID_HANDLE, as the
    /// installed Windows reports outside a debugger.
    pub fn close_checked(&mut self, handle: u64) -> Result<bool, u32> {
        if self.metadata.get(&handle).is_some_and(|(_, f)| f & 2 != 0) {
            return Err(6);
        }
        Ok(self.close(handle))
    }
    pub fn open(&mut self, name: &str, kind: &Object) -> Result<u64, u32> {
        let id = *self.names.get(name).ok_or(2u32)?;
        if std::mem::discriminant(&self.objects[&id]) != std::mem::discriminant(kind) {
            return Err(6);
        }
        if self.handles.len() >= MAX_HANDLES {
            return Err(8);
        }
        self.handle(id)
    }
    pub fn owns(&self, handle: u64) -> bool {
        self.handles.contains_key(&handle)
    }
    pub fn close(&mut self, handle: u64) -> bool {
        let Some(id) = self.handles.remove(&handle) else {
            return false;
        };
        self.metadata.remove(&handle);
        if !self.handles.values().any(|v| *v == id) {
            self.objects.remove(&id);
            self.names.retain(|_, v| *v != id);
        }
        true
    }
    pub fn object_mut(&mut self, handle: u64) -> Result<&mut Object, u32> {
        let id = self.handles.get(&handle).ok_or(6u32)?;
        self.objects.get_mut(id).ok_or(6)
    }
    pub fn event(&mut self, handle: u64, set: bool) -> Result<(), u32> {
        self.access(handle, 2)?;
        match self.object_mut(handle)? {
            Object::Event { signaled, .. } => {
                *signaled = set;
                Ok(())
            }
            _ => Err(6),
        }
    }
    fn timer_mut(&mut self, handle: u64) -> Result<(u64, &mut Object), u32> {
        if !matches!(self.object_mut(handle)?, Object::Timer { .. }) {
            return Err(6);
        }
        self.access(handle, 2)?;
        let id = self.handles[&handle];
        Ok((id, self.objects.get_mut(&id).unwrap()))
    }
    /// Arm a timer. Setting clears the signal and replaces the previous schedule.
    /// Returns the timer's identity, whose queued completion routine is void.
    pub fn set_timer(
        &mut self,
        handle: u64,
        at: u64,
        every: u64,
        routine: Option<TimerApc>,
    ) -> Result<u64, u32> {
        let (id, object) = self.timer_mut(handle)?;
        if let Object::Timer {
            signaled,
            due,
            period,
            apc,
            ..
        } = object
        {
            *signaled = false;
            *due = Some(at);
            *period = every;
            *apc = routine;
        }
        Ok(id)
    }
    /// Disarm a timer and leave its signal alone.
    pub fn cancel_timer(&mut self, handle: u64) -> Result<u64, u32> {
        let (id, object) = self.timer_mut(handle)?;
        if let Object::Timer { due, apc, .. } = object {
            *due = None;
            *apc = None;
        }
        Ok(id)
    }
    pub fn timer_exists(&self, id: u64) -> bool {
        self.objects.contains_key(&id)
    }
    /// Signal every timer due by `now`, in due order. Periods that passed
    /// together signal once. Returns the completion routines to queue.
    pub fn expire_timers(&mut self, now: u64) -> Vec<TimerExpiry> {
        let mut expired = Vec::new();
        for (id, object) in &mut self.objects {
            let Object::Timer {
                signaled,
                due,
                period,
                apc,
                ..
            } = object
            else {
                continue;
            };
            let Some(at) = due.filter(|at| *at <= now) else {
                continue;
            };
            *signaled = true;
            *due = (*period != 0)
                .then(|| at.checked_add(((now - at) / *period + 1).checked_mul(*period)?))
                .flatten();
            if let Some(apc) = apc {
                expired.push(TimerExpiry {
                    timer: *id,
                    due: at,
                    apc: *apc,
                });
            }
        }
        expired.sort_by_key(|expiry| (expiry.due, expiry.timer));
        expired
    }
    /// The next expiry that can end a wait: an unsignaled timer among `handles`,
    /// or one whose completion routine belongs to `alertable`. Other timers are
    /// left out, so a deadlocked wait never advances time forever.
    pub fn timer_deadline(&self, handles: &[u64], alertable: Option<u64>) -> Option<u64> {
        let waited: Vec<_> = handles.iter().filter_map(|h| self.handles.get(h)).collect();
        self.objects
            .iter()
            .filter_map(|(id, object)| match object {
                Object::Timer {
                    signaled, due, apc, ..
                } if !*signaled && waited.contains(&id)
                    || apc.is_some_and(|apc| Some(apc.thread) == alertable) =>
                {
                    *due
                }
                _ => None,
            })
            .min()
    }
    /// Releasing needs no access right: any handle to an owned mutex releases it.
    pub fn release_mutex(&mut self, handle: u64, thread: u64) -> Result<(), u32> {
        match self.object_mut(handle)? {
            Object::Mutex {
                owner, recursion, ..
            } if *owner == Some(thread) => {
                *recursion -= 1;
                if *recursion == 0 {
                    *owner = None;
                }
                Ok(())
            }
            Object::Mutex { .. } => Err(288),
            _ => Err(6),
        }
    }
    pub fn release_semaphore(&mut self, handle: u64, amount: u32) -> Result<u32, u32> {
        self.access(handle, 2)?;
        match self.object_mut(handle)? {
            Object::Semaphore { count, maximum } => {
                let next = count
                    .checked_add(amount)
                    .filter(|n| amount != 0 && *n <= *maximum)
                    .ok_or(298u32)?;
                let previous = *count;
                *count = next;
                Ok(previous)
            }
            _ => Err(6),
        }
    }
    pub fn abandon(&mut self, thread: u64) {
        for object in self.objects.values_mut() {
            if let Object::Mutex {
                owner,
                recursion,
                abandoned,
            } = object
                && *owner == Some(thread)
            {
                *owner = None;
                *recursion = 0;
                *abandoned = true;
            }
        }
    }
    /// External readiness is used for immutable signaled thread/process objects.
    /// Validate the entire set before acquiring anything; WaitAll is atomic.
    pub fn wait(
        &mut self,
        handles: &[u64],
        all: bool,
        thread: u64,
        external: &BTreeMap<u64, bool>,
    ) -> Result<Option<u32>, u32> {
        if handles.is_empty() || handles.len() > MAX_WAIT {
            return Err(87);
        }
        let mut identities = Vec::new();
        let mut ready = Vec::new();
        for handle in handles {
            if let Some(id) = self.handles.get(handle) {
                self.access(*handle, 0x100000)?;
                // Two handles to one object are invalid only when every object must be signaled.
                if all && identities.contains(id) {
                    return Err(87);
                }
                identities.push(*id);
                let object = &self.objects[id];
                ready.push(match object {
                    Object::Event { signaled, .. } => *signaled,
                    Object::Mutex {
                        owner, recursion, ..
                    } => {
                        if *owner == Some(thread) && *recursion == u32::MAX {
                            return Err(8);
                        }
                        owner.is_none() || *owner == Some(thread)
                    }
                    Object::Semaphore { count, .. } => *count != 0,
                    Object::Timer { signaled, .. } => *signaled,
                });
            } else {
                if all && handles.iter().filter(|h| *h == handle).count() != 1 {
                    return Err(87);
                }
                ready.push(*external.get(handle).ok_or(6u32)?);
            }
        }
        let selected = if all {
            if !ready.iter().all(|v| *v) {
                return Ok(None);
            }
            (0..handles.len()).collect::<Vec<_>>()
        } else {
            let Some(index) = ready.iter().position(|v| *v) else {
                return Ok(None);
            };
            vec![index]
        };
        let mut abandoned = None;
        for index in &selected {
            if let Some(id) = self.handles.get(&handles[*index]) {
                match self.objects.get_mut(id).unwrap() {
                    Object::Event { manual, signaled }
                    | Object::Timer {
                        manual, signaled, ..
                    } => {
                        if !*manual {
                            *signaled = false;
                        }
                    }
                    Object::Mutex {
                        owner,
                        recursion,
                        abandoned: flag,
                    } => {
                        *owner = Some(thread);
                        *recursion += 1;
                        if *flag {
                            abandoned.get_or_insert(*index);
                            *flag = false;
                        }
                    }
                    Object::Semaphore { count, .. } => *count -= 1,
                }
            }
        }
        Ok(Some(
            abandoned.map_or(if all { 0 } else { selected[0] as u32 }, |i| {
                0x80 + i as u32
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handle_issuance_exhaustion_never_crosses_namespaces_or_publishes_partial_objects() {
        let mut dispatcher = Dispatcher {
            next: HANDLE_SLOTS - 3,
            ..Default::default()
        };
        let kind = Object::Event {
            manual: false,
            signaled: true,
        };
        let (handle, _) = dispatcher
            .create(kind.clone(), Some("last".into()))
            .unwrap();
        assert_eq!(handle, HANDLE_LIMIT - 4);
        assert_eq!(dispatcher.create(kind.clone(), Some("new".into())), Err(8));
        assert_eq!(dispatcher.create(kind.clone(), Some("last".into())), Err(8));
        assert_eq!(dispatcher.open("last", &kind), Err(8));
        assert_eq!(dispatcher.duplicate(handle), Err(8));
        assert_eq!(dispatcher.objects.len(), 1);
        assert_eq!(dispatcher.handles.len(), 1);
        assert_eq!(dispatcher.names.len(), 1);
        assert_eq!(
            dispatcher.wait(&[handle], false, 1, &BTreeMap::new()),
            Ok(Some(0))
        );
        dispatcher.next = u64::MAX;
        assert_eq!(dispatcher.create(kind, None), Err(8));
        assert_eq!(dispatcher.handles.len(), 1);
        assert!(dispatcher.close(handle));
    }
    #[test]
    fn wait_all_rolls_back_consumption_and_aliases_cannot_acquire_twice() {
        let mut d = Dispatcher::default();
        let (a, _) = d
            .create(
                Object::Semaphore {
                    count: 1,
                    maximum: 2,
                },
                None,
            )
            .unwrap();
        let (b, _) = d
            .create(
                Object::Event {
                    manual: false,
                    signaled: false,
                },
                None,
            )
            .unwrap();
        let e = BTreeMap::new();
        assert_eq!(d.wait(&[a, b], true, 1, &e), Ok(None));
        assert_eq!(d.wait(&[a], false, 1, &e), Ok(Some(0)));
        assert_eq!(d.wait(&[a], false, 1, &e), Ok(None));
        let alias = d.duplicate(a).unwrap();
        assert_eq!(d.wait(&[a, alias], true, 1, &e), Err(87));
        assert_eq!(d.wait(&[a, a], true, 1, &e), Err(87));
        // Wait-any accepts the same object twice, as the installed library does.
        d.release_semaphore(a, 1).unwrap();
        assert_eq!(d.wait(&[b, a, alias], false, 1, &e), Ok(Some(1)));
        assert_eq!(d.wait(&[alias, alias], false, 1, &e), Ok(None));
    }
    #[test]
    fn timers_expire_once_per_catch_up_and_only_bound_the_waits_they_can_end() {
        let timer = |manual| Object::Timer {
            manual,
            signaled: false,
            due: None,
            period: 0,
            apc: None,
        };
        let mut d = Dispatcher::default();
        let e = BTreeMap::new();
        let (auto, _) = d.create(timer(false), None).unwrap();
        let (manual, _) = d.create(timer(true), Some("t".into())).unwrap();
        assert_eq!(d.timer_deadline(&[auto, manual], None), None);
        d.set_timer(auto, 100, 50, None).unwrap();
        assert_eq!(d.timer_deadline(&[auto], None), Some(100));
        assert_eq!(d.timer_deadline(&[manual], Some(1)), None);
        assert!(d.expire_timers(99).is_empty());
        assert_eq!(d.wait(&[auto], false, 1, &e), Ok(None));
        // Three periods pass at once: one signal, and the schedule keeps its phase.
        assert!(d.expire_timers(230).is_empty());
        assert_eq!(d.timer_deadline(&[auto], None), None);
        assert_eq!(d.wait(&[auto], false, 1, &e), Ok(Some(0)));
        assert_eq!(d.wait(&[auto], false, 1, &e), Ok(None));
        assert_eq!(d.timer_deadline(&[auto], None), Some(250));
        // Setting clears a manual timer's signal; cancelling keeps it.
        let apc = TimerApc {
            thread: 7,
            target: 0x1000,
            argument: 5,
        };
        let id = d.set_timer(manual, 10, 0, Some(apc)).unwrap();
        assert_eq!(d.timer_deadline(&[], Some(7)), Some(10));
        assert_eq!(
            d.expire_timers(240),
            [TimerExpiry {
                timer: id,
                due: 10,
                apc
            }]
        );
        assert_eq!(d.cancel_timer(manual), Ok(id));
        assert_eq!(d.wait(&[manual], false, 1, &e), Ok(Some(0)));
        d.set_timer(manual, 1000, 0, None).unwrap();
        assert_eq!(d.wait(&[manual], false, 1, &e), Ok(None));
        // Rights: a new object grants nothing on request, an existing one refuses it.
        let alias = d.open("t", &timer(false)).unwrap();
        assert_eq!(d.request(alias, 0, false), Err(5));
        assert_eq!(d.request(alias, 0x8000_0000, false), Ok(()));
        assert_eq!(d.set_timer(alias, 1, 0, None), Err(5));
        assert_eq!(d.cancel_timer(0x1234), Err(6));
        assert!(d.close(alias) && d.close(manual) && !d.timer_exists(id));
    }
    #[test]
    fn releasing_a_mutex_needs_no_access_right() {
        let mut d = Dispatcher::default();
        let (h, _) = d
            .create(
                Object::Mutex {
                    owner: Some(1),
                    recursion: 1,
                    abandoned: false,
                },
                None,
            )
            .unwrap();
        let synchronize = d.duplicate_access(h, Some(0x100000), false).unwrap();
        let query = d.duplicate_access(h, Some(1), false).unwrap();
        assert_eq!(d.release_mutex(query, 1), Ok(()));
        assert_eq!(d.release_mutex(synchronize, 1), Err(288));
        assert_eq!(d.wait(&[synchronize], false, 1, &BTreeMap::new()), Ok(Some(0)));
        assert_eq!(d.release_mutex(synchronize, 1), Ok(()));
    }
    #[test]
    fn dispatcher_handles_preserve_access_and_independent_flags() {
        let mut d = Dispatcher::default();
        let (h, _) = d
            .create(
                Object::Event {
                    manual: false,
                    signaled: true,
                },
                None,
            )
            .unwrap();
        let alias = d.duplicate_access(h, Some(0x100000), true).unwrap();
        assert_eq!(d.flags(alias), Ok(1));
        assert_eq!(d.event(alias, false), Err(5));
        assert_eq!(d.duplicate_access(alias, Some(0x1fffff), false), Err(5));
        d.set_flags(h, 2, 2).unwrap();
        assert_eq!(d.close_checked(h), Err(6));
        assert_eq!(d.wait(&[alias], false, 1, &BTreeMap::new()), Ok(Some(0)));
        d.set_flags(h, 2, 0).unwrap();
        assert_eq!(d.close_checked(h), Ok(true));
        assert_eq!(d.wait(&[alias], false, 1, &BTreeMap::new()), Ok(None));
        let denied = d.duplicate_access(alias, Some(0), false).unwrap();
        assert_eq!(d.wait(&[denied], false, 1, &BTreeMap::new()), Err(5));
        assert_eq!(d.close_checked(alias), Ok(true));
        assert_eq!(d.close_checked(denied), Ok(true));
    }
    #[test]
    fn mutex_recursion_abandonment_and_named_object_lifetime() {
        let mut d = Dispatcher::default();
        let kind = Object::Mutex {
            owner: None,
            recursion: 0,
            abandoned: false,
        };
        let (a, exists) = d.create(kind.clone(), Some("guard".into())).unwrap();
        assert!(!exists);
        let (b, exists) = d.create(kind, Some("guard".into())).unwrap();
        assert!(exists);
        let e = BTreeMap::new();
        assert_eq!(d.wait(&[a], false, 1, &e), Ok(Some(0)));
        assert_eq!(d.wait(&[b], false, 1, &e), Ok(Some(0)));
        assert_eq!(d.wait(&[b], false, 2, &e), Ok(None));
        assert_eq!(d.release_mutex(b, 2), Err(288));
        d.abandon(1);
        assert_eq!(d.wait(&[b], false, 2, &e), Ok(Some(0x80)));
        assert!(d.close(a));
        assert!(d.owns(b));
        assert!(d.close(b));
        assert_eq!(
            d.open(
                "guard",
                &Object::Event {
                    manual: false,
                    signaled: false
                }
            ),
            Err(2)
        );
    }
}
