//! Pure native object model, generation-checked capability handle tables,
//! bounded channel queues, waitsets, and `Job`/`Workspace` quotas
//! (host-testable, `#![forbid(unsafe_code)]`, P06 / ADR-0013).
//!
//! Zero raw pointers, zero inline assembly, zero hardware dependencies — every
//! capability attenuation rule, ABA generation guard, atomic handle-transfer
//! rollback, bounded channel queue transition, waitset readiness check, VMO
//! protection/W^X policy, and job quota limit runs identically on the host and
//! inside the freestanding kernel.

#![forbid(unsafe_code)]

use crate::paging::PagePerms;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use arena_abi::syscall::{
    rights_attenuation_valid, ObjectKind, WaitEventRecord, CHANNEL_MAX_BYTES, CHANNEL_MAX_HANDLES,
    CHANNEL_MAX_MESSAGES, ERR_EACCES, ERR_EAGAIN, ERR_EBADF, ERR_EEXIST, ERR_EINVAL, ERR_EMFILE,
    ERR_ENOENT, ERR_ENOMEM, ERR_EPIPE, INVALID_HANDLE, PROT_EXEC, PROT_READ, PROT_VALID_MASK,
    PROT_WRITE, RIGHT_DUPLICATE, RIGHT_EXECUTE, RIGHT_MAP, RIGHT_READ, RIGHT_TRANSFER, RIGHT_WRITE,
    SIG_ALL_MASK, SIG_CANCELED, SIG_PEER_CLOSED, SIG_READABLE, SIG_WRITABLE, WAITSET_MAX_ENTRIES,
};

/// Maximum capability handles per process handle table.
pub const MAX_HANDLES_PER_PROCESS: usize = 64;

/// Maximum concurrent active VMO mappings tracked per process.
pub const MAX_VMO_MAPPINGS_PER_PROCESS: usize = 32;

/// Maximum concurrent `Job` objects in the kernel registry.
pub const MAX_JOBS: usize = 16;

/// Maximum concurrent `Process` objects in the kernel registry.
pub const MAX_PROCESSES: usize = 32;

/// Maximum concurrent `Vmo` objects in the kernel registry.
pub const MAX_VMOS: usize = 64;

/// Maximum concurrent `Channel` endpoints (`32` bidirectional pairs).
pub const MAX_CHANNELS: usize = 64;

/// Maximum concurrent `Event` objects in the kernel registry.
pub const MAX_EVENTS: usize = 64;

/// Maximum concurrent `WaitSet` objects in the kernel registry.
pub const MAX_WAITSETS: usize = 32;

/// Typed, generation-checked kernel object reference.
///
/// Prevents cross-type slot confusion and stale-object aliasing after
/// reclamation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectRef {
    /// Concrete kernel object type.
    pub kind: ObjectKind,
    /// Pool slot index.
    pub slot: u16,
    /// Non-zero monotonic generation assigned when the slot was allocated.
    pub generation: u32,
}

impl ObjectRef {
    /// Construct a typed object reference (`generation >= 1`).
    pub const fn new(kind: ObjectKind, slot: u16, generation: u32) -> Self {
        Self {
            kind,
            slot,
            generation,
        }
    }
}

/// One live capability entry stored inside a process [`HandleTable`] or in
/// flight inside a [`ChannelMessage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleEntry {
    /// Referenced kernel object.
    pub object: ObjectRef,
    /// Effective rights bitmask (`RIGHT_*`).
    pub rights: u32,
}

/// Pack `(slot, generation)` (`generation >= 1`) into an opaque Ring 3 handle.
pub const fn pack_handle(slot: u16, generation: u32) -> u64 {
    ((generation as u64) << 16) | (slot as u64)
}

/// Unpack a Ring 3 handle into `(slot, generation)`, returning `None` for
/// [`INVALID_HANDLE`], zero generation, or out-of-range upper bits.
pub const fn unpack_handle(raw: u64) -> Option<(usize, u32)> {
    if raw == INVALID_HANDLE {
        return None;
    }
    let gen_u64 = raw >> 16;
    if gen_u64 == 0 || gen_u64 > (u32::MAX as u64) {
        return None;
    }
    let slot = (raw & 0xFFFF) as usize;
    Some((slot, gen_u64 as u32))
}

#[derive(Clone, Copy)]
struct HandleSlot {
    generation: u32,
    entry: Option<HandleEntry>,
}

impl HandleSlot {
    const EMPTY: Self = Self {
        generation: 0,
        entry: None,
    };
}

/// Bounded per-process generation-checked capability handle table.
pub struct HandleTable {
    slots: [HandleSlot; MAX_HANDLES_PER_PROCESS],
    live_count: usize,
}

impl HandleTable {
    /// Create an empty handle table with zero live capabilities.
    pub const fn new() -> Self {
        Self {
            slots: [HandleSlot::EMPTY; MAX_HANDLES_PER_PROCESS],
            live_count: 0,
        }
    }

    /// Number of currently occupied handle slots.
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    /// Number of free handle slots remaining in this table.
    pub const fn free_count(&self) -> usize {
        MAX_HANDLES_PER_PROCESS - self.live_count
    }

    /// Insert `entry`, advancing the chosen slot's generation counter (never 0)
    /// and returning its packed opaque Ring 3 handle.
    pub fn insert(&mut self, entry: HandleEntry) -> Result<u64, i64> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.entry.is_none() {
                let mut next_gen = slot.generation.wrapping_add(1);
                if next_gen == 0 {
                    next_gen = 1;
                }
                slot.generation = next_gen;
                slot.entry = Some(entry);
                self.live_count += 1;
                return Ok(pack_handle(idx as u16, next_gen));
            }
        }
        Err(ERR_EMFILE)
    }

    /// Resolve `raw_handle`, validating non-null encoding, slot bounds, exact
    /// generation match, optional [`ObjectKind`], and required `Rights`.
    pub fn lookup(
        &self,
        raw_handle: u64,
        expected_kind: Option<ObjectKind>,
        required_rights: u32,
    ) -> Result<HandleEntry, i64> {
        let Some((idx, gen)) = unpack_handle(raw_handle) else {
            return Err(ERR_EBADF);
        };
        if idx >= MAX_HANDLES_PER_PROCESS {
            return Err(ERR_EBADF);
        }
        let slot = &self.slots[idx];
        if slot.generation != gen {
            return Err(ERR_EBADF);
        }
        let Some(entry) = slot.entry else {
            return Err(ERR_EBADF);
        };
        if let Some(want) = expected_kind {
            if entry.object.kind != want {
                return Err(ERR_EINVAL);
            }
        }
        if (entry.rights & required_rights) != required_rights {
            return Err(ERR_EACCES);
        }
        Ok(entry)
    }

    /// Duplicate `raw_handle` with strictly attenuated `new_rights`.
    ///
    /// Requires [`RIGHT_DUPLICATE`] on `raw_handle` and rejects any attempted
    /// rights escalation or undefined rights bits with [`ERR_EACCES`].
    pub fn duplicate(
        &mut self,
        raw_handle: u64,
        new_rights: u32,
    ) -> Result<(u64, HandleEntry), i64> {
        let entry = self.lookup(raw_handle, None, RIGHT_DUPLICATE)?;
        if !rights_attenuation_valid(entry.rights, new_rights) {
            return Err(ERR_EACCES);
        }
        let dup = HandleEntry {
            object: entry.object,
            rights: new_rights,
        };
        let new_h = self.insert(dup)?;
        Ok((new_h, dup))
    }

    /// Close `raw_handle`, removing its entry and bumping the slot generation
    /// so any subsequent use of `raw_handle` deterministically fails with
    /// [`ERR_EBADF`].
    pub fn close(&mut self, raw_handle: u64) -> Result<HandleEntry, i64> {
        let Some((idx, gen)) = unpack_handle(raw_handle) else {
            return Err(ERR_EBADF);
        };
        if idx >= MAX_HANDLES_PER_PROCESS {
            return Err(ERR_EBADF);
        }
        let slot = &mut self.slots[idx];
        if slot.generation != gen {
            return Err(ERR_EBADF);
        }
        let Some(entry) = slot.entry.take() else {
            return Err(ERR_EBADF);
        };
        let mut bumped = slot.generation.wrapping_add(1);
        if bumped == 0 {
            bumped = 1;
        }
        slot.generation = bumped;
        self.live_count -= 1;
        Ok(entry)
    }

    /// Atomically validate and remove up to [`CHANNEL_MAX_HANDLES`] capability
    /// handles for transfer across a `Channel`.
    ///
    /// Performs ALL validation (valid handle, [`RIGHT_TRANSFER`], no duplicate
    /// handle in the same batch, no transferring `forbidden_self` into itself)
    /// BEFORE mutating any slot so any error leaves the table untouched.
    pub fn take_for_transfer(
        &mut self,
        raw_handles: &[u64],
        forbidden_self: Option<ObjectRef>,
    ) -> Result<([Option<HandleEntry>; CHANNEL_MAX_HANDLES], usize), i64> {
        if raw_handles.len() > CHANNEL_MAX_HANDLES {
            return Err(ERR_EINVAL);
        }
        // Pass 1: validate every handle without mutating.
        for (i, &h) in raw_handles.iter().enumerate() {
            for &prev in &raw_handles[..i] {
                if prev == h {
                    return Err(ERR_EINVAL);
                }
            }
            let entry = self.lookup(h, None, RIGHT_TRANSFER)?;
            if let Some(forbid) = forbidden_self {
                if entry.object == forbid {
                    return Err(ERR_EINVAL);
                }
            }
        }
        // Pass 2: remove all validated handles (infallible after Pass 1).
        let mut out = [None; CHANNEL_MAX_HANDLES];
        for (i, &h) in raw_handles.iter().enumerate() {
            let entry = self.close(h)?;
            out[i] = Some(entry);
        }
        Ok((out, raw_handles.len()))
    }

    /// Atomically install `entries` into free handle slots.
    ///
    /// If fewer than `entries.len()` slots are free, returns [`ERR_EMFILE`]
    /// without installing any handles.
    pub fn insert_batch(
        &mut self,
        entries: &[HandleEntry],
    ) -> Result<([u64; CHANNEL_MAX_HANDLES], usize), i64> {
        if entries.len() > CHANNEL_MAX_HANDLES {
            return Err(ERR_EINVAL);
        }
        if self.free_count() < entries.len() {
            return Err(ERR_EMFILE);
        }
        let mut out = [INVALID_HANDLE; CHANNEL_MAX_HANDLES];
        for (i, &entry) in entries.iter().enumerate() {
            out[i] = self.insert(entry)?;
        }
        Ok((out, entries.len()))
    }

    /// Remove and return the next live handle entry (used during process
    /// destruction to drain and release all held object references cleanly).
    pub fn pop_any(&mut self) -> Option<(u64, HandleEntry)> {
        for idx in 0..MAX_HANDLES_PER_PROCESS {
            if let Some(entry) = self.slots[idx].entry.take() {
                let raw = pack_handle(idx as u16, self.slots[idx].generation);
                let mut bumped = self.slots[idx].generation.wrapping_add(1);
                if bumped == 0 {
                    bumped = 1;
                }
                self.slots[idx].generation = bumped;
                self.live_count -= 1;
                return Some((raw, entry));
            }
        }
        None
    }
}

impl Default for HandleTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Validate Ring 3 `SYS_VMO_MAP` protection flags against held capability
/// rights and global W^X rules, returning the corresponding Ring 3 [`PagePerms`].
pub const fn validate_vmo_map_perms(held_rights: u32, prot_flags: u32) -> Result<PagePerms, i64> {
    if (held_rights & RIGHT_MAP) == 0 {
        return Err(ERR_EACCES);
    }
    if prot_flags == 0 || (prot_flags & !PROT_VALID_MASK) != 0 {
        return Err(ERR_EINVAL);
    }
    let want_r = (prot_flags & PROT_READ) != 0;
    let want_w = (prot_flags & PROT_WRITE) != 0;
    let want_x = (prot_flags & PROT_EXEC) != 0;
    if !want_r {
        return Err(ERR_EINVAL);
    }
    if want_w && want_x {
        // Strict W^X: writable + executable mappings are unconditionally forbidden.
        return Err(ERR_EINVAL);
    }
    if (held_rights & RIGHT_READ) == 0 {
        return Err(ERR_EACCES);
    }
    if want_w && (held_rights & RIGHT_WRITE) == 0 {
        return Err(ERR_EACCES);
    }
    if want_x && (held_rights & RIGHT_EXECUTE) == 0 {
        return Err(ERR_EACCES);
    }
    if want_w {
        Ok(PagePerms::USER_RW)
    } else if want_x {
        Ok(PagePerms::USER_RX)
    } else {
        Ok(PagePerms::USER_RO)
    }
}

/// One queued message inside a bounded [`ChannelQueue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelMessage {
    /// Message payload bytes (`<= CHANNEL_MAX_BYTES`).
    pub bytes: Vec<u8>,
    /// In-flight transferred capability entries (`0..=CHANNEL_MAX_HANDLES`).
    pub handles: [Option<HandleEntry>; CHANNEL_MAX_HANDLES],
    /// Number of valid entries in `handles[..handle_count]`.
    pub handle_count: usize,
}

impl ChannelMessage {
    /// Construct a validated channel message.
    pub fn new(
        bytes: Vec<u8>,
        handles: [Option<HandleEntry>; CHANNEL_MAX_HANDLES],
        handle_count: usize,
    ) -> Result<Self, i64> {
        if bytes.len() > CHANNEL_MAX_BYTES || handle_count > CHANNEL_MAX_HANDLES {
            return Err(ERR_EINVAL);
        }
        Ok(Self {
            bytes,
            handles,
            handle_count,
        })
    }
}

/// Bounded FIFO incoming message queue for one half of a bidirectional `Channel`.
pub struct ChannelQueue {
    messages: VecDeque<ChannelMessage>,
    peer_closed: bool,
}

impl ChannelQueue {
    /// Create an empty, open channel endpoint queue.
    pub const fn new() -> Self {
        Self {
            messages: VecDeque::new(),
            peer_closed: false,
        }
    }

    /// Number of unread messages currently queued.
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    /// True if no unread messages are queued.
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// True once the linked peer endpoint has closed.
    pub const fn is_peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// Mark the linked peer endpoint closed.
    pub fn mark_peer_closed(&mut self) {
        self.peer_closed = true;
    }

    /// Push a message into this endpoint's incoming queue (called by the peer's
    /// `send`). Rejects when full ([`ERR_EAGAIN`]).
    pub fn push_incoming(&mut self, msg: ChannelMessage) -> Result<(), i64> {
        if self.messages.len() >= CHANNEL_MAX_MESSAGES {
            return Err(ERR_EAGAIN);
        }
        self.messages.push_back(msg);
        Ok(())
    }

    /// Inspect the next incoming message without removing it.
    pub fn peek_front(&self) -> Option<&ChannelMessage> {
        self.messages.front()
    }

    /// Pop the next incoming message, returning [`ERR_EPIPE`] if empty and peer
    /// closed, or [`ERR_EAGAIN`] if empty and peer still open.
    pub fn pop_incoming(&mut self) -> Result<ChannelMessage, i64> {
        if let Some(msg) = self.messages.pop_front() {
            Ok(msg)
        } else if self.peer_closed {
            Err(ERR_EPIPE)
        } else {
            Err(ERR_EAGAIN)
        }
    }

    /// Drain all remaining unread messages when this endpoint closes so every
    /// in-flight capability handle reference can be decremented cleanly.
    pub fn drain_all(&mut self) -> Vec<ChannelMessage> {
        let mut out = Vec::with_capacity(self.messages.len());
        while let Some(m) = self.messages.pop_front() {
            out.push(m);
        }
        out
    }

    /// Compute the live observable signals (`SIG_*`) for this endpoint, given
    /// whether the *peer's* incoming queue currently has capacity to accept a send.
    pub fn signals(&self, peer_has_space: bool) -> u32 {
        let mut sig = 0u32;
        if !self.messages.is_empty() {
            sig |= SIG_READABLE;
        }
        if self.peer_closed {
            sig |= SIG_PEER_CLOSED;
        } else if peer_has_space {
            sig |= SIG_WRITABLE;
        }
        sig
    }
}

impl Default for ChannelQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// One registered target watched by a [`WaitSetCore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitRegistration {
    /// Original capability handle supplied by the caller.
    pub handle: u64,
    /// Underlying kernel object being observed.
    pub object: ObjectRef,
    /// Signal mask watched by the caller (`SIG_*`).
    pub watch_signals: u32,
    /// Caller-chosen opaque correlation key echoed in [`WaitEventRecord`].
    pub user_key: u64,
}

/// Bounded multiplexed signal watcher (`WAITSET_MAX_ENTRIES = 32`).
pub struct WaitSetCore {
    entries: [Option<WaitRegistration>; WAITSET_MAX_ENTRIES],
    count: usize,
    cursor: usize,
}

impl WaitSetCore {
    /// Create an empty `WaitSet`.
    pub const fn new() -> Self {
        Self {
            entries: [None; WAITSET_MAX_ENTRIES],
            count: 0,
            cursor: 0,
        }
    }

    /// Number of active watch registrations.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True if no targets are registered.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Register a `(handle, object, watch_signals, user_key)` watch entry.
    ///
    /// Rejects invalid/zero signal masks ([`ERR_EINVAL`]), duplicate `handle`
    /// registrations ([`ERR_EEXIST`]), and full capacity ([`ERR_ENOMEM`]).
    pub fn add(&mut self, reg: WaitRegistration) -> Result<(), i64> {
        if reg.watch_signals == 0 || (reg.watch_signals & !SIG_ALL_MASK) != 0 {
            return Err(ERR_EINVAL);
        }
        let mut free_slot = None;
        for (i, slot) in self.entries.iter().enumerate() {
            match slot {
                Some(existing) if existing.handle == reg.handle => return Err(ERR_EEXIST),
                Some(_) => {}
                None if free_slot.is_none() => free_slot = Some(i),
                None => {}
            }
        }
        let Some(idx) = free_slot else {
            return Err(ERR_ENOMEM);
        };
        self.entries[idx] = Some(reg);
        self.count += 1;
        Ok(())
    }

    /// Unregister `handle`, returning the removed [`WaitRegistration`] or [`ERR_ENOENT`].
    pub fn remove(&mut self, handle: u64) -> Result<WaitRegistration, i64> {
        for slot in &mut self.entries {
            if let Some(existing) = *slot {
                if existing.handle == handle {
                    *slot = None;
                    self.count -= 1;
                    return Ok(existing);
                }
            }
        }
        Err(ERR_ENOENT)
    }

    /// Poll registered entries in fair round-robin order using `observe_signals`
    /// (`Fn(ObjectRef) -> Option<u32>`, returning `None` if the watched object
    /// was closed/destroyed).
    ///
    /// If a watched object disappeared (`None`), removes its entry and returns a
    /// [`SIG_CANCELED`] event record so callers observe cancellation cleanly.
    pub fn poll_ready(
        &mut self,
        mut observe_signals: impl FnMut(ObjectRef) -> Option<u32>,
    ) -> Option<WaitEventRecord> {
        if self.count == 0 {
            return None;
        }
        let start = self.cursor % WAITSET_MAX_ENTRIES;
        for offset in 0..WAITSET_MAX_ENTRIES {
            let idx = (start + offset) % WAITSET_MAX_ENTRIES;
            if let Some(reg) = self.entries[idx] {
                match observe_signals(reg.object) {
                    Some(live_sig) => {
                        let matched = live_sig & (reg.watch_signals | SIG_CANCELED);
                        if matched != 0 {
                            self.cursor = (idx + 1) % WAITSET_MAX_ENTRIES;
                            return Some(WaitEventRecord {
                                user_key: reg.user_key,
                                handle: reg.handle,
                                observed_signals: live_sig,
                                reserved: 0,
                            });
                        }
                    }
                    None => {
                        self.entries[idx] = None;
                        self.count -= 1;
                        self.cursor = (idx + 1) % WAITSET_MAX_ENTRIES;
                        return Some(WaitEventRecord {
                            user_key: reg.user_key,
                            handle: reg.handle,
                            observed_signals: SIG_CANCELED,
                            reserved: 0,
                        });
                    }
                }
            }
        }
        None
    }

    /// Mark any entry watching `handle` as removed and return true if found
    /// (used when a process closes a handle that was registered in a waitset).
    pub fn cancel_handle(&mut self, handle: u64) -> Option<WaitRegistration> {
        self.remove(handle).ok()
    }
}

impl Default for WaitSetCore {
    fn default() -> Self {
        Self::new()
    }
}

/// Hard resource quotas and workspace identity bound to a kernel `Job`
/// (AI-native isolation foundation, ADR-0010 / ADR-0013).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobQuota {
    /// Scoped workspace identity tag (`0` = root/human desktop 0, `>= 1` = agent workspaces).
    pub workspace_id: u32,
    /// Maximum concurrent processes permitted inside this job.
    pub max_processes: u32,
    /// Maximum aggregate live capability handles across all processes in this job.
    pub max_handles: u32,
    /// Maximum aggregate `Vmo` 4 KiB pages charged to this job.
    pub max_vmo_pages: u32,
}

impl JobQuota {
    /// Generous default quota for a standard workspace job.
    pub const fn default_for_workspace(workspace_id: u32) -> Self {
        Self {
            workspace_id,
            max_processes: MAX_PROCESSES as u32,
            max_handles: 256,
            max_vmo_pages: 256,
        }
    }
}

/// Live resource consumption accounting enforced against a [`JobQuota`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JobUsage {
    /// Live processes currently assigned to this job.
    pub processes: u32,
    /// Live capability handles held across all member processes.
    pub handles: u32,
    /// Live 4 KiB `Vmo` pages currently charged to this job.
    pub vmo_pages: u32,
}

impl JobUsage {
    /// Reserve one process slot against `quota`, failing closed with [`ERR_ENOMEM`].
    pub fn try_add_process(&mut self, quota: JobQuota) -> Result<(), i64> {
        let next = self.processes.checked_add(1).ok_or(ERR_ENOMEM)?;
        if next > quota.max_processes {
            return Err(ERR_ENOMEM);
        }
        self.processes = next;
        Ok(())
    }

    /// Release one process slot.
    pub fn sub_process(&mut self) {
        self.processes = self.processes.saturating_sub(1);
    }

    /// Reserve `count` handle slots against `quota`, failing closed with [`ERR_EMFILE`].
    pub fn try_add_handles(&mut self, quota: JobQuota, count: u32) -> Result<(), i64> {
        let next = self.handles.checked_add(count).ok_or(ERR_EMFILE)?;
        if next > quota.max_handles {
            return Err(ERR_EMFILE);
        }
        self.handles = next;
        Ok(())
    }

    /// Release `count` handle slots.
    pub fn sub_handles(&mut self, count: u32) {
        self.handles = self.handles.saturating_sub(count);
    }

    /// Reserve `pages` 4 KiB VMO pages against `quota`, failing closed with [`ERR_ENOMEM`].
    pub fn try_add_vmo_pages(&mut self, quota: JobQuota, pages: u32) -> Result<(), i64> {
        let next = self.vmo_pages.checked_add(pages).ok_or(ERR_ENOMEM)?;
        if next > quota.max_vmo_pages {
            return Err(ERR_ENOMEM);
        }
        self.vmo_pages = next;
        Ok(())
    }

    /// Release `pages` 4 KiB VMO pages.
    pub fn sub_vmo_pages(&mut self, pages: u32) {
        self.vmo_pages = self.vmo_pages.saturating_sub(pages);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_abi::syscall::{
        RIGHTS_DEFAULT_CHANNEL, RIGHTS_DEFAULT_VMO, RIGHT_SIGNAL, RIGHT_WAIT, SIG_SIGNALED,
    };

    #[test]
    fn handle_table_enforces_generations_attenuation_and_stale_rejection() {
        let mut tbl = HandleTable::new();
        let obj = ObjectRef::new(ObjectKind::Vmo, 3, 1);
        let h1 = tbl
            .insert(HandleEntry {
                object: obj,
                rights: RIGHTS_DEFAULT_VMO,
            })
            .unwrap();
        assert_ne!(h1, INVALID_HANDLE);
        assert_eq!(tbl.live_count(), 1);

        // Lookup checks kind and required rights.
        assert!(tbl
            .lookup(h1, Some(ObjectKind::Vmo), RIGHT_READ | RIGHT_WRITE)
            .is_ok());
        assert_eq!(
            tbl.lookup(h1, Some(ObjectKind::Channel), RIGHT_READ),
            Err(ERR_EINVAL)
        );
        assert_eq!(
            tbl.lookup(h1, Some(ObjectKind::Vmo), RIGHT_SIGNAL),
            Err(ERR_EACCES)
        );
        assert_eq!(tbl.lookup(INVALID_HANDLE, None, 0), Err(ERR_EBADF));
        assert_eq!(tbl.lookup(0xDEAD_BEEF_0000_0000, None, 0), Err(ERR_EBADF));

        // Duplicate with monotonic attenuation succeeds; escalation fails closed.
        let (h_ro, dup) = tbl.duplicate(h1, RIGHT_READ | RIGHT_MAP).unwrap();
        assert_eq!(dup.rights, RIGHT_READ | RIGHT_MAP);
        assert_eq!(
            tbl.lookup(h_ro, Some(ObjectKind::Vmo), RIGHT_WRITE),
            Err(ERR_EACCES)
        );
        // h_ro lacks RIGHT_DUPLICATE -> cannot duplicate further.
        assert_eq!(tbl.duplicate(h_ro, RIGHT_READ), Err(ERR_EACCES));
        // Attempting to escalate beyond held rights fails closed.
        assert_eq!(
            tbl.duplicate(h1, RIGHTS_DEFAULT_VMO | RIGHT_SIGNAL),
            Err(ERR_EACCES)
        );

        // Close bumps slot generation so stale h1 cannot alias a newly inserted handle!
        let closed = tbl.close(h1).unwrap();
        assert_eq!(closed.object, obj);
        assert_eq!(tbl.lookup(h1, None, 0), Err(ERR_EBADF));
        assert_eq!(tbl.close(h1), Err(ERR_EBADF));

        let obj2 = ObjectRef::new(ObjectKind::Event, 7, 2);
        let h2 = tbl
            .insert(HandleEntry {
                object: obj2,
                rights: RIGHT_WAIT | RIGHT_SIGNAL,
            })
            .unwrap();
        // Reused slot 0 MUST have a different generation than stale h1!
        assert_ne!(h2, h1);
        assert_eq!(tbl.lookup(h1, None, 0), Err(ERR_EBADF));
        assert_eq!(
            tbl.lookup(h2, Some(ObjectKind::Event), RIGHT_WAIT)
                .unwrap()
                .object,
            obj2
        );
    }

    #[test]
    fn handle_transfer_batch_is_atomic_on_error() {
        let mut tbl = HandleTable::new();
        let ch_obj = ObjectRef::new(ObjectKind::Channel, 0, 1);
        let vmo_obj = ObjectRef::new(ObjectKind::Vmo, 1, 1);
        let h_ch = tbl
            .insert(HandleEntry {
                object: ch_obj,
                rights: RIGHTS_DEFAULT_CHANNEL,
            })
            .unwrap();
        let h_vmo_xfer = tbl
            .insert(HandleEntry {
                object: vmo_obj,
                rights: RIGHT_READ | RIGHT_TRANSFER,
            })
            .unwrap();
        let h_vmo_noxfer = tbl
            .insert(HandleEntry {
                object: vmo_obj,
                rights: RIGHT_READ,
            })
            .unwrap();

        // Batch containing one non-transferable handle MUST fail atomically (h_vmo_xfer still live!).
        assert_eq!(
            tbl.take_for_transfer(&[h_vmo_xfer, h_vmo_noxfer], Some(ch_obj)),
            Err(ERR_EACCES)
        );
        assert!(tbl
            .lookup(h_vmo_xfer, Some(ObjectKind::Vmo), RIGHT_READ)
            .is_ok());

        // Sending a channel endpoint into itself MUST fail atomically.
        assert_eq!(
            tbl.take_for_transfer(&[h_vmo_xfer, h_ch], Some(ch_obj)),
            Err(ERR_EINVAL)
        );
        assert!(tbl
            .lookup(h_vmo_xfer, Some(ObjectKind::Vmo), RIGHT_READ)
            .is_ok());

        // Duplicate handle in same batch MUST fail atomically.
        assert_eq!(
            tbl.take_for_transfer(&[h_vmo_xfer, h_vmo_xfer], Some(ch_obj)),
            Err(ERR_EINVAL)
        );

        // Valid transfer removes handle cleanly.
        let (moved, count) = tbl.take_for_transfer(&[h_vmo_xfer], Some(ch_obj)).unwrap();
        assert_eq!(count, 1);
        assert_eq!(moved[0].unwrap().object, vmo_obj);
        assert_eq!(tbl.lookup(h_vmo_xfer, None, 0), Err(ERR_EBADF));
    }

    #[test]
    fn channel_queue_bounds_signals_and_peer_closed_drain() {
        let mut q = ChannelQueue::new();
        assert_eq!(q.signals(true), SIG_WRITABLE);
        assert_eq!(q.pop_incoming(), Err(ERR_EAGAIN));

        for i in 0..CHANNEL_MAX_MESSAGES {
            let msg =
                ChannelMessage::new(alloc::vec![i as u8], [None; CHANNEL_MAX_HANDLES], 0).unwrap();
            q.push_incoming(msg).unwrap();
        }
        assert_eq!(q.len(), CHANNEL_MAX_MESSAGES);
        assert_eq!(q.signals(false), SIG_READABLE);

        // 17th message rejected with ERR_EAGAIN.
        let overflow =
            ChannelMessage::new(alloc::vec![0xFF], [None; CHANNEL_MAX_HANDLES], 0).unwrap();
        assert_eq!(q.push_incoming(overflow), Err(ERR_EAGAIN));

        // Peer closes: buffered messages remain drainable, THEN ERR_EPIPE!
        q.mark_peer_closed();
        assert_eq!(q.signals(true), SIG_READABLE | SIG_PEER_CLOSED);
        for i in 0..CHANNEL_MAX_MESSAGES {
            let got = q.pop_incoming().unwrap();
            assert_eq!(got.bytes, alloc::vec![i as u8]);
        }
        assert_eq!(q.signals(true), SIG_PEER_CLOSED);
        assert_eq!(q.pop_incoming(), Err(ERR_EPIPE));
    }

    #[test]
    fn waitset_multiplexes_round_robin_and_reports_cancellation() {
        let mut ws = WaitSetCore::new();
        let o1 = ObjectRef::new(ObjectKind::Channel, 0, 1);
        let o2 = ObjectRef::new(ObjectKind::Event, 1, 1);
        ws.add(WaitRegistration {
            handle: pack_handle(0, 1),
            object: o1,
            watch_signals: SIG_READABLE,
            user_key: 101,
        })
        .unwrap();
        ws.add(WaitRegistration {
            handle: pack_handle(1, 1),
            object: o2,
            watch_signals: SIG_SIGNALED,
            user_key: 202,
        })
        .unwrap();
        // Duplicate handle rejected.
        assert_eq!(
            ws.add(WaitRegistration {
                handle: pack_handle(0, 1),
                object: o1,
                watch_signals: SIG_READABLE,
                user_key: 303,
            }),
            Err(ERR_EEXIST)
        );

        // Neither ready.
        assert!(ws.poll_ready(|_| Some(0)).is_none());

        // Both ready -> round-robin alternates 101 then 202.
        let ev1 = ws
            .poll_ready(|_| Some(SIG_READABLE | SIG_SIGNALED))
            .unwrap();
        assert_eq!(ev1.user_key, 101);
        let ev2 = ws
            .poll_ready(|_| Some(SIG_READABLE | SIG_SIGNALED))
            .unwrap();
        assert_eq!(ev2.user_key, 202);

        // Target o1 disappears -> yields SIG_CANCELED and auto-removes entry.
        let cancel = ws
            .poll_ready(|o| if o == o1 { None } else { Some(0) })
            .unwrap();
        assert_eq!(cancel.user_key, 101);
        assert_eq!(cancel.observed_signals, SIG_CANCELED);
        assert_eq!(ws.len(), 1);
    }

    #[test]
    fn vmo_map_perms_enforce_rights_and_strict_wx() {
        assert_eq!(
            validate_vmo_map_perms(RIGHTS_DEFAULT_VMO, PROT_READ | PROT_WRITE),
            Ok(PagePerms::USER_RW)
        );
        assert_eq!(
            validate_vmo_map_perms(RIGHTS_DEFAULT_VMO, PROT_READ | PROT_EXEC),
            Ok(PagePerms::USER_RX)
        );
        assert_eq!(
            validate_vmo_map_perms(RIGHT_READ | RIGHT_MAP, PROT_READ),
            Ok(PagePerms::USER_RO)
        );
        // W+X unconditionally forbidden.
        assert_eq!(
            validate_vmo_map_perms(RIGHTS_DEFAULT_VMO, PROT_READ | PROT_WRITE | PROT_EXEC),
            Err(ERR_EINVAL)
        );
        // Missing RIGHT_WRITE / RIGHT_MAP / RIGHT_EXECUTE denied.
        assert_eq!(
            validate_vmo_map_perms(RIGHT_READ | RIGHT_MAP, PROT_READ | PROT_WRITE),
            Err(ERR_EACCES)
        );
        assert_eq!(
            validate_vmo_map_perms(RIGHT_READ | RIGHT_WRITE, PROT_READ | PROT_WRITE),
            Err(ERR_EACCES)
        );
        assert_eq!(
            validate_vmo_map_perms(RIGHT_READ | RIGHT_MAP, PROT_READ | PROT_EXEC),
            Err(ERR_EACCES)
        );
    }

    #[test]
    fn job_quota_enforces_hard_limits_and_releases_cleanly() {
        let q = JobQuota {
            workspace_id: 7,
            max_processes: 2,
            max_handles: 3,
            max_vmo_pages: 4,
        };
        let mut u = JobUsage::default();
        u.try_add_process(q).unwrap();
        u.try_add_process(q).unwrap();
        assert_eq!(u.try_add_process(q), Err(ERR_ENOMEM));
        u.sub_process();
        u.try_add_process(q).unwrap();

        u.try_add_handles(q, 2).unwrap();
        assert_eq!(u.try_add_handles(q, 2), Err(ERR_EMFILE));
        u.try_add_handles(q, 1).unwrap();
        u.sub_handles(3);

        u.try_add_vmo_pages(q, 4).unwrap();
        assert_eq!(u.try_add_vmo_pages(q, 1), Err(ERR_ENOMEM));
        u.sub_vmo_pages(4);
        assert_eq!(u.vmo_pages, 0);
    }
}
