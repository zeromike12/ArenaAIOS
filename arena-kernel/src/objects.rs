//! Kernel native object runtime: `Job`/`Workspace`, `Process`, `Vmo`, `Channel`,
//! `Event`, and `WaitSet` (P06 / ADR-0013, `#![forbid(unsafe_code)]`).
//!
//! # Lock Ordering & Safety Invariants
//!
//! 1. `#![forbid(unsafe_code)]` — all physical frame operations go through
//!    [`crate::mm`] and all user-memory copies go through [`crate::usermem`].
//! 2. `IRQ_HANDLER_DEPTH` NEVER acquires `OBJECTS`.
//! 3. Strict acyclic lock order: `OBJECTS -> MM`, `OBJECTS -> SCHED` (brief
//!    wakeups only). `SCHED` and `MM` never acquire `OBJECTS`.
//! 4. Blocking waits (`sys_waitset_wait`) ALWAYS drop `OBJECTS` BEFORE calling
//!    [`crate::sched::block_on_with_deadline`], guarded against lost wakeups by
//!    [`OBJECT_WAIT_EPOCH`].
//! 5. Iterative refcount release guarantees zero unbounded recursion when
//!    closing channels containing nested transferred handles.

#![forbid(unsafe_code)]

use crate::cap_model::{
    pack_handle, unpack_handle, validate_vmo_map_perms, ChannelMessage, ChannelQueue, HandleEntry,
    HandleTable, JobQuota, JobUsage, ObjectRef, WaitRegistration, WaitSetCore, MAX_CHANNELS,
    MAX_EVENTS, MAX_JOBS, MAX_PROCESSES, MAX_VMOS, MAX_VMO_MAPPINGS_PER_PROCESS, MAX_WAITSETS,
};
use crate::clock;
use crate::mm::{self, AddressSpaceId};
use crate::paging::MapError;
use crate::sched;
use crate::sched_core::{ThreadExitStatus, ThreadId};
use crate::sync::IrqLock;
use crate::timer;
use crate::usermem;
use alloc::vec;
use alloc::vec::Vec;
use arena_abi::elf::PAGE_SIZE;
use arena_abi::syscall::{
    validate_user_range, ChannelRecvArgs, ObjectInfo, ObjectKind, ProcessPersonality,
    WaitEventRecord, CHANNEL_MAX_BYTES, CHANNEL_MAX_HANDLES, ERR_EACCES, ERR_EAGAIN, ERR_EBADF,
    ERR_ECANCELED, ERR_EFAULT, ERR_EINVAL, ERR_EMFILE, ERR_ENOMEM, ERR_EPIPE, ERR_ETIMEDOUT,
    INVALID_HANDLE, RIGHTS_DEFAULT_CHANNEL, RIGHTS_DEFAULT_EVENT, RIGHTS_DEFAULT_VMO,
    RIGHTS_DEFAULT_WAITSET, RIGHT_MANAGE, RIGHT_READ, RIGHT_SIGNAL, RIGHT_WAIT, RIGHT_WRITE,
    SIG_ALL_MASK, SIG_TERMINATED, VMO_MAX_PAGES, WAIT_INFINITE,
};
use core::sync::atomic::{AtomicU64, Ordering};

/// Reserved scheduler wait-channel key woken whenever any kernel object's
/// observable signal mask changes (disjoint from `WAIT_KEY_THREAD_EXIT_BIT`).
const WAIT_KEY_OBJECTS: u64 = 1u64 << 61;

/// Monotonic notification counter incremented on every object signal change so
/// `sys_waitset_wait` never loses a wakeup between polling and blocking.
static OBJECT_WAIT_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Notify any threads waiting in `sys_waitset_wait` that object signals changed.
fn notify_object_change() {
    OBJECT_WAIT_EPOCH.fetch_add(1, Ordering::AcqRel);
    let _ = sched::wake_all_runtime(WAIT_KEY_OBJECTS);
}

/// Live kernel object counts for zero-leak verification.
#[cfg(feature = "test-exit")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectStats {
    /// Active `Job` objects.
    pub jobs: usize,
    /// Active `Process` objects.
    pub processes: usize,
    /// Active `Vmo` objects.
    pub vmos: usize,
    /// Active `Channel` endpoint objects.
    pub channels: usize,
    /// Active `Event` objects.
    pub events: usize,
    /// Active `WaitSet` objects.
    pub waitsets: usize,
    /// Total live capability handles across all processes.
    pub handles: usize,
    /// Total live 4 KiB physical pages owned by live VMOs.
    pub vmo_pages: usize,
}

#[cfg(feature = "test-exit")]
impl ObjectStats {
    /// True iff every kernel object table, handle table, and VMO page count is zero.
    pub const fn all_zero(self) -> bool {
        self.jobs == 0
            && self.processes == 0
            && self.vmos == 0
            && self.channels == 0
            && self.events == 0
            && self.waitsets == 0
            && self.handles == 0
            && self.vmo_pages == 0
    }
}

struct JobSlot {
    generation: u32,
    live: bool,
    killed: bool,
    handle_refs: u32,
    quota: JobQuota,
    usage: JobUsage,
}

impl JobSlot {
    const EMPTY: Self = Self {
        generation: 0,
        live: false,
        killed: false,
        handle_refs: 0,
        quota: JobQuota::default_for_workspace(0),
        usage: JobUsage {
            processes: 0,
            handles: 0,
            vmo_pages: 0,
        },
    };
}

#[derive(Clone, Copy)]
struct VmoMapping {
    vaddr: u64,
    page_count: usize,
    vmo: ObjectRef,
}

struct ProcessSlot {
    generation: u32,
    live: bool,
    exited: bool,
    as_id: Option<AddressSpaceId>,
    cr3_phys: u64,
    #[allow(dead_code)]
    personality: ProcessPersonality,
    job: ObjectRef,
    handles: HandleTable,
    vmo_mappings: Vec<VmoMapping>,
    threads: Vec<ThreadId>,
}

impl ProcessSlot {
    const EMPTY: Self = Self {
        generation: 0,
        live: false,
        exited: false,
        as_id: None,
        cr3_phys: 0,
        personality: ProcessPersonality::Native,
        job: ObjectRef::new(ObjectKind::Job, 0, 0),
        handles: HandleTable::new(),
        vmo_mappings: Vec::new(),
        threads: Vec::new(),
    };
}

struct VmoSlot {
    generation: u32,
    live: bool,
    handle_refs: u32,
    mapping_refs: u32,
    size_bytes: usize,
    owner_job: ObjectRef,
    pages: Vec<u64>,
}

impl VmoSlot {
    const EMPTY: Self = Self {
        generation: 0,
        live: false,
        handle_refs: 0,
        mapping_refs: 0,
        size_bytes: 0,
        owner_job: ObjectRef::new(ObjectKind::Job, 0, 0),
        pages: Vec::new(),
    };
}

struct ChannelSlot {
    generation: u32,
    live: bool,
    handle_refs: u32,
    peer_slot: Option<u16>,
    peer_gen: u32,
    queue: ChannelQueue,
}

impl ChannelSlot {
    const EMPTY: Self = Self {
        generation: 0,
        live: false,
        handle_refs: 0,
        peer_slot: None,
        peer_gen: 0,
        queue: ChannelQueue::new(),
    };
}

struct EventSlot {
    generation: u32,
    live: bool,
    handle_refs: u32,
    signals: u32,
}

impl EventSlot {
    const EMPTY: Self = Self {
        generation: 0,
        live: false,
        handle_refs: 0,
        signals: 0,
    };
}

struct WaitSetSlot {
    generation: u32,
    live: bool,
    handle_refs: u32,
    owner_process: u64,
    core: WaitSetCore,
}

impl WaitSetSlot {
    const EMPTY: Self = Self {
        generation: 0,
        live: false,
        handle_refs: 0,
        owner_process: 0,
        core: WaitSetCore::new(),
    };
}

struct ObjectRegistry {
    jobs: [JobSlot; MAX_JOBS],
    processes: [ProcessSlot; MAX_PROCESSES],
    vmos: [VmoSlot; MAX_VMOS],
    channels: [ChannelSlot; MAX_CHANNELS],
    events: [EventSlot; MAX_EVENTS],
    waitsets: [WaitSetSlot; MAX_WAITSETS],
}

impl ObjectRegistry {
    const fn new() -> Self {
        Self {
            jobs: [const { JobSlot::EMPTY }; MAX_JOBS],
            processes: [const { ProcessSlot::EMPTY }; MAX_PROCESSES],
            vmos: [const { VmoSlot::EMPTY }; MAX_VMOS],
            channels: [const { ChannelSlot::EMPTY }; MAX_CHANNELS],
            events: [const { EventSlot::EMPTY }; MAX_EVENTS],
            waitsets: [const { WaitSetSlot::EMPTY }; MAX_WAITSETS],
        }
    }

    fn next_gen(cur: u32) -> u32 {
        let g = cur.wrapping_add(1);
        if g == 0 {
            1
        } else {
            g
        }
    }

    fn resolve_proc_idx(&self, process_id: u64) -> Result<usize, i64> {
        let Some((idx, gen)) = unpack_handle(process_id) else {
            return Err(ERR_EBADF);
        };
        if idx >= MAX_PROCESSES {
            return Err(ERR_EBADF);
        }
        let p = &self.processes[idx];
        if !p.live || p.generation != gen {
            return Err(ERR_EBADF);
        }
        Ok(idx)
    }

    fn resolve_job_idx(&self, obj: ObjectRef) -> Result<usize, i64> {
        if obj.kind != ObjectKind::Job {
            return Err(ERR_EINVAL);
        }
        let idx = obj.slot as usize;
        if idx >= MAX_JOBS || !self.jobs[idx].live || self.jobs[idx].generation != obj.generation {
            return Err(ERR_EBADF);
        }
        Ok(idx)
    }

    fn resolve_vmo_idx(&self, obj: ObjectRef) -> Result<usize, i64> {
        if obj.kind != ObjectKind::Vmo {
            return Err(ERR_EINVAL);
        }
        let idx = obj.slot as usize;
        if idx >= MAX_VMOS || !self.vmos[idx].live || self.vmos[idx].generation != obj.generation {
            return Err(ERR_EBADF);
        }
        Ok(idx)
    }

    fn resolve_channel_idx(&self, obj: ObjectRef) -> Result<usize, i64> {
        if obj.kind != ObjectKind::Channel {
            return Err(ERR_EINVAL);
        }
        let idx = obj.slot as usize;
        if idx >= MAX_CHANNELS
            || !self.channels[idx].live
            || self.channels[idx].generation != obj.generation
        {
            return Err(ERR_EBADF);
        }
        Ok(idx)
    }

    fn resolve_event_idx(&self, obj: ObjectRef) -> Result<usize, i64> {
        if obj.kind != ObjectKind::Event {
            return Err(ERR_EINVAL);
        }
        let idx = obj.slot as usize;
        if idx >= MAX_EVENTS
            || !self.events[idx].live
            || self.events[idx].generation != obj.generation
        {
            return Err(ERR_EBADF);
        }
        Ok(idx)
    }

    fn resolve_waitset_idx(&self, obj: ObjectRef) -> Result<usize, i64> {
        if obj.kind != ObjectKind::WaitSet {
            return Err(ERR_EINVAL);
        }
        let idx = obj.slot as usize;
        if idx >= MAX_WAITSETS
            || !self.waitsets[idx].live
            || self.waitsets[idx].generation != obj.generation
        {
            return Err(ERR_EBADF);
        }
        Ok(idx)
    }

    /// Increment handle refcount for an existing live object.
    fn inc_ref(&mut self, obj: ObjectRef) {
        match obj.kind {
            ObjectKind::Vmo => {
                if let Ok(i) = self.resolve_vmo_idx(obj) {
                    self.vmos[i].handle_refs += 1;
                }
            }
            ObjectKind::Channel => {
                if let Ok(i) = self.resolve_channel_idx(obj) {
                    self.channels[i].handle_refs += 1;
                }
            }
            ObjectKind::Event => {
                if let Ok(i) = self.resolve_event_idx(obj) {
                    self.events[i].handle_refs += 1;
                }
            }
            ObjectKind::WaitSet => {
                if let Ok(i) = self.resolve_waitset_idx(obj) {
                    self.waitsets[i].handle_refs += 1;
                }
            }
            ObjectKind::Job => {
                if let Ok(i) = self.resolve_job_idx(obj) {
                    self.jobs[i].handle_refs += 1;
                }
            }
            ObjectKind::Process => {}
        }
    }

    /// Iteratively decrement handle refcounts (and destroy any objects hitting
    /// zero), returning `true` if any signal-relevant state changed.
    fn dec_ref_iterative(&mut self, initial: ObjectRef) -> bool {
        let mut stack = Vec::with_capacity(4);
        stack.push(initial);
        let mut signal_changed = false;

        while let Some(obj) = stack.pop() {
            match obj.kind {
                ObjectKind::Vmo => {
                    if let Ok(i) = self.resolve_vmo_idx(obj) {
                        self.vmos[i].handle_refs = self.vmos[i].handle_refs.saturating_sub(1);
                        self.try_reclaim_vmo(i);
                    }
                }
                ObjectKind::Channel => {
                    if let Ok(i) = self.resolve_channel_idx(obj) {
                        self.channels[i].handle_refs =
                            self.channels[i].handle_refs.saturating_sub(1);
                        if self.channels[i].handle_refs == 0 {
                            let drained = self.channels[i].queue.drain_all();
                            for msg in drained {
                                for h in msg.handles.iter().take(msg.handle_count).flatten() {
                                    stack.push(h.object);
                                }
                            }
                            let peer = self.channels[i].peer_slot.take();
                            let peer_gen = self.channels[i].peer_gen;
                            self.channels[i].live = false;
                            self.channels[i].peer_gen = 0;
                            self.channels[i].queue = ChannelQueue::new();
                            if let Some(p_slot) = peer {
                                let p_idx = p_slot as usize;
                                if p_idx < MAX_CHANNELS
                                    && self.channels[p_idx].live
                                    && self.channels[p_idx].generation == peer_gen
                                {
                                    self.channels[p_idx].queue.mark_peer_closed();
                                    self.channels[p_idx].peer_slot = None;
                                    self.channels[p_idx].peer_gen = 0;
                                }
                            }
                            signal_changed = true;
                        }
                    }
                }
                ObjectKind::Event => {
                    if let Ok(i) = self.resolve_event_idx(obj) {
                        self.events[i].handle_refs = self.events[i].handle_refs.saturating_sub(1);
                        if self.events[i].handle_refs == 0 {
                            self.events[i].live = false;
                            self.events[i].signals = 0;
                            signal_changed = true;
                        }
                    }
                }
                ObjectKind::WaitSet => {
                    if let Ok(i) = self.resolve_waitset_idx(obj) {
                        self.waitsets[i].handle_refs =
                            self.waitsets[i].handle_refs.saturating_sub(1);
                        if self.waitsets[i].handle_refs == 0 {
                            self.waitsets[i].live = false;
                            self.waitsets[i].core = WaitSetCore::new();
                            signal_changed = true;
                        }
                    }
                }
                ObjectKind::Job => {
                    if let Ok(i) = self.resolve_job_idx(obj) {
                        self.jobs[i].handle_refs = self.jobs[i].handle_refs.saturating_sub(1);
                        self.try_reclaim_job(i);
                    }
                }
                ObjectKind::Process => {}
            }
        }
        signal_changed
    }

    fn try_reclaim_vmo(&mut self, idx: usize) {
        if !self.vmos[idx].live {
            return;
        }
        if self.vmos[idx].handle_refs == 0 && self.vmos[idx].mapping_refs == 0 {
            let pages = core::mem::take(&mut self.vmos[idx].pages);
            let page_count = pages.len() as u32;
            let owner_job = self.vmos[idx].owner_job;
            self.vmos[idx].live = false;
            self.vmos[idx].size_bytes = 0;
            if let Ok(j_idx) = self.resolve_job_idx(owner_job) {
                self.jobs[j_idx].usage.sub_vmo_pages(page_count);
            }
            for phys in pages {
                let _ = mm::free_frame_runtime(phys);
            }
        }
    }

    fn try_reclaim_job(&mut self, idx: usize) {
        if !self.jobs[idx].live {
            return;
        }
        if self.jobs[idx].handle_refs == 0 && self.jobs[idx].usage.processes == 0 {
            self.jobs[idx].live = false;
            self.jobs[idx].killed = false;
            self.jobs[idx].usage = JobUsage::default();
        }
    }

    /// Observe live `SIG_*` bitmask for an object, returning `None` if destroyed.
    fn live_signals(&self, obj: ObjectRef) -> Option<u32> {
        match obj.kind {
            ObjectKind::Channel => {
                let i = self.resolve_channel_idx(obj).ok()?;
                let ch = &self.channels[i];
                let peer_space = if let Some(ps) = ch.peer_slot {
                    let pi = ps as usize;
                    pi < MAX_CHANNELS
                        && self.channels[pi].live
                        && self.channels[pi].generation == ch.peer_gen
                        && self.channels[pi].queue.len() < arena_abi::syscall::CHANNEL_MAX_MESSAGES
                } else {
                    false
                };
                Some(ch.queue.signals(peer_space))
            }
            ObjectKind::Event => {
                let i = self.resolve_event_idx(obj).ok()?;
                Some(self.events[i].signals)
            }
            ObjectKind::Job => {
                let i = self.resolve_job_idx(obj).ok()?;
                Some(if self.jobs[i].killed {
                    SIG_TERMINATED
                } else {
                    0
                })
            }
            ObjectKind::Process => {
                let idx = obj.slot as usize;
                if idx < MAX_PROCESSES
                    && self.processes[idx].live
                    && self.processes[idx].generation == obj.generation
                {
                    Some(if self.processes[idx].exited {
                        SIG_TERMINATED
                    } else {
                        0
                    })
                } else {
                    None
                }
            }
            ObjectKind::Vmo => {
                let _ = self.resolve_vmo_idx(obj).ok()?;
                Some(0)
            }
            ObjectKind::WaitSet => {
                let _ = self.resolve_waitset_idx(obj).ok()?;
                Some(0)
            }
        }
    }

    /// Cancel any WaitSet registration owned by `owner_process` matching
    /// `raw_handle` when that process closes or transfers `raw_handle`.
    fn cancel_handle_in_waitsets(&mut self, owner_process: u64, raw_handle: u64) -> bool {
        let mut any = false;
        for ws in &mut self.waitsets {
            if ws.live
                && ws.owner_process == owner_process
                && ws.core.cancel_handle(raw_handle).is_some()
            {
                any = true;
            }
        }
        any
    }

    /// Close all capability handles and unmap all VMO mappings belonging to
    /// `proc_idx` (idempotent; preserves private AddressSpace until
    /// `destroy_process`).
    fn release_process_resources(&mut self, proc_idx: usize) -> bool {
        let mut signal_changed = false;
        let proc_pid = pack_handle(proc_idx as u16, self.processes[proc_idx].generation);
        let job_ref = self.processes[proc_idx].job;
        let as_id = self.processes[proc_idx].as_id;

        // 1. Unmap every active VMO mapping without freeing backing frames,
        //    decrementing each VMO's mapping refcount and reclaiming if 0/0.
        let mappings = core::mem::take(&mut self.processes[proc_idx].vmo_mappings);
        for m in mappings {
            if let Some(id) = as_id {
                for p in 0..m.page_count {
                    let va = m.vaddr + (p as u64) * PAGE_SIZE;
                    let _ = mm::unmap_user_page(id, va);
                }
            }
            if let Ok(v_idx) = self.resolve_vmo_idx(m.vmo) {
                self.vmos[v_idx].mapping_refs = self.vmos[v_idx].mapping_refs.saturating_sub(1);
                self.try_reclaim_vmo(v_idx);
            }
        }

        // 2. Drain every capability handle held by this process.
        let mut closed_handles = 0u32;
        while let Some((raw_h, entry)) = self.processes[proc_idx].handles.pop_any() {
            closed_handles += 1;
            if self.cancel_handle_in_waitsets(proc_pid, raw_h) {
                signal_changed = true;
            }
            if self.dec_ref_iterative(entry.object) {
                signal_changed = true;
            }
        }
        if closed_handles > 0 {
            if let Ok(j_idx) = self.resolve_job_idx(job_ref) {
                self.jobs[j_idx].usage.sub_handles(closed_handles);
            }
        }
        self.processes[proc_idx].exited = true;
        signal_changed
    }

    fn insert_handle_with_quota(
        &mut self,
        proc_idx: usize,
        entry: HandleEntry,
    ) -> Result<u64, i64> {
        let job_ref = self.processes[proc_idx].job;
        let j_idx = self.resolve_job_idx(job_ref)?;
        if self.jobs[j_idx].killed {
            return Err(ERR_ECANCELED);
        }
        let quota = self.jobs[j_idx].quota;
        self.jobs[j_idx].usage.try_add_handles(quota, 1)?;
        match self.processes[proc_idx].handles.insert(entry) {
            Ok(h) => Ok(h),
            Err(e) => {
                self.jobs[j_idx].usage.sub_handles(1);
                Err(e)
            }
        }
    }
}

static OBJECTS: IrqLock<ObjectRegistry> = IrqLock::new(
    ObjectRegistry::new(),
    true,
    "objects-lock-reentrant",
    "objects-lock-in-irq",
);

// ---- Kernel management APIs (used by kernel runtime, P07 init, & tests) ----

/// Create a new `Job` rooted at `quota.workspace_id`, returning an owned
/// [`ObjectRef`] (`handle_refs = 1`).
#[allow(dead_code)]
pub fn create_job(quota: JobQuota) -> Result<ObjectRef, i64> {
    let mut reg = OBJECTS.lock();
    for (idx, slot) in reg.jobs.iter_mut().enumerate() {
        if !slot.live {
            let gen = ObjectRegistry::next_gen(slot.generation);
            *slot = JobSlot {
                generation: gen,
                live: true,
                killed: false,
                handle_refs: 1,
                quota,
                usage: JobUsage::default(),
            };
            return Ok(ObjectRef::new(ObjectKind::Job, idx as u16, gen));
        }
    }
    Err(ERR_ENOMEM)
}

/// Release a kernel-owned [`ObjectRef`] to a `Job` or `Event` (reclaiming the
/// slot once all handle and child references hit zero).
#[allow(dead_code)]
pub fn release_job(job_ref: ObjectRef) {
    let notify = {
        let mut reg = OBJECTS.lock();
        reg.dec_ref_iterative(job_ref)
    };
    if notify {
        notify_object_change();
    }
}

/// Create a new kernel `Event` object (`handle_refs = 1`) for granting into
/// Ring 3 processes via [`grant_handle_to_process`].
#[allow(dead_code)]
pub fn create_event() -> Result<ObjectRef, i64> {
    let mut reg = OBJECTS.lock();
    for (idx, slot) in reg.events.iter_mut().enumerate() {
        if !slot.live {
            let gen = ObjectRegistry::next_gen(slot.generation);
            *slot = EventSlot {
                generation: gen,
                live: true,
                handle_refs: 1,
                signals: 0,
            };
            return Ok(ObjectRef::new(ObjectKind::Event, idx as u16, gen));
        }
    }
    Err(ERR_ENOMEM)
}

/// Create a new isolated `Process` inside `job_ref` with its own per-process
/// `AddressSpace`, returning `(process_id, AddressSpaceId, cr3_phys)`.
#[allow(dead_code)]
pub fn create_process(
    job_ref: ObjectRef,
    personality: ProcessPersonality,
) -> Result<(u64, AddressSpaceId, u64), i64> {
    let (as_id, cr3_phys) = mm::create_user_address_space().map_err(|_| ERR_ENOMEM)?;
    let res = {
        let mut reg = OBJECTS.lock();
        let j_idx = match reg.resolve_job_idx(job_ref) {
            Ok(i) => i,
            Err(e) => return rollback_as(as_id, e),
        };
        if reg.jobs[j_idx].killed {
            return rollback_as(as_id, ERR_ECANCELED);
        }
        let quota = reg.jobs[j_idx].quota;
        if let Err(e) = reg.jobs[j_idx].usage.try_add_process(quota) {
            return rollback_as(as_id, e);
        }
        let mut chosen = None;
        for (idx, p) in reg.processes.iter_mut().enumerate() {
            if !p.live {
                let gen = ObjectRegistry::next_gen(p.generation);
                *p = ProcessSlot {
                    generation: gen,
                    live: true,
                    exited: false,
                    as_id: Some(as_id),
                    cr3_phys,
                    personality,
                    job: job_ref,
                    handles: HandleTable::new(),
                    vmo_mappings: Vec::new(),
                    threads: Vec::new(),
                };
                chosen = Some(pack_handle(idx as u16, gen));
                break;
            }
        }
        match chosen {
            Some(pid) => Ok((pid, as_id, cr3_phys)),
            None => {
                reg.jobs[j_idx].usage.sub_process();
                Err(ERR_ENOMEM)
            }
        }
    };
    match res {
        Ok(ok) => Ok(ok),
        Err(e) => rollback_as(as_id, e),
    }
}

fn rollback_as<T>(as_id: AddressSpaceId, err: i64) -> Result<T, i64> {
    let _ = mm::destroy_user_address_space(as_id);
    Err(err)
}

/// Record `tid` as a member thread of `process_id` so `kill_job` can terminate
/// it deterministically.
#[allow(dead_code)]
pub fn register_process_thread(process_id: u64, tid: ThreadId) -> Result<(), i64> {
    let mut reg = OBJECTS.lock();
    let idx = reg.resolve_proc_idx(process_id)?;
    reg.processes[idx].threads.push(tid);
    Ok(())
}

/// Grant a capability handle `(obj, rights)` into `process_id`'s handle table
/// (incrementing `obj`'s refcount and charging `process_id`'s `Job` handle quota).
#[allow(dead_code)]
pub fn grant_handle_to_process(process_id: u64, obj: ObjectRef, rights: u32) -> Result<u64, i64> {
    let mut reg = OBJECTS.lock();
    let idx = reg.resolve_proc_idx(process_id)?;
    let h = reg.insert_handle_with_quota(
        idx,
        HandleEntry {
            object: obj,
            rights,
        },
    )?;
    reg.inc_ref(obj);
    Ok(h)
}

/// Create a linked `Channel` pair and install one endpoint into `proc_a` and
/// the peer endpoint into `proc_b`, returning `(handle_a, handle_b)`.
#[allow(dead_code)]
pub fn create_channel_between(proc_a: u64, proc_b: u64) -> Result<(u64, u64), i64> {
    let mut reg = OBJECTS.lock();
    let idx_a = reg.resolve_proc_idx(proc_a)?;
    let idx_b = reg.resolve_proc_idx(proc_b)?;
    let (ref_a, ref_b) = alloc_channel_pair_inner(&mut reg)?;
    let ha = match reg.insert_handle_with_quota(
        idx_a,
        HandleEntry {
            object: ref_a,
            rights: RIGHTS_DEFAULT_CHANNEL,
        },
    ) {
        Ok(h) => h,
        Err(e) => {
            let _ = reg.dec_ref_iterative(ref_a);
            let _ = reg.dec_ref_iterative(ref_b);
            return Err(e);
        }
    };
    let hb = match reg.insert_handle_with_quota(
        idx_b,
        HandleEntry {
            object: ref_b,
            rights: RIGHTS_DEFAULT_CHANNEL,
        },
    ) {
        Ok(h) => h,
        Err(e) => {
            if let Ok(closed) = reg.processes[idx_a].handles.close(ha) {
                if let Ok(j) = reg.resolve_job_idx(reg.processes[idx_a].job) {
                    reg.jobs[j].usage.sub_handles(1);
                }
                let _ = reg.dec_ref_iterative(closed.object);
            }
            let _ = reg.dec_ref_iterative(ref_b);
            return Err(e);
        }
    };
    Ok((ha, hb))
}

/// Called from [`sched::exit_current_with_status`] whenever a Ring 3 thread
/// bound to `process_id` exits or faults: immediately closes all capability
/// handles (firing `SIG_PEER_CLOSED` to peer channels and waking blocked
/// `WaitSet`s) and unmaps all VMO mappings.
pub fn on_process_thread_exit(process_id: u64) {
    let notify = {
        let mut reg = OBJECTS.lock();
        if let Ok(idx) = reg.resolve_proc_idx(process_id) {
            reg.release_process_resources(idx)
        } else {
            false
        }
    };
    if notify {
        notify_object_change();
    }
}

/// Fully destroy `process_id` (from a different CR3, e.g. boot thread or
/// `kill_job`), reclaiming its `AddressSpace`, handles, VMO mappings, and `Job`
/// process quota.
#[allow(dead_code)]
pub fn destroy_process(process_id: u64) -> Result<(), i64> {
    let (as_id, notify) = {
        let mut reg = OBJECTS.lock();
        let idx = reg.resolve_proc_idx(process_id)?;
        let notify = reg.release_process_resources(idx);
        let as_id = reg.processes[idx].as_id.take();
        let job_ref = reg.processes[idx].job;
        reg.processes[idx].threads = Vec::new();
        reg.processes[idx].vmo_mappings = Vec::new();
        reg.processes[idx].live = false;
        reg.processes[idx].cr3_phys = 0;
        if let Ok(j_idx) = reg.resolve_job_idx(job_ref) {
            reg.jobs[j_idx].usage.sub_process();
            reg.try_reclaim_job(j_idx);
        }
        (as_id, notify)
    };
    if let Some(id) = as_id {
        let _ = mm::destroy_user_address_space(id);
    }
    if notify {
        notify_object_change();
    }
    Ok(())
}

/// Terminate `job_ref` and every member process & thread inside it, reclaiming
/// every VMO, channel, event, waitset, handle, address space, and thread stack
/// cleanly while leaving sibling jobs untouched.
///
/// Returns `Ok(true)` if the calling thread itself belonged to `job_ref` (so
/// `SYS_JOB_KILL` must exit the calling thread immediately).
pub fn kill_job(job_ref: ObjectRef) -> Result<bool, i64> {
    let cur_tid = sched::current_id();
    let cur_pid = sched::current_process_id();
    let (member_procs, member_threads, self_in_job) = {
        let mut reg = OBJECTS.lock();
        let j_idx = reg.resolve_job_idx(job_ref)?;
        reg.jobs[j_idx].killed = true;
        let mut procs = Vec::new();
        let mut threads = Vec::new();
        let mut self_hit = false;
        for (idx, p) in reg.processes.iter().enumerate() {
            if p.live && p.job == job_ref {
                let pid = pack_handle(idx as u16, p.generation);
                if pid == cur_pid {
                    self_hit = true;
                }
                procs.push(pid);
                for &tid in &p.threads {
                    if tid == cur_tid {
                        self_hit = true;
                    }
                    threads.push(tid);
                }
            }
        }
        (procs, threads, self_hit)
    };

    // 1. Force-terminate every non-current member thread in `SCHED`.
    for tid in member_threads {
        if tid != cur_tid {
            let _ = sched::kill_thread(tid, ThreadExitStatus::Exited(137));
        }
    }
    let _ = sched::reap_exited_threads();

    // 2. Destroy every member process whose CR3 is not currently active.
    for pid in member_procs {
        if pid != cur_pid {
            let _ = destroy_process(pid);
        }
    }
    notify_object_change();
    Ok(self_in_job)
}

/// Snapshot live kernel object counts for zero-leak guest verification.
#[cfg(feature = "test-exit")]
pub fn stats() -> ObjectStats {
    let reg = OBJECTS.lock();
    let mut s = ObjectStats::default();
    for j in &reg.jobs {
        if j.live {
            s.jobs += 1;
        }
    }
    for p in &reg.processes {
        if p.live {
            s.processes += 1;
            s.handles += p.handles.live_count();
        }
    }
    for v in &reg.vmos {
        if v.live {
            s.vmos += 1;
            s.vmo_pages += v.pages.len();
        }
    }
    for c in &reg.channels {
        if c.live {
            s.channels += 1;
        }
    }
    for e in &reg.events {
        if e.live {
            s.events += 1;
        }
    }
    for w in &reg.waitsets {
        if w.live {
            s.waitsets += 1;
        }
    }
    s
}

// ---- Internal object allocators --------------------------------------------

fn alloc_channel_pair_inner(reg: &mut ObjectRegistry) -> Result<(ObjectRef, ObjectRef), i64> {
    let mut slot_a = None;
    let mut slot_b = None;
    for (idx, ch) in reg.channels.iter().enumerate() {
        if !ch.live {
            if slot_a.is_none() {
                slot_a = Some(idx);
            } else {
                slot_b = Some(idx);
                break;
            }
        }
    }
    let (Some(ia), Some(ib)) = (slot_a, slot_b) else {
        return Err(ERR_ENOMEM);
    };
    let gen_a = ObjectRegistry::next_gen(reg.channels[ia].generation);
    let gen_b = ObjectRegistry::next_gen(reg.channels[ib].generation);
    reg.channels[ia] = ChannelSlot {
        generation: gen_a,
        live: true,
        handle_refs: 1,
        peer_slot: Some(ib as u16),
        peer_gen: gen_b,
        queue: ChannelQueue::new(),
    };
    reg.channels[ib] = ChannelSlot {
        generation: gen_b,
        live: true,
        handle_refs: 1,
        peer_slot: Some(ia as u16),
        peer_gen: gen_a,
        queue: ChannelQueue::new(),
    };
    Ok((
        ObjectRef::new(ObjectKind::Channel, ia as u16, gen_a),
        ObjectRef::new(ObjectKind::Channel, ib as u16, gen_b),
    ))
}

// ---- Ring 3 Native Syscall Handlers (6..=23) -------------------------------

/// `SYS_HANDLE_CLOSE(handle)`.
pub fn sys_handle_close(process_id: u64, raw_handle: u64) -> i64 {
    let res = {
        let mut reg = OBJECTS.lock();
        let idx = match reg.resolve_proc_idx(process_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let entry = match reg.processes[idx].handles.close(raw_handle) {
            Ok(e) => e,
            Err(e) => return e,
        };
        let job_ref = reg.processes[idx].job;
        if let Ok(j_idx) = reg.resolve_job_idx(job_ref) {
            reg.jobs[j_idx].usage.sub_handles(1);
        }
        let c1 = reg.cancel_handle_in_waitsets(process_id, raw_handle);
        let c2 = reg.dec_ref_iterative(entry.object);
        c1 || c2
    };
    if res {
        notify_object_change();
    }
    0
}

/// `SYS_HANDLE_DUPLICATE(handle, new_rights)`.
pub fn sys_handle_duplicate(process_id: u64, raw_handle: u64, new_rights_u64: u64) -> i64 {
    if new_rights_u64 > u32::MAX as u64 {
        return ERR_EACCES;
    }
    let new_rights = new_rights_u64 as u32;
    let mut reg = OBJECTS.lock();
    let idx = match reg.resolve_proc_idx(process_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let job_ref = reg.processes[idx].job;
    let j_idx = match reg.resolve_job_idx(job_ref) {
        Ok(j) => j,
        Err(e) => return e,
    };
    let quota = reg.jobs[j_idx].quota;
    if let Err(e) = reg.jobs[j_idx].usage.try_add_handles(quota, 1) {
        return e;
    }
    match reg.processes[idx].handles.duplicate(raw_handle, new_rights) {
        Ok((new_h, entry)) => {
            reg.inc_ref(entry.object);
            new_h as i64
        }
        Err(e) => {
            reg.jobs[j_idx].usage.sub_handles(1);
            e
        }
    }
}

/// `SYS_VMO_CREATE(size_bytes, flags)`.
pub fn sys_vmo_create(process_id: u64, size_bytes_u64: u64, flags: u64) -> i64 {
    if flags != 0 || size_bytes_u64 == 0 {
        return ERR_EINVAL;
    }
    let pages_u64 = match size_bytes_u64
        .checked_add(PAGE_SIZE - 1)
        .map(|v| v / PAGE_SIZE)
    {
        Some(p) if p > 0 && p <= VMO_MAX_PAGES as u64 => p,
        _ => return ERR_EINVAL,
    };
    let page_count = pages_u64 as usize;
    let rounded_size = page_count * (PAGE_SIZE as usize);

    // Reserve job VMO page quota and handle quota first.
    let mut reg = OBJECTS.lock();
    let proc_idx = match reg.resolve_proc_idx(process_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let job_ref = reg.processes[proc_idx].job;
    let j_idx = match reg.resolve_job_idx(job_ref) {
        Ok(j) => j,
        Err(e) => return e,
    };
    if reg.jobs[j_idx].killed {
        return ERR_ECANCELED;
    }
    let quota = reg.jobs[j_idx].quota;
    if let Err(e) = reg.jobs[j_idx]
        .usage
        .try_add_vmo_pages(quota, page_count as u32)
    {
        return e;
    }

    let Some(vmo_slot_idx) = reg.vmos.iter().position(|v| !v.live) else {
        reg.jobs[j_idx].usage.sub_vmo_pages(page_count as u32);
        return ERR_ENOMEM;
    };

    // Allocate zero-filled physical frames (`OBJECTS -> MM` lock order).
    let mut frames = Vec::with_capacity(page_count);
    for _ in 0..page_count {
        match mm::alloc_frame_runtime() {
            Ok(p) => frames.push(p),
            Err(_) => {
                for p in frames {
                    let _ = mm::free_frame_runtime(p);
                }
                reg.jobs[j_idx].usage.sub_vmo_pages(page_count as u32);
                return ERR_ENOMEM;
            }
        }
    }

    let gen = ObjectRegistry::next_gen(reg.vmos[vmo_slot_idx].generation);
    let vmo_ref = ObjectRef::new(ObjectKind::Vmo, vmo_slot_idx as u16, gen);
    reg.vmos[vmo_slot_idx] = VmoSlot {
        generation: gen,
        live: true,
        handle_refs: 1,
        mapping_refs: 0,
        size_bytes: rounded_size,
        owner_job: job_ref,
        pages: frames,
    };

    match reg.insert_handle_with_quota(
        proc_idx,
        HandleEntry {
            object: vmo_ref,
            rights: RIGHTS_DEFAULT_VMO,
        },
    ) {
        Ok(h) => h as i64,
        Err(e) => {
            let _ = reg.dec_ref_iterative(vmo_ref);
            e
        }
    }
}

/// `SYS_VMO_READ(handle, offset, user_buf, len)`.
pub fn sys_vmo_read(
    process_id: u64,
    raw_handle: u64,
    offset_u64: u64,
    user_buf: u64,
    len_u64: u64,
) -> i64 {
    if len_u64 > (VMO_MAX_PAGES as u64) * PAGE_SIZE {
        return ERR_EINVAL;
    }
    let len = len_u64 as usize;
    if !validate_user_range(user_buf, len) {
        return ERR_EFAULT;
    }
    let Some(end) = offset_u64.checked_add(len_u64) else {
        return ERR_EINVAL;
    };

    // Copy VMO bytes into a bounded kernel buffer under `OBJECTS -> MM`, then
    // drop `OBJECTS` before copying into Ring 3 via `usermem`.
    let data = {
        let reg = OBJECTS.lock();
        let proc_idx = match reg.resolve_proc_idx(process_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let entry = match reg.processes[proc_idx].handles.lookup(
            raw_handle,
            Some(ObjectKind::Vmo),
            RIGHT_READ,
        ) {
            Ok(e) => e,
            Err(e) => return e,
        };
        let v_idx = match reg.resolve_vmo_idx(entry.object) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let vmo = &reg.vmos[v_idx];
        if end > vmo.size_bytes as u64 {
            return ERR_EINVAL;
        }
        let mut tmp = vec![0u8; len];
        let mut rem = len;
        let mut cur_off = offset_u64 as usize;
        let mut dst_pos = 0usize;
        while rem > 0 {
            let page_idx = cur_off / (PAGE_SIZE as usize);
            let page_off = cur_off % (PAGE_SIZE as usize);
            let chunk = rem.min((PAGE_SIZE as usize) - page_off);
            if mm::read_frame_bytes(
                vmo.pages[page_idx],
                page_off,
                &mut tmp[dst_pos..dst_pos + chunk],
            )
            .is_err()
            {
                return ERR_EFAULT;
            }
            cur_off += chunk;
            dst_pos += chunk;
            rem -= chunk;
        }
        tmp
    };

    if len > 0 {
        if let Err(e) = usermem::copy_to_user(user_buf, &data) {
            return e;
        }
    }
    len as i64
}

/// `SYS_VMO_WRITE(handle, offset, user_buf, len)`.
pub fn sys_vmo_write(
    process_id: u64,
    raw_handle: u64,
    offset_u64: u64,
    user_buf: u64,
    len_u64: u64,
) -> i64 {
    if len_u64 > (VMO_MAX_PAGES as u64) * PAGE_SIZE {
        return ERR_EINVAL;
    }
    let len = len_u64 as usize;
    if !validate_user_range(user_buf, len) {
        return ERR_EFAULT;
    }
    let Some(end) = offset_u64.checked_add(len_u64) else {
        return ERR_EINVAL;
    };

    // Copy source bytes from Ring 3 BEFORE acquiring `OBJECTS`.
    let mut data = vec![0u8; len];
    if len > 0 {
        if let Err(e) = usermem::copy_from_user(&mut data, user_buf) {
            return e;
        }
    }

    let reg = OBJECTS.lock();
    let proc_idx = match reg.resolve_proc_idx(process_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let entry =
        match reg.processes[proc_idx]
            .handles
            .lookup(raw_handle, Some(ObjectKind::Vmo), RIGHT_WRITE)
        {
            Ok(e) => e,
            Err(e) => return e,
        };
    let v_idx = match reg.resolve_vmo_idx(entry.object) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let vmo = &reg.vmos[v_idx];
    if end > vmo.size_bytes as u64 {
        return ERR_EINVAL;
    }
    let mut rem = len;
    let mut cur_off = offset_u64 as usize;
    let mut src_pos = 0usize;
    while rem > 0 {
        let page_idx = cur_off / (PAGE_SIZE as usize);
        let page_off = cur_off % (PAGE_SIZE as usize);
        let chunk = rem.min((PAGE_SIZE as usize) - page_off);
        match mm::write_frame_bytes(
            vmo.pages[page_idx],
            page_off,
            &data[src_pos..src_pos + chunk],
        ) {
            Ok(()) => {}
            Err(MapError::AliasWxConflict) => return ERR_EACCES,
            Err(_) => return ERR_EFAULT,
        }
        cur_off += chunk;
        src_pos += chunk;
        rem -= chunk;
    }
    len as i64
}

/// `SYS_VMO_MAP(handle, vaddr, prot_flags)`.
pub fn sys_vmo_map(process_id: u64, raw_handle: u64, vaddr: u64, prot_flags_u64: u64) -> i64 {
    if !vaddr.is_multiple_of(PAGE_SIZE) || prot_flags_u64 > u32::MAX as u64 {
        return ERR_EINVAL;
    }
    let prot_flags = prot_flags_u64 as u32;

    let mut reg = OBJECTS.lock();
    let proc_idx = match reg.resolve_proc_idx(process_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if reg.processes[proc_idx].vmo_mappings.len() >= MAX_VMO_MAPPINGS_PER_PROCESS {
        return ERR_ENOMEM;
    }
    let Some(as_id) = reg.processes[proc_idx].as_id else {
        return ERR_EINVAL;
    };
    let entry = match reg.processes[proc_idx]
        .handles
        .lookup(raw_handle, Some(ObjectKind::Vmo), 0)
    {
        Ok(e) => e,
        Err(e) => return e,
    };
    let perms = match validate_vmo_map_perms(entry.rights, prot_flags) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let v_idx = match reg.resolve_vmo_idx(entry.object) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let page_count = reg.vmos[v_idx].pages.len();
    let total_bytes = page_count * (PAGE_SIZE as usize);
    if !validate_user_range(vaddr, total_bytes) {
        return ERR_EINVAL;
    }

    // Map every page atomically (rolling back on any conflict / OOM).
    let mut mapped = 0usize;
    for p in 0..page_count {
        let paddr = reg.vmos[v_idx].pages[p];
        let page_va = vaddr + (p as u64) * PAGE_SIZE;
        if let Err(err) = mm::map_user_shared_page(as_id, page_va, paddr, perms) {
            for r in 0..mapped {
                let _ = mm::unmap_user_page(as_id, vaddr + (r as u64) * PAGE_SIZE);
            }
            return match err {
                MapError::AliasWxConflict | MapError::WxViolation => ERR_EACCES,
                MapError::AlreadyMapped => arena_abi::syscall::ERR_EEXIST,
                MapError::OutOfMemory | MapError::AliasLimitReached => ERR_ENOMEM,
                _ => ERR_EINVAL,
            };
        }
        mapped += 1;
    }

    reg.vmos[v_idx].mapping_refs += 1;
    reg.processes[proc_idx].vmo_mappings.push(VmoMapping {
        vaddr,
        page_count,
        vmo: entry.object,
    });
    vaddr as i64
}

/// `SYS_VMO_UNMAP(vaddr, page_count)`.
pub fn sys_vmo_unmap(process_id: u64, vaddr: u64, page_count_u64: u64) -> i64 {
    if !vaddr.is_multiple_of(PAGE_SIZE) || page_count_u64 == 0 {
        return ERR_EINVAL;
    }
    let page_count = page_count_u64 as usize;
    let mut reg = OBJECTS.lock();
    let proc_idx = match reg.resolve_proc_idx(process_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let Some(as_id) = reg.processes[proc_idx].as_id else {
        return ERR_EINVAL;
    };
    let Some(pos) = reg.processes[proc_idx]
        .vmo_mappings
        .iter()
        .position(|m| m.vaddr == vaddr && m.page_count == page_count)
    else {
        return arena_abi::syscall::ERR_ENOENT;
    };
    let mapping = reg.processes[proc_idx].vmo_mappings.remove(pos);
    for p in 0..mapping.page_count {
        let _ = mm::unmap_user_page(as_id, mapping.vaddr + (p as u64) * PAGE_SIZE);
    }
    if let Ok(v_idx) = reg.resolve_vmo_idx(mapping.vmo) {
        reg.vmos[v_idx].mapping_refs = reg.vmos[v_idx].mapping_refs.saturating_sub(1);
        reg.try_reclaim_vmo(v_idx);
    }
    0
}

/// `SYS_CHANNEL_CREATE(out_pair_ptr)`.
pub fn sys_channel_create(process_id: u64, out_pair_ptr: u64) -> i64 {
    if !validate_user_range(out_pair_ptr, 16) {
        return ERR_EFAULT;
    }
    let (h0, h1) = {
        let mut reg = OBJECTS.lock();
        let idx = match reg.resolve_proc_idx(process_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        if reg.processes[idx].handles.free_count() < 2 {
            return ERR_EMFILE;
        }
        let job_ref = reg.processes[idx].job;
        let j_idx = match reg.resolve_job_idx(job_ref) {
            Ok(j) => j,
            Err(e) => return e,
        };
        if reg.jobs[j_idx].killed {
            return ERR_ECANCELED;
        }
        let quota = reg.jobs[j_idx].quota;
        if let Err(e) = reg.jobs[j_idx].usage.try_add_handles(quota, 2) {
            return e;
        }
        let (ref_a, ref_b) = match alloc_channel_pair_inner(&mut reg) {
            Ok(pair) => pair,
            Err(e) => {
                reg.jobs[j_idx].usage.sub_handles(2);
                return e;
            }
        };
        let h0 = match reg.processes[idx].handles.insert(HandleEntry {
            object: ref_a,
            rights: RIGHTS_DEFAULT_CHANNEL,
        }) {
            Ok(h) => h,
            Err(e) => {
                reg.jobs[j_idx].usage.sub_handles(2);
                let _ = reg.dec_ref_iterative(ref_a);
                let _ = reg.dec_ref_iterative(ref_b);
                return e;
            }
        };
        let h1 = match reg.processes[idx].handles.insert(HandleEntry {
            object: ref_b,
            rights: RIGHTS_DEFAULT_CHANNEL,
        }) {
            Ok(h) => h,
            Err(e) => {
                let _ = reg.processes[idx].handles.close(h0);
                reg.jobs[j_idx].usage.sub_handles(2);
                let _ = reg.dec_ref_iterative(ref_a);
                let _ = reg.dec_ref_iterative(ref_b);
                return e;
            }
        };
        (h0, h1)
    };

    let mut out_bytes = [0u8; 16];
    out_bytes[0..8].copy_from_slice(&h0.to_le_bytes());
    out_bytes[8..16].copy_from_slice(&h1.to_le_bytes());
    if let Err(e) = usermem::copy_to_user(out_pair_ptr, &out_bytes) {
        let _ = sys_handle_close(process_id, h0);
        let _ = sys_handle_close(process_id, h1);
        return e;
    }
    0
}

/// `SYS_CHANNEL_SEND(handle, msg_ptr, msg_len, handles_ptr, handles_len)`.
pub fn sys_channel_send(
    process_id: u64,
    raw_handle: u64,
    msg_ptr: u64,
    msg_len_u64: u64,
    handles_ptr: u64,
    handles_len_u64: u64,
) -> i64 {
    if msg_len_u64 > CHANNEL_MAX_BYTES as u64 || handles_len_u64 > CHANNEL_MAX_HANDLES as u64 {
        return ERR_EINVAL;
    }
    let msg_len = msg_len_u64 as usize;
    let handles_len = handles_len_u64 as usize;

    let mut msg_bytes = vec![0u8; msg_len];
    if msg_len > 0 {
        if let Err(e) = usermem::copy_from_user(&mut msg_bytes, msg_ptr) {
            return e;
        }
    }
    let mut raw_handles = [INVALID_HANDLE; CHANNEL_MAX_HANDLES];
    if handles_len > 0 {
        let mut hbuf = [0u8; CHANNEL_MAX_HANDLES * 8];
        let byte_len = handles_len * 8;
        if let Err(e) = usermem::copy_from_user(&mut hbuf[..byte_len], handles_ptr) {
            return e;
        }
        for i in 0..handles_len {
            let mut w = [0u8; 8];
            w.copy_from_slice(&hbuf[i * 8..(i + 1) * 8]);
            raw_handles[i] = u64::from_le_bytes(w);
        }
    }

    let ok = {
        let mut reg = OBJECTS.lock();
        let proc_idx = match reg.resolve_proc_idx(process_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let ch_entry = match reg.processes[proc_idx].handles.lookup(
            raw_handle,
            Some(ObjectKind::Channel),
            RIGHT_WRITE,
        ) {
            Ok(e) => e,
            Err(e) => return e,
        };
        let ch_idx = match reg.resolve_channel_idx(ch_entry.object) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let Some(peer_slot) = reg.channels[ch_idx].peer_slot else {
            return ERR_EPIPE;
        };
        let peer_idx = peer_slot as usize;
        let peer_gen = reg.channels[ch_idx].peer_gen;
        if peer_idx >= MAX_CHANNELS
            || !reg.channels[peer_idx].live
            || reg.channels[peer_idx].generation != peer_gen
        {
            return ERR_EPIPE;
        }
        if reg.channels[peer_idx].queue.len() >= arena_abi::syscall::CHANNEL_MAX_MESSAGES {
            return ERR_EAGAIN;
        }

        // Atomically validate and take transferred handles (forbidding self-send).
        let (moved, count) = match reg.processes[proc_idx]
            .handles
            .take_for_transfer(&raw_handles[..handles_len], Some(ch_entry.object))
        {
            Ok(m) => m,
            Err(e) => return e,
        };
        // Credit sender's job handle usage for the moved handles (object
        // refcounts stay unchanged because ownership moved into the queue!).
        if count > 0 {
            let job_ref = reg.processes[proc_idx].job;
            if let Ok(j_idx) = reg.resolve_job_idx(job_ref) {
                reg.jobs[j_idx].usage.sub_handles(count as u32);
            }
            for &rh in &raw_handles[..count] {
                let _ = reg.cancel_handle_in_waitsets(process_id, rh);
            }
        }
        let msg = match ChannelMessage::new(msg_bytes, moved, count) {
            Ok(m) => m,
            Err(e) => {
                // Defensive rollback (unreachable since lengths were validated).
                for h in moved.iter().take(count).flatten() {
                    let _ = reg.dec_ref_iterative(h.object);
                }
                return e;
            }
        };
        if let Err(e) = reg.channels[peer_idx].queue.push_incoming(msg) {
            // Unreachable since we checked queue.len() above.
            return e;
        }
        true
    };

    if ok {
        notify_object_change();
    }
    0
}

/// `SYS_CHANNEL_RECV(handle, args_ptr)`.
pub fn sys_channel_recv(process_id: u64, raw_handle: u64, args_ptr: u64) -> i64 {
    let mut raw_args = [0u8; 48];
    if let Err(e) = usermem::copy_from_user(&mut raw_args, args_ptr) {
        return e;
    }
    let mut args = ChannelRecvArgs {
        bytes_ptr: u64::from_le_bytes(raw_args[0..8].try_into().unwrap_or([0; 8])),
        bytes_cap: u64::from_le_bytes(raw_args[8..16].try_into().unwrap_or([0; 8])),
        handles_ptr: u64::from_le_bytes(raw_args[16..24].try_into().unwrap_or([0; 8])),
        handles_cap: u64::from_le_bytes(raw_args[24..32].try_into().unwrap_or([0; 8])),
        actual_bytes: 0,
        actual_handles: 0,
    };
    if args.bytes_cap > CHANNEL_MAX_BYTES as u64 || args.handles_cap > CHANNEL_MAX_HANDLES as u64 {
        return ERR_EINVAL;
    }
    if args.bytes_cap > 0 && !validate_user_range(args.bytes_ptr, args.bytes_cap as usize) {
        return ERR_EFAULT;
    }
    if args.handles_cap > 0
        && !validate_user_range(args.handles_ptr, (args.handles_cap as usize) * 8)
    {
        return ERR_EFAULT;
    }

    let (msg_bytes, installed_handles, handle_count) = {
        let mut reg = OBJECTS.lock();
        let proc_idx = match reg.resolve_proc_idx(process_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let ch_entry = match reg.processes[proc_idx].handles.lookup(
            raw_handle,
            Some(ObjectKind::Channel),
            RIGHT_READ,
        ) {
            Ok(e) => e,
            Err(e) => return e,
        };
        let ch_idx = match reg.resolve_channel_idx(ch_entry.object) {
            Ok(i) => i,
            Err(e) => return e,
        };

        // Peek BEFORE popping to verify caller buffer & handle capacity!
        let (need_bytes, need_handles) = match reg.channels[ch_idx].queue.peek_front() {
            Some(m) => (m.bytes.len(), m.handle_count),
            None => {
                return if reg.channels[ch_idx].queue.is_peer_closed() {
                    ERR_EPIPE
                } else {
                    ERR_EAGAIN
                };
            }
        };
        if need_bytes as u64 > args.bytes_cap || need_handles as u64 > args.handles_cap {
            return ERR_EINVAL;
        }
        if reg.processes[proc_idx].handles.free_count() < need_handles {
            return ERR_EMFILE;
        }
        let job_ref = reg.processes[proc_idx].job;
        let j_idx = match reg.resolve_job_idx(job_ref) {
            Ok(j) => j,
            Err(e) => return e,
        };
        let quota = reg.jobs[j_idx].quota;
        if need_handles > 0 {
            if let Err(e) = reg.jobs[j_idx]
                .usage
                .try_add_handles(quota, need_handles as u32)
            {
                return e;
            }
        }

        let msg = match reg.channels[ch_idx].queue.pop_incoming() {
            Ok(m) => m,
            Err(e) => {
                if need_handles > 0 {
                    reg.jobs[j_idx].usage.sub_handles(need_handles as u32);
                }
                return e;
            }
        };
        let mut entries = [HandleEntry {
            object: ObjectRef::new(ObjectKind::Vmo, 0, 0),
            rights: 0,
        }; CHANNEL_MAX_HANDLES];
        for i in 0..msg.handle_count {
            if let Some(e) = msg.handles[i] {
                entries[i] = e;
            }
        }
        let (installed, count) = match reg.processes[proc_idx]
            .handles
            .insert_batch(&entries[..msg.handle_count])
        {
            Ok(res) => res,
            Err(e) => {
                if need_handles > 0 {
                    reg.jobs[j_idx].usage.sub_handles(need_handles as u32);
                }
                for entry in &entries[..msg.handle_count] {
                    let _ = reg.dec_ref_iterative(entry.object);
                }
                return e;
            }
        };
        (msg.bytes, installed, count)
    };

    // Wake any peer waiting for `SIG_WRITABLE` now that a slot freed up.
    notify_object_change();

    let copy_res = (|| -> Result<(), i64> {
        if !msg_bytes.is_empty() {
            usermem::copy_to_user(args.bytes_ptr, &msg_bytes)?;
        }
        if handle_count > 0 {
            let mut hbuf = [0u8; CHANNEL_MAX_HANDLES * 8];
            for i in 0..handle_count {
                hbuf[i * 8..(i + 1) * 8].copy_from_slice(&installed_handles[i].to_le_bytes());
            }
            usermem::copy_to_user(args.handles_ptr, &hbuf[..handle_count * 8])?;
        }
        args.actual_bytes = msg_bytes.len() as u64;
        args.actual_handles = handle_count as u64;
        let mut out_args = [0u8; 48];
        out_args[0..8].copy_from_slice(&args.bytes_ptr.to_le_bytes());
        out_args[8..16].copy_from_slice(&args.bytes_cap.to_le_bytes());
        out_args[16..24].copy_from_slice(&args.handles_ptr.to_le_bytes());
        out_args[24..32].copy_from_slice(&args.handles_cap.to_le_bytes());
        out_args[32..40].copy_from_slice(&args.actual_bytes.to_le_bytes());
        out_args[40..48].copy_from_slice(&args.actual_handles.to_le_bytes());
        usermem::copy_to_user(args_ptr, &out_args)?;
        Ok(())
    })();

    if let Err(e) = copy_res {
        for &h in &installed_handles[..handle_count] {
            let _ = sys_handle_close(process_id, h);
        }
        return e;
    }
    0
}

/// `SYS_EVENT_CREATE(flags)`.
pub fn sys_event_create(process_id: u64, flags: u64) -> i64 {
    if flags != 0 {
        return ERR_EINVAL;
    }
    let mut reg = OBJECTS.lock();
    let proc_idx = match reg.resolve_proc_idx(process_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let Some(ev_idx) = reg.events.iter().position(|e| !e.live) else {
        return ERR_ENOMEM;
    };
    let gen = ObjectRegistry::next_gen(reg.events[ev_idx].generation);
    let ev_ref = ObjectRef::new(ObjectKind::Event, ev_idx as u16, gen);
    reg.events[ev_idx] = EventSlot {
        generation: gen,
        live: true,
        handle_refs: 1,
        signals: 0,
    };
    match reg.insert_handle_with_quota(
        proc_idx,
        HandleEntry {
            object: ev_ref,
            rights: RIGHTS_DEFAULT_EVENT,
        },
    ) {
        Ok(h) => h as i64,
        Err(e) => {
            let _ = reg.dec_ref_iterative(ev_ref);
            e
        }
    }
}

/// `SYS_EVENT_SIGNAL(handle, clear_mask, set_mask)`.
pub fn sys_event_signal(
    process_id: u64,
    raw_handle: u64,
    clear_mask_u64: u64,
    set_mask_u64: u64,
) -> i64 {
    if clear_mask_u64 > u32::MAX as u64 || set_mask_u64 > u32::MAX as u64 {
        return ERR_EINVAL;
    }
    let clear_mask = clear_mask_u64 as u32;
    let set_mask = set_mask_u64 as u32;
    if (clear_mask & !SIG_ALL_MASK) != 0 || (set_mask & !SIG_ALL_MASK) != 0 {
        return ERR_EINVAL;
    }
    {
        let mut reg = OBJECTS.lock();
        let proc_idx = match reg.resolve_proc_idx(process_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let entry = match reg.processes[proc_idx].handles.lookup(
            raw_handle,
            Some(ObjectKind::Event),
            RIGHT_SIGNAL,
        ) {
            Ok(e) => e,
            Err(e) => return e,
        };
        let ev_idx = match reg.resolve_event_idx(entry.object) {
            Ok(i) => i,
            Err(e) => return e,
        };
        reg.events[ev_idx].signals = (reg.events[ev_idx].signals & !clear_mask) | set_mask;
    }
    notify_object_change();
    0
}

/// `SYS_WAITSET_CREATE(flags)`.
pub fn sys_waitset_create(process_id: u64, flags: u64) -> i64 {
    if flags != 0 {
        return ERR_EINVAL;
    }
    let mut reg = OBJECTS.lock();
    let proc_idx = match reg.resolve_proc_idx(process_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let Some(ws_idx) = reg.waitsets.iter().position(|w| !w.live) else {
        return ERR_ENOMEM;
    };
    let gen = ObjectRegistry::next_gen(reg.waitsets[ws_idx].generation);
    let ws_ref = ObjectRef::new(ObjectKind::WaitSet, ws_idx as u16, gen);
    reg.waitsets[ws_idx] = WaitSetSlot {
        generation: gen,
        live: true,
        handle_refs: 1,
        owner_process: process_id,
        core: WaitSetCore::new(),
    };
    match reg.insert_handle_with_quota(
        proc_idx,
        HandleEntry {
            object: ws_ref,
            rights: RIGHTS_DEFAULT_WAITSET,
        },
    ) {
        Ok(h) => h as i64,
        Err(e) => {
            let _ = reg.dec_ref_iterative(ws_ref);
            e
        }
    }
}

/// `SYS_WAITSET_ADD(ws_handle, target_handle, watch_signals, user_key)`.
pub fn sys_waitset_add(
    process_id: u64,
    ws_handle: u64,
    target_handle: u64,
    watch_signals_u64: u64,
    user_key: u64,
) -> i64 {
    if watch_signals_u64 > u32::MAX as u64 {
        return ERR_EINVAL;
    }
    let watch_signals = watch_signals_u64 as u32;
    let mut reg = OBJECTS.lock();
    let proc_idx = match reg.resolve_proc_idx(process_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let ws_entry = match reg.processes[proc_idx].handles.lookup(
        ws_handle,
        Some(ObjectKind::WaitSet),
        RIGHT_WRITE,
    ) {
        Ok(e) => e,
        Err(e) => return e,
    };
    let target_entry = match reg.processes[proc_idx]
        .handles
        .lookup(target_handle, None, RIGHT_WAIT)
    {
        Ok(e) => e,
        Err(e) => return e,
    };
    if target_entry.object.kind == ObjectKind::WaitSet {
        return ERR_EINVAL;
    }
    let ws_idx = match reg.resolve_waitset_idx(ws_entry.object) {
        Ok(i) => i,
        Err(e) => return e,
    };
    match reg.waitsets[ws_idx].core.add(WaitRegistration {
        handle: target_handle,
        object: target_entry.object,
        watch_signals,
        user_key,
    }) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// `SYS_WAITSET_REMOVE(ws_handle, target_handle)`.
pub fn sys_waitset_remove(process_id: u64, ws_handle: u64, target_handle: u64) -> i64 {
    let mut reg = OBJECTS.lock();
    let proc_idx = match reg.resolve_proc_idx(process_id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let ws_entry = match reg.processes[proc_idx].handles.lookup(
        ws_handle,
        Some(ObjectKind::WaitSet),
        RIGHT_WRITE,
    ) {
        Ok(e) => e,
        Err(e) => return e,
    };
    let ws_idx = match reg.resolve_waitset_idx(ws_entry.object) {
        Ok(i) => i,
        Err(e) => return e,
    };
    match reg.waitsets[ws_idx].core.remove(target_handle) {
        Ok(_) => 0,
        Err(e) => e,
    }
}

/// `SYS_WAITSET_WAIT(ws_handle, out_event_ptr, timeout_ns)`.
///
/// Must be called with interrupts enabled (`sti`) so timed blocking can yield
/// cleanly to sibling threads and wake on PIT ticks or object signal changes.
pub fn sys_waitset_wait(
    process_id: u64,
    ws_handle: u64,
    out_event_ptr: u64,
    timeout_ns: u64,
) -> i64 {
    if !validate_user_range(out_event_ptr, core::mem::size_of::<WaitEventRecord>()) {
        return ERR_EFAULT;
    }

    let deadline = if timeout_ns == 0 {
        Some(0u64)
    } else if timeout_ns == WAIT_INFINITE {
        None
    } else {
        Some(clock::sleep_deadline_ns(timer::ticks(), timeout_ns))
    };

    let mut first_pass = true;
    loop {
        let epoch = OBJECT_WAIT_EPOCH.load(Ordering::Acquire);
        let poll_res: Result<Option<WaitEventRecord>, i64> = {
            let mut reg = OBJECTS.lock();
            let proc_idx = match reg.resolve_proc_idx(process_id) {
                Ok(i) => i,
                Err(_) => return ERR_ECANCELED,
            };
            let ws_entry = match reg.processes[proc_idx].handles.lookup(
                ws_handle,
                Some(ObjectKind::WaitSet),
                RIGHT_WAIT,
            ) {
                Ok(e) => e,
                Err(e) => return if first_pass { e } else { ERR_ECANCELED },
            };
            let ws_idx = match reg.resolve_waitset_idx(ws_entry.object) {
                Ok(i) => i,
                Err(_) => return ERR_ECANCELED,
            };
            // Snapshot live signals via immutable borrow of other tables while
            // updating waitset cursor.
            let mut core = core::mem::replace(&mut reg.waitsets[ws_idx].core, WaitSetCore::new());
            let found = core.poll_ready(|obj| reg.live_signals(obj));
            reg.waitsets[ws_idx].core = core;
            Ok(found)
        };
        first_pass = false;

        match poll_res {
            Ok(Some(ev)) => {
                let mut buf = [0u8; 24];
                buf[0..8].copy_from_slice(&ev.user_key.to_le_bytes());
                buf[8..16].copy_from_slice(&ev.handle.to_le_bytes());
                buf[16..20].copy_from_slice(&ev.observed_signals.to_le_bytes());
                buf[20..24].copy_from_slice(&ev.reserved.to_le_bytes());
                return match usermem::copy_to_user(out_event_ptr, &buf) {
                    Ok(()) => 0,
                    Err(e) => e,
                };
            }
            Ok(None) => {}
            Err(e) => return e,
        }

        if timeout_ns == 0 {
            return ERR_ETIMEDOUT;
        }
        if let Some(d) = deadline {
            if clock::deadline_reached(timer::ticks(), d) {
                return ERR_ETIMEDOUT;
            }
        }

        let _ = sched::block_on_with_deadline(WAIT_KEY_OBJECTS, deadline, || {
            OBJECT_WAIT_EPOCH.load(Ordering::Acquire) == epoch
        });
    }
}

/// `SYS_JOB_KILL(job_handle)`.
///
/// Returns `Ok(true)` if the calling thread itself belongs to the killed job
/// (caller must invoke `sched::exit_current_with_status`).
pub fn sys_job_kill(process_id: u64, job_handle: u64) -> Result<bool, i64> {
    let job_ref = {
        let reg = OBJECTS.lock();
        let proc_idx = reg.resolve_proc_idx(process_id)?;
        let entry = reg.processes[proc_idx].handles.lookup(
            job_handle,
            Some(ObjectKind::Job),
            RIGHT_MANAGE,
        )?;
        entry.object
    };
    kill_job(job_ref)
}

/// `SYS_OBJECT_INFO(handle, out_info_ptr)`.
pub fn sys_object_info(process_id: u64, raw_handle: u64, out_info_ptr: u64) -> i64 {
    if !validate_user_range(out_info_ptr, core::mem::size_of::<ObjectInfo>()) {
        return ERR_EFAULT;
    }
    let info = {
        let reg = OBJECTS.lock();
        let proc_idx = match reg.resolve_proc_idx(process_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let entry = match reg.processes[proc_idx].handles.lookup(raw_handle, None, 0) {
            Ok(e) => e,
            Err(e) => return e,
        };
        let proc_ws_id = reg
            .resolve_job_idx(reg.processes[proc_idx].job)
            .map(|j| reg.jobs[j].quota.workspace_id)
            .unwrap_or(0);
        let signals = reg.live_signals(entry.object).unwrap_or(0);
        let (workspace_id, aux_value) = match entry.object.kind {
            ObjectKind::Vmo => {
                let sz = reg
                    .resolve_vmo_idx(entry.object)
                    .map(|i| reg.vmos[i].size_bytes as u64)
                    .unwrap_or(0);
                (proc_ws_id, sz)
            }
            ObjectKind::Channel => {
                let qlen = reg
                    .resolve_channel_idx(entry.object)
                    .map(|i| reg.channels[i].queue.len() as u64)
                    .unwrap_or(0);
                (proc_ws_id, qlen)
            }
            ObjectKind::Job => {
                let (ws_id, procs) = reg
                    .resolve_job_idx(entry.object)
                    .map(|j| {
                        (
                            reg.jobs[j].quota.workspace_id,
                            reg.jobs[j].usage.processes as u64,
                        )
                    })
                    .unwrap_or((proc_ws_id, 0));
                (ws_id, procs)
            }
            _ => (proc_ws_id, 0),
        };
        ObjectInfo {
            kind: entry.object.kind as u32,
            rights: entry.rights,
            signals,
            workspace_id,
            aux_value,
        }
    };

    let mut buf = [0u8; 24];
    buf[0..4].copy_from_slice(&info.kind.to_le_bytes());
    buf[4..8].copy_from_slice(&info.rights.to_le_bytes());
    buf[8..12].copy_from_slice(&info.signals.to_le_bytes());
    buf[12..16].copy_from_slice(&info.workspace_id.to_le_bytes());
    buf[16..24].copy_from_slice(&info.aux_value.to_le_bytes());
    match usermem::copy_to_user(out_info_ptr, &buf) {
        Ok(()) => 0,
        Err(e) => e,
    }
}
