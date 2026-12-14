//! Pure kernel thread representation, context-switch frame ABI layout, and
//! deterministic single-CPU round-robin scheduler core (host-testable,
//! `#![forbid(unsafe_code)]`).
//!
//! # Context-switch ABI contract (ADR-0009)
//!
//! ArenaOS P03 explicitly distinguishes two context-switch boundaries:
//!
//! 1. **Cooperative function-boundary switch (`arena_switch_context`):**
//!    Occurs at a synchronous Rust call boundary (`yield`, `block`, `sleep`,
//!    `exit`) with interrupts masked (`IF = 0`) and zero locks held. Saves and
//!    restores the SysV AMD64 callee-saved registers (`rbx`, `rbp`, `r12`,
//!    `r13`, `r14`, `r15`), `rflags`, `rsp`, and return `rip` via
//!    [`SwitchFrame`], clearing `DF = 0` (`cld`) on return.
//!
//! 2. **Asynchronous timer-driven preemption (`arena_common_trap_entry` +
//!    `TrapFrame` + `arena_switch_context` + `iretq`):**
//!    When PIT IRQ 0 preempts an executing thread, CPU hardware plus
//!    `arena_common_trap_entry` FIRST saves the **complete** interrupted
//!    integer execution state — all 15 GPRs (caller-saved AND callee-saved),
//!    `RIP`, `CS`, `RFLAGS` (including original `IF` and `DF`), `RSP`, and `SS`
//!    — in a 22-qword (`176`-byte) [`crate::idt::TrapFrame`] on the interrupted
//!    thread's kernel stack. After sending PIC EOI once and exiting IRQ depth
//!    (still with `IF = 0`), `arena_switch_context` switches stacks. When the
//!    preempted thread is later resumed, `arena_switch_context` returns into
//!    `arena_common_trap_entry`, which restores all 15 GPRs and atomically
//!    executes `iretq`.

use crate::clock;
use crate::stack::GuardedStack;

/// Bounded maximum number of concurrent threads in the kernel TCB table
/// (slot 0 = bootstrap thread, slot 1 = dedicated idle thread, slots 2..64 =
/// dynamically spawned kernel threads).
pub const MAX_THREADS: usize = 64;

/// Fixed TCB slot representing the bootstrap execution context.
pub const BOOT_THREAD_SLOT: usize = 0;

/// Fixed TCB slot representing the dedicated idle execution context.
pub const IDLE_THREAD_SLOT: usize = 1;

/// Default preemptive round-robin time slice in PIT ticks (`2` ticks ≈ 20 ms
/// nominal at 100 Hz).
pub const DEFAULT_TIME_SLICE_TICKS: u64 = 2;

/// Initial `RFLAGS` placed in a newly constructed [`SwitchFrame`]: architectural
/// reserved bit 1 set (`0x2`), `IF = 0` (trampoline enables interrupts cleanly
/// after verifying invariants), `DF = 0`.
pub const INITIAL_SWITCH_RFLAGS: u64 = 0x0000_0000_0000_0002;

/// Saved kernel-stack frame pushed/popped by `arena_switch_context`.
///
/// Exact byte layout pinned at compile time (`64` bytes, 16-byte aligned) and
/// matched instruction-for-instruction by `arena-kernel/src/context.rs`.
///
/// For a newly created thread, [`SwitchFrame::for_new_thread`] places this
/// frame at `stack.top - 64` with `rip = arena_thread_trampoline`,
/// `r12 = entry_fn`, and `r13 = arg`. After `arena_switch_context` pops the 7
/// qwords and executes `ret` (popping `rip`), `RSP == stack.top` (16-byte
/// aligned), so the trampoline's `call arena_thread_entry_rust` delivers exact
/// SysV AMD64 alignment (`RSP % 16 == 8`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitchFrame {
    /// Saved `r15` at `[rsp + 0x00]`.
    pub r15: u64,
    /// Saved `r14` at `[rsp + 0x08]`.
    pub r14: u64,
    /// Saved `r13` at `[rsp + 0x10]` (carries `arg` for new-thread trampoline).
    pub r13: u64,
    /// Saved `r12` at `[rsp + 0x18]` (carries `entry_fn` for new-thread trampoline).
    pub r12: u64,
    /// Saved `rbp` at `[rsp + 0x20]`.
    pub rbp: u64,
    /// Saved `rbx` at `[rsp + 0x28]`.
    pub rbx: u64,
    /// Saved `rflags` at `[rsp + 0x30]` (always `IF = 0` during switch).
    pub rflags: u64,
    /// Return instruction pointer at `[rsp + 0x38]` (popped by `ret`).
    pub rip: u64,
}

impl SwitchFrame {
    /// Exact byte size of `SwitchFrame` (`64` bytes = 8 qwords).
    pub const SIZE: usize = 8 * core::mem::size_of::<u64>();

    /// Construct the initial `SwitchFrame` for a newly spawned kernel thread.
    pub const fn for_new_thread(trampoline_addr: u64, entry_addr: u64, arg: u64) -> Self {
        Self {
            r15: 0,
            r14: 0,
            r13: arg,
            r12: entry_addr,
            rbp: 0,
            rbx: 0,
            rflags: INITIAL_SWITCH_RFLAGS,
            rip: trampoline_addr,
        }
    }

    /// Compute the initial `RSP` for a new thread given its 16-byte-aligned
    /// `stack_top`, returning `None` if `stack_top` is misaligned or too small.
    pub const fn initial_rsp(stack_bottom: u64, stack_top: u64) -> Option<u64> {
        if !stack_top.is_multiple_of(16) || stack_top <= stack_bottom {
            return None;
        }
        let Some(rsp) = stack_top.checked_sub(Self::SIZE as u64) else {
            return None;
        };
        if rsp <= stack_bottom {
            return None;
        }
        Some(rsp)
    }

    /// Compute the `RSP` observed at entry to `arena_thread_entry_rust` after
    /// `arena_switch_context` executes `ret` into `arena_thread_trampoline` and
    /// the trampoline executes `call arena_thread_entry_rust`.
    pub const fn entry_callee_rsp(initial_rsp: u64) -> u64 {
        // 7 pops (56 B) + ret (8 B) = +64 B -> stack_top; then `call` pushes 8 B.
        initial_rsp.wrapping_add(Self::SIZE as u64).wrapping_sub(8)
    }
}

// Compile-time ABI layout assertions matching `arena-kernel/src/context.rs`.
const _: () = assert!(core::mem::size_of::<SwitchFrame>() == SwitchFrame::SIZE);
const _: () = assert!(SwitchFrame::SIZE == 64);
const _: () = assert!(SwitchFrame::SIZE.is_multiple_of(16));
const _: () = assert!(core::mem::offset_of!(SwitchFrame, r15) == 0x00);
const _: () = assert!(core::mem::offset_of!(SwitchFrame, r14) == 0x08);
const _: () = assert!(core::mem::offset_of!(SwitchFrame, r13) == 0x10);
const _: () = assert!(core::mem::offset_of!(SwitchFrame, r12) == 0x18);
const _: () = assert!(core::mem::offset_of!(SwitchFrame, rbp) == 0x20);
const _: () = assert!(core::mem::offset_of!(SwitchFrame, rbx) == 0x28);
const _: () = assert!(core::mem::offset_of!(SwitchFrame, rflags) == 0x30);
const _: () = assert!(core::mem::offset_of!(SwitchFrame, rip) == 0x38);

/// Stable, generation-checked kernel thread identifier.
///
/// Encodes `(generation: u32) << 16 | (slot: u16)` with `generation >= 1`,
/// ensuring `ThreadId` is never zero and stale identifiers cannot alias reused
/// TCB slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ThreadId(u64);

impl ThreadId {
    /// Construct a `ThreadId` from `slot` and `generation` (`>= 1`).
    pub const fn from_parts(slot: u16, generation: u32) -> Self {
        Self(((generation as u64) << 16) | (slot as u64))
    }

    /// Raw opaque 64-bit identifier value (for serial diagnostics).
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// TCB slot index encoded in this identifier.
    pub const fn slot(self) -> usize {
        (self.0 & 0xFFFF) as usize
    }

    /// Generation counter encoded in this identifier.
    pub const fn generation(self) -> u32 {
        (self.0 >> 16) as u32
    }
}

/// Explicit kernel thread lifecycle states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    /// TCB slot is unoccupied and available for allocation.
    Unused,
    /// Thread is runnable and resides in the ready queue (or is the dedicated
    /// idle fallback thread).
    Ready,
    /// Thread is currently executing on the CPU (invariant: exactly one).
    Running,
    /// Thread is blocked awaiting an explicit wakeup on `wait_key`.
    Blocked {
        /// Opaque event/channel key for `wake_one`/`wake_all` (0 = direct tid wake).
        wait_key: u64,
    },
    /// Thread is sleeping until the monotonic tick counter reaches `wake_tick`.
    Sleeping {
        /// Monotonic PIT tick deadline.
        wake_tick: u64,
    },
    /// Thread has finished executing and awaits deferred stack reclamation
    /// from a different safe execution context.
    Exited,
    /// Thread has been popped from the exited queue and its stack is actively
    /// being freed outside the scheduler lock.
    Reclaiming,
}

/// Thread Control Block (TCB) stored in the fixed-size scheduler table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadControlBlock {
    /// Current generation of this slot (incremented on every allocation).
    pub generation: u32,
    /// Explicit lifecycle state.
    pub state: ThreadState,
    /// True iff this slot is currently enqueued in the ready queue.
    pub in_ready_queue: bool,
    /// True iff this slot is currently enqueued in the exited zombie queue.
    pub in_exited_queue: bool,
    /// True for slot 0 (UEFI boot stack, never dynamically freed).
    pub is_bootstrap: bool,
    /// True for slot 1 (dedicated idle fallback, never blocked/exited/queued).
    pub is_idle: bool,
    /// Remaining round-robin quantum in PIT ticks while `Running`.
    pub remaining_slice: u64,
    /// Dynamically allocated guarded kernel stack (`None` for bootstrap thread).
    pub stack: Option<GuardedStack>,
    /// Valid stack bounds `(bottom, top)` for runtime RSP sanity checks.
    pub stack_bottom: u64,
    /// Exclusive top of the thread's stack.
    pub stack_top: u64,
    /// Total number of times this thread was scheduled onto the CPU.
    pub run_count: u64,
}

impl ThreadControlBlock {
    const UNUSED: Self = Self {
        generation: 0,
        state: ThreadState::Unused,
        in_ready_queue: false,
        in_exited_queue: false,
        is_bootstrap: false,
        is_idle: false,
        remaining_slice: 0,
        stack: None,
        stack_bottom: 0,
        stack_top: 0,
        run_count: 0,
    };

    /// Current `ThreadId` for this slot if occupied.
    pub const fn id(&self, slot: usize) -> Option<ThreadId> {
        if self.generation == 0 || matches!(self.state, ThreadState::Unused) {
            None
        } else {
            Some(ThreadId::from_parts(slot as u16, self.generation))
        }
    }
}

/// Errors returned by scheduler state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedError {
    /// Scheduler has not been initialized yet.
    NotInitialized,
    /// Scheduler was already initialized.
    AlreadyInitialized,
    /// All [`MAX_THREADS`] TCB slots are occupied.
    ThreadTableFull,
    /// Supplied `ThreadId` is stale, out-of-range, or unoccupied.
    InvalidThreadId,
    /// Target thread is not in `ThreadState::Blocked`.
    NotBlocked,
    /// Attempted to exit or reclaim the bootstrap or idle thread.
    CannotDestroySpecialThread,
    /// Attempted to block or sleep the dedicated idle thread.
    CannotBlockIdleThread,
    /// Slot was not in the expected state for reclamation completion.
    InvalidReclaimState,
}

impl SchedError {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            SchedError::NotInitialized => "sched-not-initialized",
            SchedError::AlreadyInitialized => "sched-already-initialized",
            SchedError::ThreadTableFull => "sched-thread-table-full",
            SchedError::InvalidThreadId => "sched-invalid-thread-id",
            SchedError::NotBlocked => "sched-not-blocked",
            SchedError::CannotDestroySpecialThread => "sched-cannot-destroy-special",
            SchedError::CannotBlockIdleThread => "sched-cannot-block-idle",
            SchedError::InvalidReclaimState => "sched-invalid-reclaim-state",
        }
    }
}

/// Concrete context-switch plan returned after updating scheduler state and
/// dropping the scheduler lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitchPlan {
    /// TCB slot being switched away from.
    pub prev_slot: usize,
    /// TCB slot being switched onto the CPU.
    pub next_slot: usize,
    /// Identifier of previous thread.
    pub prev_id: ThreadId,
    /// Identifier of next thread.
    pub next_id: ThreadId,
}

/// Scheduler runtime accounting snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedStats {
    /// Total live threads (including bootstrap & idle; excluding `Unused`).
    pub live_threads: usize,
    /// Threads currently sitting in the FIFO ready queue.
    pub ready_count: usize,
    /// Exited threads awaiting deferred stack reclamation.
    pub exited_pending: usize,
    /// Total context switches performed.
    pub context_switches: u64,
    /// Total timer-driven preemptive switches performed.
    pub preemptions: u64,
    /// Total cooperative yields performed.
    pub yields: u64,
    /// Total times the idle thread was dispatched.
    pub idle_dispatches: u64,
}

/// Bounded FIFO ring queue of TCB slot indices (zero heap allocation).
#[derive(Clone, Copy, Debug)]
struct SlotRing {
    buf: [u16; MAX_THREADS],
    head: usize,
    len: usize,
}

impl SlotRing {
    const fn new() -> Self {
        Self {
            buf: [0; MAX_THREADS],
            head: 0,
            len: 0,
        }
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn len(&self) -> usize {
        self.len
    }

    fn push_back(&mut self, slot: usize) -> bool {
        if self.len >= MAX_THREADS {
            return false;
        }
        let tail = (self.head + self.len) % MAX_THREADS;
        self.buf[tail] = slot as u16;
        self.len += 1;
        true
    }

    fn pop_front(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let val = self.buf[self.head] as usize;
        self.head = (self.head + 1) % MAX_THREADS;
        self.len -= 1;
        Some(val)
    }

    fn get(&self, offset: usize) -> Option<usize> {
        if offset >= self.len {
            None
        } else {
            Some(self.buf[(self.head + offset) % MAX_THREADS] as usize)
        }
    }
}

/// Pure, allocation-free, deterministic single-CPU round-robin scheduler core.
pub struct SchedulerCore {
    initialized: bool,
    threads: [ThreadControlBlock; MAX_THREADS],
    current: usize,
    ready: SlotRing,
    exited: SlotRing,
    time_slice_ticks: u64,
    live_threads: usize,
    context_switches: u64,
    preemptions: u64,
    yields: u64,
    idle_dispatches: u64,
}

impl SchedulerCore {
    /// Uninitialized scheduler table (const-constructible for static `.bss`).
    pub const fn new() -> Self {
        Self {
            initialized: false,
            threads: [ThreadControlBlock::UNUSED; MAX_THREADS],
            current: BOOT_THREAD_SLOT,
            ready: SlotRing::new(),
            exited: SlotRing::new(),
            time_slice_ticks: DEFAULT_TIME_SLICE_TICKS,
            live_threads: 0,
            context_switches: 0,
            preemptions: 0,
            yields: 0,
            idle_dispatches: 0,
        }
    }

    /// True once [`Self::init`] has succeeded.
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Initialize the scheduler with explicit bootstrap (slot 0) and dedicated
    /// idle (slot 1) threads, returning `(boot_id, idle_id)`.
    pub fn init(
        &mut self,
        boot_stack_bottom: u64,
        boot_stack_top: u64,
        idle_stack: GuardedStack,
    ) -> Result<(ThreadId, ThreadId), SchedError> {
        if self.initialized {
            return Err(SchedError::AlreadyInitialized);
        }
        // Slot 0: Bootstrap thread (currently executing on UEFI-owned guarded boot stack).
        let boot_gen = 1u32;
        self.threads[BOOT_THREAD_SLOT] = ThreadControlBlock {
            generation: boot_gen,
            state: ThreadState::Running,
            in_ready_queue: false,
            in_exited_queue: false,
            is_bootstrap: true,
            is_idle: false,
            remaining_slice: self.time_slice_ticks,
            stack: None,
            stack_bottom: boot_stack_bottom,
            stack_top: boot_stack_top,
            run_count: 1,
        };

        // Slot 1: Dedicated idle fallback thread (never enters ordinary ready queue).
        let idle_gen = 1u32;
        self.threads[IDLE_THREAD_SLOT] = ThreadControlBlock {
            generation: idle_gen,
            state: ThreadState::Ready,
            in_ready_queue: false,
            in_exited_queue: false,
            is_bootstrap: false,
            is_idle: true,
            remaining_slice: self.time_slice_ticks,
            stack: Some(idle_stack),
            stack_bottom: idle_stack.bottom,
            stack_top: idle_stack.top,
            run_count: 0,
        };

        self.current = BOOT_THREAD_SLOT;
        self.ready = SlotRing::new();
        self.exited = SlotRing::new();
        self.live_threads = 2;
        self.context_switches = 0;
        self.preemptions = 0;
        self.yields = 0;
        self.idle_dispatches = 0;
        self.initialized = true;

        Ok((
            ThreadId::from_parts(BOOT_THREAD_SLOT as u16, boot_gen),
            ThreadId::from_parts(IDLE_THREAD_SLOT as u16, idle_gen),
        ))
    }

    /// Current running thread's TCB slot.
    pub const fn current_slot(&self) -> usize {
        self.current
    }

    /// Current running thread's identifier.
    pub const fn current_id(&self) -> Option<ThreadId> {
        if !self.initialized {
            None
        } else {
            self.threads[self.current].id(self.current)
        }
    }

    /// Inspect a live thread's state by `ThreadId`.
    pub fn thread_state(&self, tid: ThreadId) -> Option<ThreadState> {
        let slot = self.resolve_slot(tid).ok()?;
        Some(self.threads[slot].state)
    }

    /// Inspect a live thread's stack bounds `(bottom, top)`.
    pub fn thread_stack_bounds(&self, tid: ThreadId) -> Option<(u64, u64)> {
        let slot = self.resolve_slot(tid).ok()?;
        let t = &self.threads[slot];
        Some((t.stack_bottom, t.stack_top))
    }

    /// True if at least one ordinary thread is sitting in the ready queue.
    pub const fn has_runnable_threads(&self) -> bool {
        !self.ready.is_empty()
    }

    /// Accounting snapshot.
    pub const fn stats(&self) -> SchedStats {
        SchedStats {
            live_threads: self.live_threads,
            ready_count: self.ready.len(),
            exited_pending: self.exited.len(),
            context_switches: self.context_switches,
            preemptions: self.preemptions,
            yields: self.yields,
            idle_dispatches: self.idle_dispatches,
        }
    }

    /// Register a newly prepared kernel thread with its exclusively owned
    /// guarded stack and enqueue it into the ready queue.
    pub fn register_thread(
        &mut self,
        stack: GuardedStack,
    ) -> Result<(usize, ThreadId), SchedError> {
        if !self.initialized {
            return Err(SchedError::NotInitialized);
        }
        let Some(slot) = self
            .threads
            .iter()
            .enumerate()
            .skip(IDLE_THREAD_SLOT + 1)
            .find_map(|(slot, tcb)| matches!(tcb.state, ThreadState::Unused).then_some(slot))
        else {
            return Err(SchedError::ThreadTableFull);
        };

        let next_gen = self.threads[slot].generation.wrapping_add(1).max(1);
        self.threads[slot] = ThreadControlBlock {
            generation: next_gen,
            state: ThreadState::Ready,
            in_ready_queue: false,
            in_exited_queue: false,
            is_bootstrap: false,
            is_idle: false,
            remaining_slice: self.time_slice_ticks,
            stack: Some(stack),
            stack_bottom: stack.bottom,
            stack_top: stack.top,
            run_count: 0,
        };
        self.live_threads += 1;
        self.enqueue_ready(slot);

        Ok((slot, ThreadId::from_parts(slot as u16, next_gen)))
    }

    /// Handle one hardware timer tick at monotonic tick `now_ticks` (called
    /// inside timer IRQ handler with zero heap/MM operations).
    ///
    /// Wakes all sleeping threads whose deadline has arrived and decrements the
    /// current thread's round-robin time slice. Returns `true` iff a preemptive
    /// context switch should occur upon leaving IRQ depth.
    pub fn on_timer_tick(&mut self, now_ticks: u64) -> bool {
        if !self.initialized {
            return false;
        }
        // Wake every expired sleeper deterministically in slot order.
        for slot in 0..MAX_THREADS {
            if let ThreadState::Sleeping { wake_tick } = self.threads[slot].state {
                if clock::deadline_reached(now_ticks, wake_tick) {
                    self.threads[slot].state = ThreadState::Ready;
                    self.enqueue_ready(slot);
                }
            }
        }

        // If idle is running and any ordinary thread became runnable, preempt immediately.
        if self.current == IDLE_THREAD_SLOT {
            return !self.ready.is_empty();
        }

        let cur = &mut self.threads[self.current];
        cur.remaining_slice = cur.remaining_slice.saturating_sub(1);
        if cur.remaining_slice == 0 {
            if !self.ready.is_empty() {
                true
            } else {
                cur.remaining_slice = self.time_slice_ticks;
                false
            }
        } else {
            false
        }
    }

    /// Perform a timer-driven preemptive switch if another thread is ready.
    pub fn prepare_preempt(&mut self) -> Option<SwitchPlan> {
        if !self.initialized {
            return None;
        }
        let next = self.dequeue_ready()?;
        let prev = self.current;
        if prev == next {
            return None;
        }
        self.threads[prev].state = ThreadState::Ready;
        if !self.threads[prev].is_idle {
            self.enqueue_ready(prev);
        }
        let plan = self.dispatch_next(prev, next);
        self.preemptions += 1;
        Some(plan)
    }

    /// Perform a cooperative yield, rotating the current thread to the back of
    /// the ready queue if another ordinary thread is runnable.
    pub fn prepare_yield(&mut self) -> Option<SwitchPlan> {
        if !self.initialized {
            return None;
        }
        self.yields += 1;
        let next = self.dequeue_ready()?;
        let prev = self.current;
        if prev == next {
            self.threads[prev].remaining_slice = self.time_slice_ticks;
            return None;
        }
        self.threads[prev].state = ThreadState::Ready;
        if !self.threads[prev].is_idle {
            self.enqueue_ready(prev);
        }
        Some(self.dispatch_next(prev, next))
    }

    /// Transition the current thread to `Sleeping { wake_tick }` and select the
    /// next runnable thread (or `Idle`).
    ///
    /// Returns `Ok(None)` if `now_ticks >= wake_tick` (deadline already reached).
    pub fn prepare_sleep(
        &mut self,
        now_ticks: u64,
        wake_tick: u64,
    ) -> Result<Option<SwitchPlan>, SchedError> {
        if !self.initialized {
            return Err(SchedError::NotInitialized);
        }
        if self.threads[self.current].is_idle {
            return Err(SchedError::CannotBlockIdleThread);
        }
        if clock::deadline_reached(now_ticks, wake_tick) {
            return Ok(None);
        }
        let prev = self.current;
        self.threads[prev].state = ThreadState::Sleeping { wake_tick };
        let next = self.pick_next_or_idle();
        Ok(Some(self.dispatch_next(prev, next)))
    }

    /// Transition the current thread to `Blocked { wait_key }` and select the
    /// next runnable thread (or `Idle`).
    pub fn prepare_block(&mut self, wait_key: u64) -> Result<SwitchPlan, SchedError> {
        if !self.initialized {
            return Err(SchedError::NotInitialized);
        }
        if self.threads[self.current].is_idle {
            return Err(SchedError::CannotBlockIdleThread);
        }
        let prev = self.current;
        self.threads[prev].state = ThreadState::Blocked { wait_key };
        let next = self.pick_next_or_idle();
        Ok(self.dispatch_next(prev, next))
    }

    /// Wake one thread blocked on `wait_key`, returning its `ThreadId` if found.
    pub fn wake_one(&mut self, wait_key: u64) -> Option<ThreadId> {
        if !self.initialized {
            return None;
        }
        for slot in 0..MAX_THREADS {
            if let ThreadState::Blocked { wait_key: k } = self.threads[slot].state {
                if k == wait_key {
                    self.threads[slot].state = ThreadState::Ready;
                    self.enqueue_ready(slot);
                    return self.threads[slot].id(slot);
                }
            }
        }
        None
    }

    /// Wake every thread blocked on `wait_key`, returning the count woken.
    pub fn wake_all(&mut self, wait_key: u64) -> usize {
        if !self.initialized {
            return 0;
        }
        let mut woken = 0usize;
        for slot in 0..MAX_THREADS {
            if let ThreadState::Blocked { wait_key: k } = self.threads[slot].state {
                if k == wait_key {
                    self.threads[slot].state = ThreadState::Ready;
                    self.enqueue_ready(slot);
                    woken += 1;
                }
            }
        }
        woken
    }

    /// Explicitly wake a specific blocked thread by `ThreadId`.
    pub fn wake_thread(&mut self, tid: ThreadId) -> Result<(), SchedError> {
        if !self.initialized {
            return Err(SchedError::NotInitialized);
        }
        let slot = self.resolve_slot(tid)?;
        if !matches!(self.threads[slot].state, ThreadState::Blocked { .. }) {
            return Err(SchedError::NotBlocked);
        }
        self.threads[slot].state = ThreadState::Ready;
        self.enqueue_ready(slot);
        Ok(())
    }

    /// Terminate the currently executing ordinary thread, queueing its slot for
    /// deferred reclamation from another safe execution context.
    ///
    /// Refuses to exit the bootstrap or idle threads.
    pub fn prepare_exit(&mut self) -> Result<SwitchPlan, SchedError> {
        if !self.initialized {
            return Err(SchedError::NotInitialized);
        }
        let prev = self.current;
        if self.threads[prev].is_idle || self.threads[prev].is_bootstrap {
            return Err(SchedError::CannotDestroySpecialThread);
        }
        self.threads[prev].state = ThreadState::Exited;
        if !self.threads[prev].in_exited_queue {
            self.threads[prev].in_exited_queue = true;
            let pushed = self.exited.push_back(prev);
            debug_assert!(pushed);
        }
        let next = self.pick_next_or_idle();
        Ok(self.dispatch_next(prev, next))
    }

    /// Pop one exited thread whose stack can safely be reclaimed by the current
    /// thread (`slot != current`), transitioning it `Exited -> Reclaiming`.
    ///
    /// Caller MUST drop the scheduler lock before freeing the returned
    /// [`GuardedStack`], then call [`Self::finish_reclaim`] to release the TCB
    /// slot.
    pub fn take_exited_for_reclaim(&mut self) -> Option<(usize, ThreadId, GuardedStack)> {
        if !self.initialized {
            return None;
        }
        let count = self.exited.len();
        for _ in 0..count {
            let slot = self.exited.pop_front()?;
            self.threads[slot].in_exited_queue = false;
            // Never reclaim the currently executing thread's own stack.
            if slot == self.current {
                self.threads[slot].in_exited_queue = true;
                let _ = self.exited.push_back(slot);
                continue;
            }
            if matches!(self.threads[slot].state, ThreadState::Exited) {
                let tid = self.threads[slot].id(slot)?;
                let stack = self.threads[slot].stack.take()?;
                self.threads[slot].state = ThreadState::Reclaiming;
                return Some((slot, tid, stack));
            }
        }
        None
    }

    /// Complete deferred reclamation after the thread's guarded stack has been
    /// unmapped and freed, returning the TCB slot to `Unused` while preserving
    /// its generation counter so stale IDs remain invalid.
    pub fn finish_reclaim(&mut self, slot: usize) -> Result<(), SchedError> {
        if !self.initialized {
            return Err(SchedError::NotInitialized);
        }
        if slot >= MAX_THREADS || slot == self.current {
            return Err(SchedError::InvalidReclaimState);
        }
        let t = &mut self.threads[slot];
        if t.is_idle || t.is_bootstrap {
            return Err(SchedError::CannotDestroySpecialThread);
        }
        if !matches!(t.state, ThreadState::Reclaiming) {
            return Err(SchedError::InvalidReclaimState);
        }
        let keep_gen = t.generation;
        *t = ThreadControlBlock::UNUSED;
        t.generation = keep_gen;
        self.live_threads = self.live_threads.saturating_sub(1);
        Ok(())
    }

    /// Verify all core scheduler invariants (used in host unit tests and
    /// diagnostic assertions).
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if !self.initialized {
            return Ok(());
        }
        // 1. Exactly one Running thread, matching `self.current`.
        let mut running_count = 0usize;
        let mut live_count = 0usize;
        for (slot, t) in self.threads.iter().enumerate() {
            if !matches!(t.state, ThreadState::Unused) {
                live_count += 1;
            }
            if matches!(t.state, ThreadState::Running) {
                running_count += 1;
                if slot != self.current {
                    return Err("running-slot-mismatch");
                }
                if t.in_ready_queue {
                    return Err("running-thread-in-ready-queue");
                }
            }
            if t.is_idle {
                if slot != IDLE_THREAD_SLOT {
                    return Err("idle-wrong-slot");
                }
                if t.in_ready_queue || t.in_exited_queue {
                    return Err("idle-in-queue");
                }
                if !matches!(t.state, ThreadState::Ready | ThreadState::Running) {
                    return Err("idle-invalid-state");
                }
            }
            if matches!(t.state, ThreadState::Ready) && !t.is_idle && !t.in_ready_queue {
                return Err("ready-thread-missing-from-queue");
            }
            if t.in_ready_queue && !matches!(t.state, ThreadState::Ready) {
                return Err("non-ready-thread-marked-queued");
            }
            if t.in_exited_queue && !matches!(t.state, ThreadState::Exited) {
                return Err("non-exited-thread-marked-exited-queue");
            }
        }
        if running_count != 1 {
            return Err("running-count-not-one");
        }
        if live_count != self.live_threads {
            return Err("live-thread-count-mismatch");
        }

        // 2. Ready queue has no duplicates and matches `in_ready_queue` bits.
        let mut seen_ready = [false; MAX_THREADS];
        for i in 0..self.ready.len() {
            let slot = self.ready.get(i).ok_or("ready-ring-corrupt")?;
            if slot >= MAX_THREADS || slot == IDLE_THREAD_SLOT {
                return Err("ready-ring-bad-slot");
            }
            if seen_ready[slot] {
                return Err("duplicate-ready-queue-entry");
            }
            seen_ready[slot] = true;
            if !self.threads[slot].in_ready_queue
                || !matches!(self.threads[slot].state, ThreadState::Ready)
            {
                return Err("ready-ring-state-mismatch");
            }
        }
        for (slot, t) in self.threads.iter().enumerate() {
            if t.in_ready_queue && !seen_ready[slot] {
                return Err("ready-flag-not-in-ring");
            }
        }

        // 3. Exited queue has no duplicates and matches `ThreadState::Exited`.
        let mut seen_exited = [false; MAX_THREADS];
        for i in 0..self.exited.len() {
            let slot = self.exited.get(i).ok_or("exited-ring-corrupt")?;
            if slot >= MAX_THREADS || seen_exited[slot] {
                return Err("duplicate-exited-queue-entry");
            }
            seen_exited[slot] = true;
            if !matches!(self.threads[slot].state, ThreadState::Exited) {
                return Err("exited-ring-state-mismatch");
            }
        }
        Ok(())
    }

    fn resolve_slot(&self, tid: ThreadId) -> Result<usize, SchedError> {
        let slot = tid.slot();
        if slot >= MAX_THREADS || tid.generation() == 0 {
            return Err(SchedError::InvalidThreadId);
        }
        let t = &self.threads[slot];
        if matches!(t.state, ThreadState::Unused) || t.generation != tid.generation() {
            return Err(SchedError::InvalidThreadId);
        }
        Ok(slot)
    }

    fn enqueue_ready(&mut self, slot: usize) {
        debug_assert!(slot < MAX_THREADS && slot != IDLE_THREAD_SLOT);
        if self.threads[slot].in_ready_queue {
            return;
        }
        self.threads[slot].in_ready_queue = true;
        let pushed = self.ready.push_back(slot);
        debug_assert!(pushed);
    }

    fn dequeue_ready(&mut self) -> Option<usize> {
        let slot = self.ready.pop_front()?;
        self.threads[slot].in_ready_queue = false;
        Some(slot)
    }

    fn pick_next_or_idle(&mut self) -> usize {
        self.dequeue_ready().unwrap_or(IDLE_THREAD_SLOT)
    }

    fn dispatch_next(&mut self, prev: usize, next: usize) -> SwitchPlan {
        self.current = next;
        self.threads[next].state = ThreadState::Running;
        self.threads[next].remaining_slice = self.time_slice_ticks;
        self.threads[next].run_count = self.threads[next].run_count.saturating_add(1);
        self.context_switches = self.context_switches.saturating_add(1);
        if next == IDLE_THREAD_SLOT {
            self.idle_dispatches = self.idle_dispatches.saturating_add(1);
        }
        SwitchPlan {
            prev_slot: prev,
            next_slot: next,
            prev_id: self.threads[prev]
                .id(prev)
                .unwrap_or(ThreadId::from_parts(prev as u16, 1)),
            next_id: self.threads[next]
                .id(next)
                .unwrap_or(ThreadId::from_parts(next as u16, 1)),
        }
    }
}

impl Default for SchedulerCore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::StackSlotAllocator;

    fn make_initialized() -> (SchedulerCore, StackSlotAllocator, ThreadId, ThreadId) {
        let mut sched = SchedulerCore::new();
        let mut slots = StackSlotAllocator::new();
        let idle_stack = slots.alloc_slot().unwrap();
        let (boot_id, idle_id) = sched.init(0x100_1000, 0x101_8000, idle_stack).unwrap();
        sched.check_invariants().unwrap();
        (sched, slots, boot_id, idle_id)
    }

    #[test]
    fn switch_frame_initial_stack_matches_sysv_abi_alignment() {
        let stack = GuardedStack::layout_for_slot(0).unwrap();
        let init_rsp = SwitchFrame::initial_rsp(stack.bottom, stack.top).unwrap();
        assert_eq!(init_rsp, stack.top - 64);
        assert_eq!(init_rsp % 16, 0);
        // After `arena_switch_context` pops 7 qwords + `ret` (64 B) and
        // trampoline executes `call arena_thread_entry_rust` (-8 B), callee
        // sees `rsp % 16 == 8`.
        assert_eq!(SwitchFrame::entry_callee_rsp(init_rsp) % 16, 8);
        assert_eq!(SwitchFrame::entry_callee_rsp(init_rsp), stack.top - 8);

        let frame = SwitchFrame::for_new_thread(0xDEAD_BEEF, 0xCAFE_BABE, 42);
        assert_eq!(frame.rip, 0xDEAD_BEEF);
        assert_eq!(frame.r12, 0xCAFE_BABE);
        assert_eq!(frame.r13, 42);
        assert_eq!(frame.rflags, INITIAL_SWITCH_RFLAGS);
        assert_eq!(frame.rflags & (1 << 9), 0, "IF must be 0 in SwitchFrame");
        assert_eq!(frame.rflags & (1 << 10), 0, "DF must be 0 in SwitchFrame");

        // Misaligned stack top is rejected.
        assert_eq!(SwitchFrame::initial_rsp(stack.bottom, stack.top - 8), None);
    }

    #[test]
    fn round_robin_fairness_preemption_and_no_duplicate_entries() {
        let (mut sched, mut slots, boot_id, _idle_id) = make_initialized();
        let (_, t1) = sched.register_thread(slots.alloc_slot().unwrap()).unwrap();
        let (_, t2) = sched.register_thread(slots.alloc_slot().unwrap()).unwrap();
        sched.check_invariants().unwrap();

        // Boot runs for DEFAULT_TIME_SLICE_TICKS (2) ticks before preemption triggers.
        assert!(!sched.on_timer_tick(1));
        assert!(sched.on_timer_tick(2));
        let p1 = sched.prepare_preempt().unwrap();
        assert_eq!(p1.prev_id, boot_id);
        assert_eq!(p1.next_id, t1);
        sched.check_invariants().unwrap();

        // Next 2 ticks preempt t1 -> t2.
        assert!(!sched.on_timer_tick(3));
        assert!(sched.on_timer_tick(4));
        let p2 = sched.prepare_preempt().unwrap();
        assert_eq!(p2.prev_id, t1);
        assert_eq!(p2.next_id, t2);
        sched.check_invariants().unwrap();

        // Cooperative yield rotates t2 -> boot.
        let p3 = sched.prepare_yield().unwrap();
        assert_eq!(p3.prev_id, t2);
        assert_eq!(p3.next_id, boot_id);
        sched.check_invariants().unwrap();

        // Duplicate enqueue is structurally ignored.
        sched.enqueue_ready(t1.slot());
        sched.enqueue_ready(t1.slot());
        sched.check_invariants().unwrap();
        assert_eq!(sched.stats().ready_count, 2);
    }

    #[test]
    fn sleep_deadlines_idle_fallback_and_wakeup_ordering() {
        let (mut sched, _slots, boot_id, idle_id) = make_initialized();

        // Sleep with already-reached deadline returns None without switching.
        assert_eq!(sched.prepare_sleep(10, 10).unwrap(), None);

        // Sleep boot until tick 15 -> falls back to idle.
        let p = sched.prepare_sleep(10, 15).unwrap().unwrap();
        assert_eq!(p.prev_id, boot_id);
        assert_eq!(p.next_id, idle_id);
        assert_eq!(
            sched.thread_state(boot_id),
            Some(ThreadState::Sleeping { wake_tick: 15 })
        );
        sched.check_invariants().unwrap();

        // Idle thread CANNOT sleep, block, or exit!
        assert_eq!(
            sched.prepare_sleep(11, 20),
            Err(SchedError::CannotBlockIdleThread)
        );
        assert_eq!(
            sched.prepare_block(1),
            Err(SchedError::CannotBlockIdleThread)
        );
        assert_eq!(
            sched.prepare_exit(),
            Err(SchedError::CannotDestroySpecialThread)
        );

        // Ticks 11..14 must NOT wake boot prematurely.
        for t in 11..15 {
            assert!(!sched.on_timer_tick(t));
            assert_eq!(
                sched.thread_state(boot_id),
                Some(ThreadState::Sleeping { wake_tick: 15 })
            );
        }
        // Tick 15 wakes boot and signals immediate idle preemption!
        assert!(sched.on_timer_tick(15));
        assert_eq!(sched.thread_state(boot_id), Some(ThreadState::Ready));
        let p2 = sched.prepare_preempt().unwrap();
        assert_eq!(p2.prev_id, idle_id);
        assert_eq!(p2.next_id, boot_id);
        sched.check_invariants().unwrap();
    }

    #[test]
    fn blocking_explicit_wakeup_and_stale_id_rejection() {
        let (mut sched, mut slots, boot_id, idle_id) = make_initialized();
        let (_, worker) = sched.register_thread(slots.alloc_slot().unwrap()).unwrap();

        // Block boot on key 0x42 -> switches to worker.
        let p1 = sched.prepare_block(0x42).unwrap();
        assert_eq!(p1.prev_id, boot_id);
        assert_eq!(p1.next_id, worker);
        sched.check_invariants().unwrap();

        // Waking wrong key wakes nobody; waking worker (not blocked) fails.
        assert_eq!(sched.wake_one(0x99), None);
        assert_eq!(sched.wake_thread(worker), Err(SchedError::NotBlocked));

        // Wake boot by key -> Ready; then worker exits -> switches back to boot.
        assert_eq!(sched.wake_one(0x42), Some(boot_id));
        sched.check_invariants().unwrap();
        let p2 = sched.prepare_exit().unwrap();
        assert_eq!(p2.prev_id, worker);
        assert_eq!(p2.next_id, boot_id);
        sched.check_invariants().unwrap();

        // Boot reclaims worker from a different stack.
        let (slot, tid, stack) = sched.take_exited_for_reclaim().unwrap();
        assert_eq!(tid, worker);
        assert_eq!(sched.thread_state(worker), Some(ThreadState::Reclaiming));
        slots.free_slot(stack).unwrap();
        sched.finish_reclaim(slot).unwrap();
        sched.check_invariants().unwrap();

        // Reusing slot increments generation so stale `worker` ID is rejected!
        let (slot2, worker2) = sched.register_thread(slots.alloc_slot().unwrap()).unwrap();
        assert_eq!(slot2, slot);
        assert_ne!(worker2, worker);
        assert_eq!(worker2.generation(), worker.generation() + 1);
        assert_eq!(sched.wake_thread(worker), Err(SchedError::InvalidThreadId));
        assert_eq!(sched.thread_state(worker), None);

        // Bootstrap cannot exit either.
        assert_eq!(
            sched.prepare_exit(),
            Err(SchedError::CannotDestroySpecialThread)
        );
        let _ = idle_id;
    }

    #[test]
    fn resource_exhaustion_and_full_reclaim_reuse() {
        let (mut sched, mut slots, _boot_id, _idle_id) = make_initialized();
        // Slots 0 and 1 are boot & idle, leaving MAX_THREADS - 2 = 62 ordinary slots.
        let mut tids = Vec::new();
        for _ in 0..(MAX_THREADS - 2) {
            let st = slots.alloc_slot().unwrap();
            let (_, tid) = sched.register_thread(st).unwrap();
            tids.push(tid);
        }
        assert_eq!(sched.stats().live_threads, MAX_THREADS);
        let extra = slots.alloc_slot().unwrap();
        assert_eq!(
            sched.register_thread(extra),
            Err(SchedError::ThreadTableFull)
        );
        slots.free_slot(extra).unwrap();
        sched.check_invariants().unwrap();

        // Switch to first worker, let it exit, reclaim from next thread, and spawn again.
        let p1 = sched.prepare_yield().unwrap();
        assert_eq!(p1.next_id, tids[0]);
        let p2 = sched.prepare_exit().unwrap();
        assert_ne!(p2.next_id, tids[0]);
        let (slot, tid, stack) = sched.take_exited_for_reclaim().unwrap();
        assert_eq!(tid, tids[0]);
        slots.free_slot(stack).unwrap();
        sched.finish_reclaim(slot).unwrap();
        sched.check_invariants().unwrap();

        let new_stack = slots.alloc_slot().unwrap();
        let (new_slot, new_tid) = sched.register_thread(new_stack).unwrap();
        assert_eq!(new_slot, slot);
        assert_eq!(new_tid.generation(), tid.generation() + 1);
        sched.check_invariants().unwrap();
    }
}
