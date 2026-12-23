//! Preemptive single-CPU kernel thread scheduler runtime (P03).
//!
//! Connects the pure host-tested [`crate::sched_core::SchedulerCore`] with:
//! * Audited context-switch assembly ([`crate::context`]);
//! * Dynamically allocated guarded kernel stacks ([`crate::mm::alloc_kernel_stack`]
//!   and [`crate::mm::free_kernel_stack`]);
//! * Single-CPU IRQ-safe locking ([`crate::sync::IrqLock`] / [`crate::sync::IrqGuard`]);
//! * Monotonic PIT timer interrupts ([`crate::timer`], [`crate::clock`]).
//!
//! # Locking and IRQ invariants
//!
//! * `SCHED` is NEVER held across `arena_switch_context` and NEVER held while
//!   calling `mm` / heap functions.
//! * [`on_timer_tick`] runs inside the PIT IRQ 0 handler (`IRQ_HANDLER_DEPTH > 0`)
//!   and performs ZERO heap allocations, ZERO stack frees, and ZERO `mm` calls.
//! * Exited threads are ALWAYS reclaimed from a different safe execution context
//!   ([`reap_exited_threads`], invoked by the idle thread and by [`spawn`]).
//! * `SAVED_RSPS` lives outside `IrqLock<SchedulerCore>` so no Rust `&mut`
//!   reference into `SCHED` can ever alias or outlive `arena_switch_context`.

use crate::arch;
use crate::clock;
use crate::context;
use crate::cpu_tables;
use crate::fpu;
use crate::fpu_model::FxSaveArea;
use crate::mm;
use crate::paging::PTE_ADDR_MASK;
use crate::runtime;
use crate::sched_core::{
    thread_exit_wait_key, validate_user_thread_config, SchedError, SchedStats, SchedulerCore,
    SwitchFrame, SwitchPlan, ThreadExitStatus, ThreadId, UserFaultInfo, UserThreadConfig,
    IDLE_THREAD_SLOT, MAX_THREADS,
};
use crate::stack::{GuardedStack, StackError};
use crate::sync::{self, IrqGuard, IrqLock};
use crate::timer;
use arena_abi::elf::PAGE_SIZE;
use arena_abi::handoff::BootInfo;
use arena_abi::syscall::ProcessPersonality;
use core::cell::UnsafeCell;
#[cfg(feature = "test-exit")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU64, Ordering};

/// Errors returned by [`spawn`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnError {
    /// Guarded kernel-stack allocation failed (frames, mappings, or vmap slots).
    Stack(StackError),
    /// Scheduler table rejected thread creation (e.g. `ThreadTableFull`).
    Sched(SchedError),
}

/// Separate per-slot saved kernel stack pointers (`RSP`) accessed strictly
/// with interrupts masked (`IF = 0`) and zero live Rust borrows across
/// `arena_switch_context`.
struct SavedRspTable(UnsafeCell<[u64; MAX_THREADS]>);

// SAFETY: P03–P05 are strictly single-CPU (`-smp 1`); every read/write to
// `SAVED_RSPS` occurs with `IF = 0` inside scheduler setup or `execute_switch`.
unsafe impl Sync for SavedRspTable {}

static SAVED_RSPS: SavedRspTable = SavedRspTable(UnsafeCell::new([0u64; MAX_THREADS]));

/// Separate per-slot 16-byte-aligned 512-byte `FXSAVE64` state areas (32 KiB)
/// accessed strictly with interrupts masked (`IF = 0`) outside `SCHED` (ADR-0012).
#[repr(C, align(16))]
struct FpuStateTable(UnsafeCell<[FxSaveArea; MAX_THREADS]>);

// SAFETY: Single-CPU (`-smp 1`); every read/write/fxsave/fxrstor occurs with
// `IF = 0` inside `sched::init`, `spawn_user`, `execute_switch`, or
// `arena_user_thread_entry_rust`.
unsafe impl Sync for FpuStateTable {}

static FPU_STATES: FpuStateTable =
    FpuStateTable(UnsafeCell::new([FxSaveArea::clean_default(); MAX_THREADS]));

/// Single-CPU scheduler state lock (`forbid_in_irq = false` because timer IRQ
/// advances deadlines/slices, while strictly forbidding any `mm`/heap access
/// while held).
static SCHED: IrqLock<SchedulerCore> = IrqLock::new(
    SchedulerCore::new(),
    false,
    "sched-reentrant-access",
    "sched-irq-forbidden",
);

/// Counter incremented on every iteration of the dedicated idle thread.
static IDLE_LOOP_COUNT: AtomicU64 = AtomicU64::new(0);

/// Monotonic generator for distinct `WaitEvent` keys.
#[cfg(feature = "test-exit")]
static NEXT_WAIT_KEY: AtomicU64 = AtomicU64::new(1);

/// Write `rsp` into `SAVED_RSPS[slot]`.
///
/// # Safety
///
/// Must execute with `IF = 0` on this single CPU and `slot < MAX_THREADS`.
#[inline]
unsafe fn write_saved_rsp(slot: usize, rsp: u64) {
    debug_assert!(slot < MAX_THREADS);
    debug_assert!(!arch::interrupts_enabled());
    // SAFETY: delegated to caller's single-CPU `IF = 0` invariant.
    unsafe {
        let base = SAVED_RSPS.0.get() as *mut u64;
        core::ptr::write_volatile(base.add(slot), rsp);
    }
}

/// Read `SAVED_RSPS[slot]`.
///
/// # Safety
///
/// Must execute with `IF = 0` on this single CPU and `slot < MAX_THREADS`.
#[inline]
unsafe fn read_saved_rsp(slot: usize) -> u64 {
    debug_assert!(slot < MAX_THREADS);
    debug_assert!(!arch::interrupts_enabled());
    // SAFETY: delegated to caller's single-CPU `IF = 0` invariant.
    unsafe {
        let base = SAVED_RSPS.0.get() as *const u64;
        core::ptr::read_volatile(base.add(slot))
    }
}

/// Raw pointer to `SAVED_RSPS[slot]` for `arena_switch_context`.
#[inline]
fn saved_rsp_ptr(slot: usize) -> *mut u64 {
    debug_assert!(slot < MAX_THREADS);
    // SAFETY: `slot < MAX_THREADS` lies within `[u64; MAX_THREADS]`.
    unsafe { (SAVED_RSPS.0.get() as *mut u64).add(slot) }
}

/// Mutable pointer to `FPU_STATES[slot]` (`IF = 0`, single-CPU).
#[inline]
unsafe fn fpu_slot_mut(slot: usize) -> &'static mut FxSaveArea {
    debug_assert!(slot < MAX_THREADS);
    debug_assert!(!arch::interrupts_enabled());
    // SAFETY: single-CPU, `IF = 0`, `slot < MAX_THREADS`, non-reentrant access.
    unsafe { &mut (&mut *FPU_STATES.0.get())[slot] }
}

/// Scrub `FPU_STATES[slot]` to clean architectural defaults (`FCW = 0x037F`,
/// `MXCSR = 0x1F80`, zeroed `ST0..7`/`XMM0..15`).
#[inline]
unsafe fn reset_fpu_slot(slot: usize) {
    // SAFETY: delegated to caller's single-CPU `IF = 0` invariant.
    unsafe {
        *fpu_slot_mut(slot) = FxSaveArea::clean_default();
    }
}

/// Populate the initial [`SwitchFrame`] at the top of an exclusively owned,
/// newly allocated [`GuardedStack`], returning the initial `RSP`.
fn prepare_initial_stack(stack: GuardedStack, entry: fn(u64), arg: u64) -> u64 {
    let Some(init_rsp) = SwitchFrame::initial_rsp(stack.bottom, stack.top) else {
        runtime::fault_fail("thread-stack-misaligned");
    };
    let frame = SwitchFrame::for_new_thread(
        context::thread_trampoline_addr(),
        entry as usize as u64,
        arg,
    );
    // SAFETY: `stack` was just exclusively allocated and mapped `RW + NX` over
    // `[stack.bottom, stack.top)`; `init_rsp == stack.top - 64` is 16-byte
    // aligned and completely inside the mapped stack.
    unsafe {
        core::ptr::write(init_rsp as *mut SwitchFrame, frame);
    }
    init_rsp
}

/// Populate the initial [`SwitchFrame`] at the top of a new Ring 3 user
/// thread's guarded Ring 0 kernel stack, targeting `arena_user_thread_trampoline`.
#[allow(dead_code)]
fn prepare_initial_user_stack(stack: GuardedStack) -> u64 {
    let Some(init_rsp) = SwitchFrame::initial_rsp(stack.bottom, stack.top) else {
        runtime::fault_fail("user-thread-stack-misaligned");
    };
    let frame = SwitchFrame::for_new_thread(context::user_thread_trampoline_addr(), 0, 0);
    // SAFETY: `stack` was just exclusively allocated and mapped `RW + NX` over
    // `[stack.bottom, stack.top)`; `init_rsp == stack.top - 64` is 16-byte
    // aligned and completely inside the mapped stack.
    unsafe {
        core::ptr::write(init_rsp as *mut SwitchFrame, frame);
    }
    init_rsp
}

/// Perform the low-level context switch for `plan`, updating eager per-thread
/// `FXSAVE64`/`FXRSTOR64` state, `TSS.RSP0`, `PER_CPU.current_tid`, `CR3`,
/// `IA32_FS_BASE`, and `IA32_KERNEL_GS_BASE` before switching kernel stacks.
///
/// # Safety
///
/// Caller MUST hold `IF = 0` (either via an [`IrqGuard`] or IRQ exit path) and
/// MUST hold ZERO locks (`SCHED` and `MM` already dropped).
unsafe fn execute_switch(plan: SwitchPlan) {
    debug_assert!(!arch::interrupts_enabled());
    sync::assert_can_switch();
    let old_ptr = saved_rsp_ptr(plan.prev_slot);
    // SAFETY: `IF = 0`, single-CPU, `plan.next_slot < MAX_THREADS`.
    let new_rsp = unsafe { read_saved_rsp(plan.next_slot) };
    if new_rsp == 0 {
        runtime::fault_fail("sched-null-target-rsp");
    }

    // 0. Eager per-thread FPU/SIMD context isolation (P05, ADR-0012):
    //    - Save live x87/SSE2/MXCSR state for outgoing live User threads.
    //    - Scrub save slot + hardware registers for exiting User threads so zero
    //      stale vector secrets survive in memory or live registers.
    //    - Restore incoming User thread's saved x87/SSE2/MXCSR state.
    if plan.prev_is_user {
        if plan.prev_exiting {
            // SAFETY: `IF = 0`, single-CPU, FPU initialized.
            unsafe {
                reset_fpu_slot(plan.prev_slot);
                if !plan.next_is_user {
                    fpu::load_clean_default();
                }
            }
        } else {
            // SAFETY: `IF = 0`, single-CPU, FPU initialized, exclusive slot access.
            unsafe {
                fpu::save(fpu_slot_mut(plan.prev_slot));
            }
        }
    }
    if plan.next_is_user {
        // SAFETY: `IF = 0`, single-CPU, FPU initialized, `FPU_STATES[next_slot]`
        // holds either `clean_default()` or a previously saved valid image.
        unsafe {
            fpu::restore(fpu_slot_mut(plan.next_slot));
        }
    }

    // 1. Update TSS.RSP0 and PER_CPU.kernel_rsp0 to incoming thread's kernel stack top.
    cpu_tables::set_kernel_rsp0(plan.next_kernel_rsp0);
    // 2. Record active thread identifier in PER_CPU.
    cpu_tables::set_current_tid(plan.next_id.as_u64());
    // 3. Switch CR3 iff the incoming thread runs in a distinct address space.
    if plan.next_cr3 != 0 && plan.next_cr3 != plan.prev_cr3 {
        // SAFETY: `IF = 0`, single-CPU, `plan.next_cr3` is a validated PML4
        // sharing identical supervisor higher-half mappings.
        unsafe { arch::write_cr3(plan.next_cr3) };
    }
    // 4. Restore per-thread user FS_BASE and KERNEL_GS_BASE (Ring 0 GS_BASE
    //    stays `&PER_CPU`; KERNEL_GS_BASE becomes active GS_BASE upon `swapgs`
    //    entering or returning to Ring 3).
    // SAFETY: `IF = 0`, single-CPU, `next_fs_base` and `next_gs_base` were
    // validated as canonical lower-half addresses (or 0) at thread creation.
    unsafe {
        arch::wrmsr(arch::MSR_IA32_FS_BASE, plan.next_fs_base);
        arch::wrmsr(arch::MSR_IA32_KERNEL_GS_BASE, plan.next_gs_base);
    }
    // 5. Switch kernel execution stacks.
    // SAFETY: `IF = 0`, zero locks held, no live Rust borrows into `SCHED` or
    // `MM`, `old_ptr` targets `SAVED_RSPS[prev_slot]`, and `new_rsp` points to
    // a valid `SwitchFrame` on a mapped writable kernel stack.
    unsafe {
        context::arena_switch_context(old_ptr, new_rsp);
    }
}

/// Initialize the preemptive single-CPU scheduler, hardware FPU/SIMD
/// (`x87 + SSE2`, eager `FXSAVE64`/`FXRSTOR64`), bootstrap context (slot 0),
/// and dedicated idle thread (slot 1) on its own guarded kernel stack.
pub fn init(info: &BootInfo) -> (ThreadId, ThreadId) {
    // Initialize x87 + SSE2 hardware baseline with `IF = 0` (P05, ADR-0012).
    {
        let _irq = IrqGuard::enter();
        let _ = fpu::init();
        for slot in 0..MAX_THREADS {
            // SAFETY: `IF = 0`, single-CPU initialization before any thread runs.
            unsafe { reset_fpu_slot(slot) };
        }
    }

    let kernel_cr3 = mm::kernel_cr3();
    let boot_stack_top = info.kernel.stack_top;
    let boot_stack_bottom = boot_stack_top
        .checked_sub(info.kernel.stack_size)
        .and_then(|b| b.checked_add(PAGE_SIZE))
        .unwrap_or_else(|| runtime::fault_fail("sched-bad-boot-stack"));

    // Allocate the dedicated idle thread's independent guarded stack outside SCHED.
    let idle_stack = match mm::alloc_kernel_stack() {
        Ok(s) => s,
        Err(e) => runtime::fault_fail(e.as_str()),
    };
    let idle_init_rsp = prepare_initial_stack(idle_stack, idle_thread_entry, 0);

    let (boot_id, idle_id) = {
        let mut sched = SCHED.lock();
        let (boot_id, idle_id) =
            match sched.init(boot_stack_bottom, boot_stack_top, idle_stack, kernel_cr3) {
                Ok(ids) => ids,
                Err(e) => runtime::fault_fail(e.as_str()),
            };
        // SAFETY: `SCHED` lock masks interrupts (`IF = 0`), single CPU.
        unsafe {
            write_saved_rsp(IDLE_THREAD_SLOT, idle_init_rsp);
        }
        (boot_id, idle_id)
    };

    // Synchronize TSS.RSP0 / PER_CPU metadata with the active bootstrap thread.
    let _irq = IrqGuard::enter();
    cpu_tables::set_kernel_rsp0(boot_stack_top);
    cpu_tables::set_current_tid(boot_id.as_u64());

    (boot_id, idle_id)
}

/// Spawn a new preemptible kernel thread running `entry(arg)` on its own
/// dynamically allocated guarded kernel stack.
///
/// Opportunistically reclaims exited threads first so bounded thread slots and
/// stack frames are recycled deterministically. If the TCB table is full, the
/// newly allocated guarded stack is rolled back cleanly.
pub fn spawn(entry: fn(u64), arg: u64) -> Result<ThreadId, SpawnError> {
    let _ = reap_exited_threads();

    let stack = mm::alloc_kernel_stack().map_err(SpawnError::Stack)?;
    let init_rsp = prepare_initial_stack(stack, entry, arg);

    let reg = {
        let mut sched = SCHED.lock();
        match sched.register_thread(stack) {
            Ok((slot, tid)) => {
                // SAFETY: `SCHED` lock masks interrupts (`IF = 0`).
                unsafe { write_saved_rsp(slot, init_rsp) };
                Ok(tid)
            }
            Err(e) => Err(e),
        }
    };

    match reg {
        Ok(tid) => Ok(tid),
        Err(e) => {
            // Roll back stack outside SCHED lock so no frames or slots leak.
            let _ = mm::free_kernel_stack(stack);
            Err(SpawnError::Sched(e))
        }
    }
}

/// Spawn a new preemptible Ring 3 user thread executing inside its isolated
/// user `AddressSpace` with a dedicated guarded Ring 0 kernel stack.
///
/// Validates `spec` fail-closed before touching `MM` or `SCHED`, allocates the
/// guarded kernel stack under `MM`, drops `MM`, and registers the TCB under
/// `SCHED` (rolling back the kernel stack on any failure).
#[allow(dead_code)]
pub fn spawn_user(spec: UserThreadConfig) -> Result<ThreadId, SchedError> {
    spawn_user_in_process(spec, 0)
}

/// Spawn a new preemptible Ring 3 user thread bound to kernel `Process`
/// identifier `process_id` (`0` for standalone threads without a capability
/// handle table).
pub fn spawn_user_in_process(
    spec: UserThreadConfig,
    process_id: u64,
) -> Result<ThreadId, SchedError> {
    if !validate_user_thread_config(&spec) || spec.cr3_phys == mm::kernel_cr3() {
        return Err(SchedError::InvalidUserConfig);
    }

    let _ = reap_exited_threads();

    let stack = mm::alloc_kernel_stack().map_err(|_| SchedError::StackAllocationFailed)?;
    let init_rsp = prepare_initial_user_stack(stack);

    let reg = {
        let mut sched = SCHED.lock();
        match sched.spawn_user(stack, spec) {
            Ok((slot, tid)) => {
                if process_id != 0 {
                    let _ = sched.set_thread_process(tid, process_id);
                }
                // SAFETY: `SCHED` lock masks interrupts (`IF = 0`).
                unsafe {
                    write_saved_rsp(slot, init_rsp);
                    reset_fpu_slot(slot);
                }
                Ok(tid)
            }
            Err(e) => Err(e),
        }
    };

    match reg {
        Ok(tid) => Ok(tid),
        Err(e) => {
            // Roll back guarded kernel stack outside SCHED so zero frames leak.
            let _ = mm::free_kernel_stack(stack);
            Err(e)
        }
    }
}

/// Rust entry point invoked by `arena_thread_trampoline` on a new thread's
/// very first dispatch.
///
/// # Safety
///
/// Called exclusively by `arena_thread_trampoline` with `RSP % 16 == 8`,
/// `IF = 0`, `DF = 0`, `entry_addr` equal to a valid `fn(u64)` pointer, and
/// zero locks held.
#[no_mangle]
pub unsafe extern "C" fn arena_thread_entry_rust(entry_addr: u64, arg: u64) -> ! {
    if arch::interrupts_enabled() {
        runtime::fault_fail("thread-entry-if-set");
    }
    if arch::direction_flag_set() {
        runtime::fault_fail("thread-entry-df-set");
    }
    sync::assert_can_switch();

    // SAFETY: `entry_addr` was cast from a valid `fn(u64)` in `spawn` or `init`.
    let entry: fn(u64) = unsafe { core::mem::transmute::<usize, fn(u64)>(entry_addr as usize) };

    // Enable maskable interrupts so this kernel thread runs preemptible.
    // SAFETY: CPU tables, IDT, PIC, PIT, and kernel page tables are active.
    unsafe { arch::sti() };

    entry(arg);
    exit_current();
}

/// Rust entry point invoked by `arena_user_thread_trampoline` on a new Ring 3
/// user thread's very first dispatch. Keeps `IF = 0` throughout and transitions
/// atomically to Ring 3 via [`context::arena_enter_usermode`].
///
/// # Safety
///
/// Called exclusively by `arena_user_thread_trampoline` with `RSP % 16 == 8`,
/// `IF = 0`, `DF = 0`, `GS_BASE = &PER_CPU`, and zero locks held.
#[no_mangle]
pub unsafe extern "C" fn arena_user_thread_entry_rust() -> ! {
    if arch::interrupts_enabled() {
        runtime::fault_fail("user-entry-if-set");
    }
    if arch::direction_flag_set() {
        runtime::fault_fail("user-entry-df-set");
    }
    sync::assert_can_switch();

    let (slot, cfg, kernel_rsp0) = {
        let sched = SCHED.lock();
        let slot = sched.current_slot();
        let (cfg, kernel_rsp0) = sched
            .current_user_launch()
            .unwrap_or_else(|| runtime::fault_fail("user-entry-not-user-thread"));
        (slot, cfg, kernel_rsp0)
    };

    // Re-verify hardware state while still `IF = 0` and zero locks held.
    cpu_tables::set_kernel_rsp0(kernel_rsp0);
    // SAFETY: `IF = 0`, zero locks held, validated canonical lower-half user
    // entry/stack/FS_BASE/GS_BASE, user PML4 `cfg.cr3_phys`, and clean
    // architectural default `FxSaveArea` in `FPU_STATES[slot]`.
    unsafe {
        fpu::restore(fpu_slot_mut(slot));
        if (arch::read_cr3() & PTE_ADDR_MASK) != cfg.cr3_phys {
            arch::write_cr3(cfg.cr3_phys);
        }
        arch::wrmsr(arch::MSR_IA32_FS_BASE, cfg.fs_base);
        arch::wrmsr(arch::MSR_IA32_KERNEL_GS_BASE, cfg.gs_base);
        context::arena_enter_usermode(cfg.user_entry, cfg.user_rsp, cfg.user_arg);
    }
}

/// Dedicated idle thread body (slot 1): reclaims exited thread stacks from a
/// safe separate stack and halts atomically (`sti; hlt`) whenever no ordinary
/// thread is runnable. Never blocks, never sleeps, never exits.
fn idle_thread_entry(_arg: u64) {
    loop {
        let _ = reap_exited_threads();
        IDLE_LOOP_COUNT.fetch_add(1, Ordering::Relaxed);

        arch::cli();
        let has_runnable = {
            let sched = SCHED.lock();
            sched.has_runnable_threads()
        };
        if has_runnable {
            // SAFETY: CPU tables and interrupt controller are initialized.
            unsafe { arch::sti() };
            yield_now();
        } else {
            // SAFETY: `SCHED` lock is dropped (`NON_SLEEPABLE_LOCK_DEPTH == 0`);
            // `sti; hlt` atomically enables interrupts and halts until the next
            // hardware IRQ without a lost-wakeup window.
            sync::assert_can_switch();
            unsafe { arch::sti_and_halt() };
        }
    }
}

/// Called from `traps::arena_trap_dispatch` on every hardware PIT IRQ 0
/// (inside `IRQ_HANDLER_DEPTH == 1`, after PIC EOI has already been sent).
///
/// Performs ZERO heap allocations, ZERO stack frees, and ZERO `mm` operations.
/// Returns `true` iff a preemptive context switch should execute after exiting
/// IRQ depth.
pub fn on_timer_tick() -> bool {
    let now = timer::ticks();
    let mut sched = SCHED.lock();
    sched.on_timer_tick(now)
}

/// Execute a timer-driven preemptive switch immediately after leaving IRQ
/// handler depth (still `IF = 0`, right before returning to `iretq`).
pub fn preempt_current() {
    debug_assert!(!arch::interrupts_enabled());
    let plan = {
        let mut sched = SCHED.lock();
        sched.prepare_preempt()
    };
    if let Some(plan) = plan {
        // SAFETY: `IF = 0`, `SCHED` dropped, `IRQ_HANDLER_DEPTH == 0`.
        unsafe { execute_switch(plan) };
    }
}

/// Voluntarily yield the CPU to the next ready thread (if any).
pub fn yield_now() {
    let _irq = IrqGuard::enter();
    let plan = {
        let mut sched = SCHED.lock();
        sched.prepare_yield()
    };
    if let Some(plan) = plan {
        // SAFETY: `_irq` holds `IF = 0`, `SCHED` dropped.
        unsafe { execute_switch(plan) };
    }
}

/// Put the current thread to sleep until `timer::ticks() >= now + wait_ticks`.
pub fn sleep_ticks(wait_ticks: u64) {
    if wait_ticks == 0 {
        return;
    }
    let _irq = IrqGuard::enter();
    let now = timer::ticks();
    let deadline = clock::sleep_deadline_ticks(now, wait_ticks);
    let plan = {
        let mut sched = SCHED.lock();
        match sched.prepare_sleep(now, deadline) {
            Ok(p) => p,
            Err(e) => runtime::fault_fail(e.as_str()),
        }
    };
    if let Some(plan) = plan {
        // SAFETY: `_irq` holds `IF = 0`, `SCHED` dropped.
        unsafe { execute_switch(plan) };
    }
}

/// Put the current thread to sleep for at least `duration_ns` nanoseconds
/// (quantized to PIT ticks with a +1 tick guard to prevent premature wakeup).
pub fn sleep_ns(duration_ns: u64) {
    if duration_ns == 0 {
        return;
    }
    let _irq = IrqGuard::enter();
    let now = timer::ticks();
    let deadline = clock::sleep_deadline_ns(now, duration_ns);
    let plan = {
        let mut sched = SCHED.lock();
        match sched.prepare_sleep(now, deadline) {
            Ok(p) => p,
            Err(e) => runtime::fault_fail(e.as_str()),
        }
    };
    if let Some(plan) = plan {
        // SAFETY: `_irq` holds `IF = 0`, `SCHED` dropped.
        unsafe { execute_switch(plan) };
    }
}

/// Put the current thread to sleep for at least `ms` milliseconds without
/// premature wakeup.
#[cfg(feature = "test-exit")]
pub fn sleep_ms(ms: u64) {
    sleep_ns(ms.saturating_mul(clock::NS_PER_MS));
}

/// Atomically evaluate `should_block` under the scheduler lock (`IF = 0`) and
/// block the current thread on `wait_key` iff `should_block()` returns `true`.
///
/// Eliminates the lost-wakeup race between checking a shared event condition
/// and transitioning `Running -> Blocked`.
pub fn block_on(wait_key: u64, should_block: impl FnOnce() -> bool) {
    let _ = block_on_with_deadline(wait_key, None, should_block);
}

/// Atomically evaluate `should_block` under the scheduler lock (`IF = 0`) and
/// block on `wait_key` with an optional monotonic tick `deadline`.
///
/// Returns `true` if the thread actually blocked (or woke before deadline), or
/// `false` if `deadline` had already expired without blocking.
pub fn block_on_with_deadline(
    wait_key: u64,
    deadline: Option<u64>,
    should_block: impl FnOnce() -> bool,
) -> bool {
    let _irq = IrqGuard::enter();
    let now = timer::ticks();
    let plan = {
        let mut sched = SCHED.lock();
        if !should_block() {
            return true;
        }
        match sched.prepare_block_with_deadline(wait_key, now, deadline) {
            Ok(Some(p)) => Some(p),
            Ok(None) => return false,
            Err(e) => runtime::fault_fail(e.as_str()),
        }
    };
    if let Some(plan) = plan {
        // SAFETY: `_irq` holds `IF = 0`, `SCHED` dropped.
        unsafe { execute_switch(plan) };
    }
    true
}

/// Permanently park a non-idle thread (e.g. bootstrap thread after handing off
/// production resident operation to the heartbeat and idle threads).
pub fn park_forever() -> ! {
    loop {
        block_on(u64::MAX, || true);
    }
}

/// Wake one thread blocked on `wait_key`, returning its [`ThreadId`] if any.
#[cfg(feature = "test-exit")]
pub fn wake_one(wait_key: u64) -> Option<ThreadId> {
    let mut sched = SCHED.lock();
    sched.wake_one(wait_key)
}

/// Wake all threads blocked on `wait_key`, returning the number woken (always
/// compiled for production capability `WaitSet` / `Channel` / `Event` wakeups).
pub fn wake_all_runtime(wait_key: u64) -> usize {
    let mut sched = SCHED.lock();
    sched.wake_all(wait_key)
}

/// Wake all threads blocked on `wait_key`, returning the number woken.
#[cfg(feature = "test-exit")]
pub fn wake_all(wait_key: u64) -> usize {
    wake_all_runtime(wait_key)
}

/// Explicitly wake a specific blocked thread by [`ThreadId`].
#[cfg(feature = "test-exit")]
pub fn wake_thread(tid: ThreadId) -> Result<(), SchedError> {
    let mut sched = SCHED.lock();
    sched.wake_thread(tid)
}

/// Force-terminate a non-running ordinary thread `tid` (used by `Job`
/// termination / `SYS_JOB_KILL`), returning `Ok(true)` if killed immediately
/// or `Ok(false)` if `tid` is the current thread or already exited.
pub fn kill_thread(tid: ThreadId, status: ThreadExitStatus) -> Result<bool, SchedError> {
    let mut sched = SCHED.lock();
    sched.kill_thread(tid, status)
}

/// Terminate the currently executing ordinary thread with explicit completion
/// `status` (`Exited` or `Faulted`), closing its process capability handles
/// and VMO mappings (so peer channels observe `SIG_PEER_CLOSED` immediately),
/// waking any threads waiting in [`wait_thread`], and switching permanently to
/// the next runnable thread (or `Idle`). Never returns.
///
/// Does NOT free the current thread's stack here; the stack is queued for
/// deferred reclamation by [`reap_exited_threads`] on a different stack.
pub fn exit_current_with_status(status: ThreadExitStatus) -> ! {
    let irq = IrqGuard::enter();
    let process_id = current_process_id();
    if process_id != 0 {
        // Release capability handles (delivering `SIG_PEER_CLOSED` to peers)
        // and unmap shared VMO mappings before leaving the thread's CR3.
        crate::objects::on_process_thread_exit(process_id);
    }
    let plan = {
        let mut sched = SCHED.lock();
        match sched.prepare_exit_with_status(status) {
            Ok(p) => p,
            Err(e) => runtime::fault_fail(e.as_str()),
        }
    };
    // Keep interrupts masked on this never-returning path.
    core::mem::forget(irq);
    // SAFETY: `IF = 0`, `SCHED` dropped, switches permanently away from exited stack.
    unsafe { execute_switch(plan) };
    runtime::fault_fail("exited-thread-resumed");
}

/// Contain a Ring 3 user-mode hardware exception or non-canonical `SYSRETQ`
/// return `RIP` by terminating the offending user thread with
/// [`ThreadExitStatus::Faulted`] without crashing Ring 0 or sibling threads.
/// Never returns.
pub fn fault_current_user_thread(fault: UserFaultInfo) -> ! {
    exit_current_with_status(ThreadExitStatus::Faulted(fault))
}

/// Terminate the currently executing ordinary kernel thread with exit code `0`
/// and switch to the next runnable thread (or `Idle`). Never returns.
pub fn exit_current() -> ! {
    exit_current_with_status(ThreadExitStatus::Exited(0))
}

/// Reclaim all exited ordinary threads whose stacks belong to threads other
/// than the caller, unmapping and freeing their guarded stacks outside `SCHED`
/// before releasing their TCB slots.
///
/// Returns the number of exited threads reclaimed.
pub fn reap_exited_threads() -> usize {
    let mut reaped = 0usize;
    loop {
        let next = {
            let mut sched = SCHED.lock();
            sched.take_exited_for_reclaim()
        };
        let Some((slot, _tid, stack)) = next else {
            break;
        };
        if let Err(e) = mm::free_kernel_stack(stack) {
            runtime::fault_fail(e.as_str());
        }
        {
            let mut sched = SCHED.lock();
            if let Err(e) = sched.finish_reclaim(slot) {
                runtime::fault_fail(e.as_str());
            }
        }
        reaped += 1;
    }
    reaped
}

/// Current running thread's stable identifier.
pub fn current_id() -> ThreadId {
    let sched = SCHED.lock();
    sched
        .current_id()
        .unwrap_or_else(|| runtime::fault_fail("sched-no-current-id"))
}

/// Current running thread's ABI personality (`Native`, `Linux`, or `WindowsNt`).
pub fn current_personality() -> ProcessPersonality {
    let sched = SCHED.lock();
    sched.current_personality()
}

/// Current running thread's owning kernel `Process` identifier (`0` if standalone).
pub fn current_process_id() -> u64 {
    let sched = SCHED.lock();
    sched.current_process_id()
}

/// Non-blocking query for the recorded exit or fault status of `tid`
/// (preserved across deferred stack reclamation).
#[allow(dead_code)]
pub fn try_get_exit_status(tid: ThreadId) -> Option<ThreadExitStatus> {
    let sched = SCHED.lock();
    sched.get_exit_status(tid)
}

/// Block the calling thread without lost wakeups until `tid` exits or faults,
/// returning its recorded [`ThreadExitStatus`].
#[allow(dead_code)]
pub fn wait_thread(tid: ThreadId) -> ThreadExitStatus {
    let wait_key = thread_exit_wait_key(tid);
    loop {
        let _irq = IrqGuard::enter();
        let step = {
            let mut sched = SCHED.lock();
            if let Some(status) = sched.get_exit_status(tid) {
                Ok(status)
            } else {
                match sched.prepare_block(wait_key) {
                    Ok(plan) => Err(plan),
                    Err(e) => runtime::fault_fail(e.as_str()),
                }
            }
        };
        match step {
            Ok(status) => return status,
            Err(plan) => {
                // SAFETY: `_irq` holds `IF = 0`, `SCHED` dropped.
                unsafe { execute_switch(plan) };
            }
        }
    }
}

/// Scheduler statistics snapshot.
pub fn stats() -> SchedStats {
    let sched = SCHED.lock();
    sched.stats()
}

/// Current live stack bounds `(bottom, top)` of `tid`.
#[cfg(feature = "test-exit")]
pub fn thread_stack_bounds(tid: ThreadId) -> Option<(u64, u64)> {
    let sched = SCHED.lock();
    sched.thread_stack_bounds(tid)
}

/// Current lifecycle state of `tid`.
#[cfg(feature = "test-exit")]
pub fn thread_state(tid: ThreadId) -> Option<crate::sched_core::ThreadState> {
    let sched = SCHED.lock();
    sched.thread_state(tid)
}

/// Verify internal scheduler invariants (for guest diagnostics).
#[cfg(feature = "test-exit")]
pub fn check_invariants() -> Result<(), &'static str> {
    let sched = SCHED.lock();
    sched.check_invariants()
}

/// Number of idle loop iterations executed by the dedicated idle thread.
#[cfg(feature = "test-exit")]
pub fn idle_loops() -> u64 {
    IDLE_LOOP_COUNT.load(Ordering::Acquire)
}

/// Allocate a unique non-zero wait key for blocking/wakeup channels.
#[cfg(feature = "test-exit")]
pub fn alloc_wait_key() -> u64 {
    NEXT_WAIT_KEY.fetch_add(1, Ordering::Relaxed)
}

/// Race-free kernel event synchronization primitive preventing lost wakeups
/// between checking the event condition and blocking a thread.
#[cfg(feature = "test-exit")]
pub struct WaitEvent {
    signaled: AtomicBool,
    wait_key: u64,
}

#[cfg(feature = "test-exit")]
impl WaitEvent {
    /// Create a new unsignaled event with a unique wait channel key.
    pub fn new() -> Self {
        Self {
            signaled: AtomicBool::new(false),
            wait_key: alloc_wait_key(),
        }
    }

    /// Signal the event and wake all waiting threads without losing wakeups.
    pub fn signal(&self) {
        let _irq = IrqGuard::enter();
        self.signaled.store(true, Ordering::Release);
        let _ = wake_all(self.wait_key);
    }

    /// Signal the event and wake one waiting thread without losing wakeups.
    pub fn signal_one(&self) {
        let _irq = IrqGuard::enter();
        self.signaled.store(true, Ordering::Release);
        let _ = wake_one(self.wait_key);
    }

    /// Block until this event is signaled (sticky until [`Self::reset`]).
    pub fn wait(&self) {
        while !self.signaled.load(Ordering::Acquire) {
            block_on(self.wait_key, || !self.signaled.load(Ordering::Acquire));
        }
    }

    /// Block until signaled and atomically consume the signal (auto-reset).
    pub fn wait_and_consume(&self) {
        loop {
            if self.signaled.swap(false, Ordering::AcqRel) {
                return;
            }
            block_on(self.wait_key, || !self.signaled.load(Ordering::Acquire));
        }
    }

    /// Reset the sticky signal flag.
    pub fn reset(&self) {
        self.signaled.store(false, Ordering::Release);
    }
}
