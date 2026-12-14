//! Single-CPU IRQ-safe critical sections and non-reentrant locks (P03).
//!
//! Implements the synchronization ordering and restrictions specified in
//! ADR-0009 (verified by pure host tests in [`crate::sync_model`]):
//!
//! * [`IrqGuard`] disables maskable interrupts (`cli`) and restores `IF = 1`
//!   on drop **only** when the outermost guard was entered with `IF = 1` and
//!   no hardware IRQ handler is active.
//! * [`IrqLock<T>`] wraps shared single-CPU kernel state with interrupt
//!   masking, fail-closed non-reentrancy detection, optional IRQ-context
//!   prohibition (`forbid_in_irq`), and non-sleepable lock depth tracking.
//! * **Lock ordering (P03):**
//!   1. `SCHED` (`forbid_in_irq = false`, never calls `MM` or heap while held).
//!   2. `MM` (`forbid_in_irq = true`, covers physical allocator, page tables,
//!      stack slots, and kernel heap; never acquired from IRQ handlers and
//!      never acquires `SCHED`).
//!   3. No lock is ever held across a context switch (`assert_can_switch()`).
//!
//! SMP synchronization is intentionally deferred to P22.

use crate::arch;
use crate::runtime;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Number of currently held non-sleepable [`IrqLock`]s on this CPU.
///
/// Always `0` across any context switch (enforced by [`assert_can_switch`]).
static NON_SLEEPABLE_LOCK_DEPTH: AtomicU32 = AtomicU32::new(0);

/// Nesting depth of active hardware IRQ handlers (`0` in thread context).
///
/// Always `0` across any context switch (enforced by [`assert_can_switch`]).
static IRQ_HANDLER_DEPTH: AtomicU32 = AtomicU32::new(0);

/// Record entry into a hardware IRQ handler (`IF` already cleared by CPU
/// Interrupt Gate).
#[inline]
pub fn irq_enter() {
    IRQ_HANDLER_DEPTH.fetch_add(1, Ordering::AcqRel);
}

/// Record exit from a hardware IRQ handler (prior to preemption switch or
/// `iretq`).
#[inline]
pub fn irq_exit() {
    let prev = IRQ_HANDLER_DEPTH.fetch_sub(1, Ordering::AcqRel);
    if prev == 0 {
        runtime::fault_fail("sync-irq-depth-underflow");
    }
}

/// True when executing inside an active hardware IRQ handler.
#[inline]
pub fn in_irq_context() -> bool {
    IRQ_HANDLER_DEPTH.load(Ordering::Acquire) != 0
}

/// Current number of held non-sleepable [`IrqLock`]s on this CPU.
#[cfg(feature = "test-exit")]
#[inline]
pub fn non_sleepable_lock_depth() -> u32 {
    NON_SLEEPABLE_LOCK_DEPTH.load(Ordering::Acquire)
}

/// Fail closed if any non-sleepable lock is held or an IRQ handler is active.
///
/// Invoked immediately before every cooperative or preemptive context switch.
#[inline]
pub fn assert_can_switch() {
    if NON_SLEEPABLE_LOCK_DEPTH.load(Ordering::Acquire) != 0 {
        runtime::fault_fail("sync-switch-while-locked");
    }
    if IRQ_HANDLER_DEPTH.load(Ordering::Acquire) != 0 {
        runtime::fault_fail("sync-switch-in-irq-context");
    }
}

/// RAII interrupt-masking critical-section guard preserving prior `RFLAGS.IF`
/// across arbitrary nesting and across cooperative context switches.
///
/// Because each guard saves `was_enabled` on the owning thread's stack and
/// masks interrupts (`cli`) before any nested guard can execute, an inner guard
/// always observes `was_enabled == false` and can never re-enable interrupts
/// inside an outer interrupt-disabled region.
pub struct IrqGuard {
    was_enabled: bool,
}

impl IrqGuard {
    /// Disable maskable interrupts (`cli`), recording whether `IF` was set
    /// before entry.
    #[inline]
    pub fn enter() -> Self {
        let was_enabled = arch::interrupts_enabled();
        arch::cli();
        Self { was_enabled }
    }

    /// True if interrupts were enabled immediately before this guard was entered.
    #[cfg(feature = "test-exit")]
    #[inline]
    pub fn was_enabled(&self) -> bool {
        self.was_enabled
    }
}

impl Drop for IrqGuard {
    #[inline]
    fn drop(&mut self) {
        if self.was_enabled && !in_irq_context() {
            // SAFETY: interrupts were already enabled on entry to this
            // outermost guard (no outer `IrqGuard`/`cli`/IRQ was active), so
            // CPU tables and interrupt controller are initialized.
            unsafe { arch::sti() };
        }
    }
}

/// Single-CPU IRQ-safe, non-reentrant mutual-exclusion lock.
///
/// Masks interrupts for the entire borrow duration so neither hardware IRQs
/// nor preemptive thread switches can observe torn state.
pub struct IrqLock<T> {
    locked: AtomicBool,
    forbid_in_irq: bool,
    reentrant_reason: &'static str,
    irq_reason: &'static str,
    data: UnsafeCell<T>,
}

// SAFETY: ArenaOS P03 is strictly single-CPU (`-smp 1`); `IrqLock` serializes
// all accesses by masking interrupts (`IrqGuard`) and enforcing non-reentrancy
// via `AtomicBool`.
unsafe impl<T: Send> Sync for IrqLock<T> {}
// SAFETY: protected data is owned solely by `IrqLock`.
unsafe impl<T: Send> Send for IrqLock<T> {}

impl<T> IrqLock<T> {
    /// Construct a new unlocked `IrqLock`.
    ///
    /// When `forbid_in_irq` is `true`, acquiring the lock while
    /// [`in_irq_context`] is true fails closed immediately with `irq_reason`.
    pub const fn new(
        value: T,
        forbid_in_irq: bool,
        reentrant_reason: &'static str,
        irq_reason: &'static str,
    ) -> Self {
        Self {
            locked: AtomicBool::new(false),
            forbid_in_irq,
            reentrant_reason,
            irq_reason,
            data: UnsafeCell::new(value),
        }
    }

    /// Acquire exclusive access to the protected data, masking interrupts until
    /// the returned [`IrqLockGuard`] is dropped.
    #[inline]
    pub fn lock(&self) -> IrqLockGuard<'_, T> {
        let irq = IrqGuard::enter();
        if self.forbid_in_irq && in_irq_context() {
            // Keep interrupts masked before failing closed.
            core::mem::forget(irq);
            runtime::fault_fail(self.irq_reason);
        }
        if self.locked.swap(true, Ordering::Acquire) {
            core::mem::forget(irq);
            runtime::fault_fail(self.reentrant_reason);
        }
        NON_SLEEPABLE_LOCK_DEPTH.fetch_add(1, Ordering::AcqRel);
        IrqLockGuard {
            lock: self,
            _irq: irq,
        }
    }
}

/// Exclusive RAII guard for an [`IrqLock<T>`].
///
/// Interrupts remain masked (`IF = 0`) and `NON_SLEEPABLE_LOCK_DEPTH > 0` for
/// the full lifetime of this guard, preventing preemption or blocking while
/// critical kernel state is borrowed.
pub struct IrqLockGuard<'a, T> {
    lock: &'a IrqLock<T>,
    _irq: IrqGuard,
}

impl<T> Deref for IrqLockGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: exclusive ownership established by `IrqLock::lock` with IF=0.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: exclusive ownership established by `IrqLock::lock` with IF=0.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        let prev = NON_SLEEPABLE_LOCK_DEPTH.fetch_sub(1, Ordering::AcqRel);
        if prev == 0 {
            runtime::fault_fail("sync-lock-depth-underflow");
        }
        self.lock.locked.store(false, Ordering::Release);
        // `_irq` drops immediately after, restoring prior `IF` if outermost.
    }
}
