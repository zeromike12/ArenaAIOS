//! Pure single-CPU IRQ-safe synchronization state machine (host-testable,
//! `#![forbid(unsafe_code)]`).
//!
//! Models and verifies the exact P03 synchronization invariants enforced by the
//! kernel runtime's `sync` module:
//!
//! 1. **Nested IRQ critical sections** preserve the outermost `RFLAGS.IF` state
//!    and never re-enable interrupts inside an outer interrupt-disabled region.
//! 2. **Non-reentrant locks** fail closed on recursive acquisition.
//! 3. **IRQ-forbidden locks** (memory manager, physical allocator, page tables,
//!    kernel heap) fail closed if acquired while `irq_handler_depth > 0`.
//! 4. **No blocking or context switching while locked:** switching is forbidden
//!    whenever `non_sleepable_locks > 0` or `irq_handler_depth > 0`.
//!
//! SMP synchronization is intentionally deferred (P22).

/// Errors returned when a single-CPU synchronization invariant is violated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncError {
    /// Attempted recursive acquisition of a non-reentrant lock.
    RecursiveLock,
    /// Attempted to acquire a non-IRQ-safe lock (such as `MM` / kernel heap)
    /// from inside a hardware interrupt handler.
    ForbiddenInIrq,
    /// Attempted to block or context-switch while holding a non-sleepable lock
    /// or inside an active IRQ handler.
    SwitchWhileLocked,
    /// Mismatched exit/release caused a depth counter underflow.
    DepthUnderflow,
}

impl SyncError {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            SyncError::RecursiveLock => "sync-recursive-lock",
            SyncError::ForbiddenInIrq => "sync-forbidden-in-irq",
            SyncError::SwitchWhileLocked => "sync-switch-while-locked",
            SyncError::DepthUnderflow => "sync-depth-underflow",
        }
    }
}

/// Pure single-CPU synchronization tracker mirroring runtime atomic counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuSyncState {
    /// Current CPU interrupt enable flag (`RFLAGS.IF`).
    pub irq_enabled: bool,
    /// Nesting depth of active `IrqGuard` critical sections.
    pub irq_mask_depth: u32,
    /// Number of currently held non-sleepable `IrqLock`s.
    pub non_sleepable_locks: u32,
    /// Active hardware IRQ handler nesting depth (`0` in thread context).
    pub irq_handler_depth: u32,
}

impl CpuSyncState {
    /// Initial CPU state (`irq_enabled` reflects current `RFLAGS.IF`).
    pub const fn new(irq_enabled: bool) -> Self {
        Self {
            irq_enabled,
            irq_mask_depth: 0,
            non_sleepable_locks: 0,
            irq_handler_depth: 0,
        }
    }

    /// Enter an interrupt-masked critical section, returning the saved prior
    /// `IF` state to pass to [`Self::exit_irq_guard`].
    pub fn enter_irq_guard(&mut self) -> bool {
        let was_enabled = self.irq_enabled;
        self.irq_enabled = false;
        self.irq_mask_depth = self.irq_mask_depth.saturating_add(1);
        was_enabled
    }

    /// Exit an interrupt-masked critical section.
    ///
    /// Returns `Ok(true)` if interrupts should be re-enabled (`sti`), or
    /// `Ok(false)` if interrupts must remain masked (either because an outer
    /// critical section is still active or because `IF` was already `0` on
    /// entry).
    pub fn exit_irq_guard(&mut self, was_enabled: bool) -> Result<bool, SyncError> {
        let Some(next_depth) = self.irq_mask_depth.checked_sub(1) else {
            return Err(SyncError::DepthUnderflow);
        };
        self.irq_mask_depth = next_depth;
        let should_enable = was_enabled && next_depth == 0 && self.irq_handler_depth == 0;
        if should_enable {
            self.irq_enabled = true;
        }
        Ok(should_enable)
    }

    /// Enter a hardware interrupt handler (CPU Interrupt Gate clears `IF = 0`).
    pub fn enter_irq_handler(&mut self) {
        self.irq_enabled = false;
        self.irq_handler_depth = self.irq_handler_depth.saturating_add(1);
    }

    /// Exit a hardware interrupt handler (before `iretq` restores prior `IF`).
    pub fn exit_irq_handler(&mut self) -> Result<(), SyncError> {
        let Some(next) = self.irq_handler_depth.checked_sub(1) else {
            return Err(SyncError::DepthUnderflow);
        };
        self.irq_handler_depth = next;
        Ok(())
    }

    /// Acquire a non-reentrant `IrqLock`.
    ///
    /// Masks interrupts first, rejects IRQ-context entry when `forbid_in_irq`
    /// is true, and rejects recursive acquisition when `*locked` is already
    /// true. Returns the saved `was_enabled` flag for [`Self::release_lock`].
    pub fn acquire_lock(
        &mut self,
        locked: &mut bool,
        forbid_in_irq: bool,
    ) -> Result<bool, SyncError> {
        let was_enabled = self.enter_irq_guard();
        if forbid_in_irq && self.irq_handler_depth > 0 {
            let _ = self.exit_irq_guard(was_enabled);
            return Err(SyncError::ForbiddenInIrq);
        }
        if *locked {
            let _ = self.exit_irq_guard(was_enabled);
            return Err(SyncError::RecursiveLock);
        }
        *locked = true;
        self.non_sleepable_locks = self.non_sleepable_locks.saturating_add(1);
        Ok(was_enabled)
    }

    /// Release a previously acquired `IrqLock`, returning whether interrupts
    /// were re-enabled (`sti`).
    pub fn release_lock(
        &mut self,
        locked: &mut bool,
        was_enabled: bool,
    ) -> Result<bool, SyncError> {
        if !*locked {
            return Err(SyncError::DepthUnderflow);
        }
        let Some(next_locks) = self.non_sleepable_locks.checked_sub(1) else {
            return Err(SyncError::DepthUnderflow);
        };
        *locked = false;
        self.non_sleepable_locks = next_locks;
        self.exit_irq_guard(was_enabled)
    }

    /// Verify that a context switch or blocking transition is legal right now:
    /// zero non-sleepable locks held and not inside an active IRQ handler.
    pub const fn check_can_switch(&self) -> Result<(), SyncError> {
        if self.non_sleepable_locks != 0 || self.irq_handler_depth != 0 {
            Err(SyncError::SwitchWhileLocked)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_irq_guards_preserve_outer_interrupt_state() {
        // Case 1: outer started with IF = 1.
        let mut cpu = CpuSyncState::new(true);
        let outer = cpu.enter_irq_guard();
        assert!(outer);
        assert!(!cpu.irq_enabled);
        assert_eq!(cpu.irq_mask_depth, 1);

        let inner = cpu.enter_irq_guard();
        assert!(!inner);
        assert!(!cpu.irq_enabled);
        assert_eq!(cpu.irq_mask_depth, 2);

        // Exiting inner MUST NOT re-enable interrupts.
        assert_eq!(cpu.exit_irq_guard(inner), Ok(false));
        assert!(!cpu.irq_enabled);
        assert_eq!(cpu.irq_mask_depth, 1);

        // Exiting outer restores IF = 1.
        assert_eq!(cpu.exit_irq_guard(outer), Ok(true));
        assert!(cpu.irq_enabled);
        assert_eq!(cpu.irq_mask_depth, 0);

        // Case 2: outer started with IF = 0 (e.g., bootstrap or caller-masked).
        let mut masked = CpuSyncState::new(false);
        let g1 = masked.enter_irq_guard();
        let g2 = masked.enter_irq_guard();
        assert!(!g1 && !g2);
        assert_eq!(masked.exit_irq_guard(g2), Ok(false));
        assert!(!masked.irq_enabled);
        assert_eq!(masked.exit_irq_guard(g1), Ok(false));
        assert!(!masked.irq_enabled);
        assert_eq!(masked.exit_irq_guard(false), Err(SyncError::DepthUnderflow));
    }

    #[test]
    fn locks_enforce_non_reentrancy_irq_prohibition_and_no_switch_while_held() {
        let mut cpu = CpuSyncState::new(true);
        let mut mm_locked = false;
        let mut sched_locked = false;

        // Acquire MM lock (forbid_in_irq = true).
        let w_mm = cpu.acquire_lock(&mut mm_locked, true).unwrap();
        assert!(!cpu.irq_enabled);
        assert_eq!(cpu.non_sleepable_locks, 1);
        assert_eq!(cpu.check_can_switch(), Err(SyncError::SwitchWhileLocked));

        // Recursive acquisition fails closed without corrupting outer lock or IF.
        assert_eq!(
            cpu.acquire_lock(&mut mm_locked, true),
            Err(SyncError::RecursiveLock)
        );
        assert!(mm_locked);
        assert!(!cpu.irq_enabled);
        assert_eq!(cpu.non_sleepable_locks, 1);

        // Release MM lock restores IF = 1 and allows switching again.
        assert_eq!(cpu.release_lock(&mut mm_locked, w_mm), Ok(true));
        assert!(!mm_locked);
        assert!(cpu.irq_enabled);
        assert_eq!(cpu.non_sleepable_locks, 0);
        assert_eq!(cpu.check_can_switch(), Ok(()));

        // Inside an IRQ handler:
        // - MM lock (forbid_in_irq = true) MUST be rejected!
        // - Scheduler lock (forbid_in_irq = false) IS allowed, and releasing it
        //   inside IRQ MUST NOT re-enable interrupts.
        cpu.enter_irq_handler();
        assert_eq!(
            cpu.acquire_lock(&mut mm_locked, true),
            Err(SyncError::ForbiddenInIrq)
        );
        assert!(!mm_locked);
        assert_eq!(cpu.check_can_switch(), Err(SyncError::SwitchWhileLocked));

        let w_sched = cpu.acquire_lock(&mut sched_locked, false).unwrap();
        assert!(!w_sched);
        assert_eq!(cpu.release_lock(&mut sched_locked, w_sched), Ok(false));
        assert!(!cpu.irq_enabled);

        cpu.exit_irq_handler().unwrap();
        assert_eq!(cpu.check_can_switch(), Ok(()));
    }
}
