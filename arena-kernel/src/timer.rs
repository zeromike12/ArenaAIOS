//! Remapped 8259A PIC and 8254 PIT Channel 0 periodic timer (ADR-0007).
//!
//! Hardware policy:
//! * Remap master PIC to vectors `32..39` and slave PIC to `40..47`.
//! * Mask all 16 IRQ lines during initialization.
//! * Program 8254 PIT Channel 0 in Mode 2 (rate generator) at ~100 Hz
//!   (`divisor = 11932`).
//! * Unmask **only** IRQ 0 (PIT timer) after the IDT and handlers are ready.
//! * Handle spurious IRQ 7 and IRQ 15 via live ISR inspection without false EOI.

use crate::arch;
use crate::pic_pit::{
    classify_spurious, mask_for_single_irq, pit_divisor, pit_divisor_bytes, SpuriousAction,
    IRQ_TIMER, PIC1_ICW3_SLAVE_IRQ2, PIC1_VECTOR_OFFSET, PIC2_ICW3_CASCADE_ID, PIC2_VECTOR_OFFSET,
    PIC_EOI, PIC_ICW1_INIT_ICW4, PIC_ICW4_8086, PIC_MASK_ALL, PIC_OCW3_READ_ISR,
    PIT_CMD_CH0_RATE_GEN, TIMER_HZ,
};
use arena_abi::ports::{PIC1_CMD, PIC1_DATA, PIC2_CMD, PIC2_DATA, PIT_CH0_DATA, PIT_CMD};
use core::sync::atomic::{AtomicU64, Ordering};

/// Monotonic hardware timer tick counter incremented on every IRQ 0 (vector 32).
static TIMER_TICKS: AtomicU64 = AtomicU64::new(0);

/// Initialize the dual 8259A PIC and 8254 PIT Channel 0 while interrupts remain
/// masked (`IF = 0`), leaving only IRQ 0 unmasked in the PIC IMR.
pub fn init_pic_and_pit() {
    arch::cli();

    // SAFETY: kernel owns the legacy 8259A PIC and 8254 PIT I/O ports after
    // ExitBootServices; IF = 0 prevents premature interrupt delivery during
    // reprogramming.
    unsafe {
        // Mask all IRQs on both controllers before remapping.
        arch::outb(PIC1_DATA, PIC_MASK_ALL);
        arch::outb(PIC2_DATA, PIC_MASK_ALL);
        arch::io_wait();

        // ICW1: start cascade initialization with ICW4.
        arch::outb(PIC1_CMD, PIC_ICW1_INIT_ICW4);
        arch::io_wait();
        arch::outb(PIC2_CMD, PIC_ICW1_INIT_ICW4);
        arch::io_wait();

        // ICW2: remap vector bases away from CPU exceptions (0..31).
        arch::outb(PIC1_DATA, PIC1_VECTOR_OFFSET);
        arch::io_wait();
        arch::outb(PIC2_DATA, PIC2_VECTOR_OFFSET);
        arch::io_wait();

        // ICW3: master has slave on IRQ 2; slave cascade identity is 2.
        arch::outb(PIC1_DATA, PIC1_ICW3_SLAVE_IRQ2);
        arch::io_wait();
        arch::outb(PIC2_DATA, PIC2_ICW3_CASCADE_ID);
        arch::io_wait();

        // ICW4: 8086/88 mode.
        arch::outb(PIC1_DATA, PIC_ICW4_8086);
        arch::io_wait();
        arch::outb(PIC2_DATA, PIC_ICW4_8086);
        arch::io_wait();

        // Keep all lines masked while programming PIT Channel 0.
        arch::outb(PIC1_DATA, PIC_MASK_ALL);
        arch::outb(PIC2_DATA, PIC_MASK_ALL);

        // Program 8254 PIT Channel 0 in Mode 2 (rate generator) at TIMER_HZ.
        let divisor = pit_divisor(TIMER_HZ).unwrap_or(11_932);
        let (lo, hi) = pit_divisor_bytes(divisor);
        arch::outb(PIT_CMD, PIT_CMD_CH0_RATE_GEN);
        arch::io_wait();
        arch::outb(PIT_CH0_DATA, lo);
        arch::io_wait();
        arch::outb(PIT_CH0_DATA, hi);
        arch::io_wait();

        // Reset monotonic tick count and unmask only IRQ 0 (PIT timer).
        TIMER_TICKS.store(0, Ordering::Release);
        let (master_mask, slave_mask) = mask_for_single_irq(IRQ_TIMER);
        arch::outb(PIC1_DATA, master_mask);
        arch::outb(PIC2_DATA, slave_mask);
    }
}

/// Read the current monotonic hardware timer tick count.
pub fn ticks() -> u64 {
    TIMER_TICKS.load(Ordering::Acquire)
}

/// Read the current monotonic timestamp ([`crate::clock::MonotonicInstant`]).
pub fn now_instant() -> crate::clock::MonotonicInstant {
    crate::clock::MonotonicInstant(ticks())
}

/// Read monotonic nanoseconds elapsed since timer initialization (quantized to
/// PIT ticks, ~10 ms resolution; saturates at `u64::MAX`).
pub fn now_ns() -> u64 {
    now_instant().as_nanos()
}

/// Handle a real PIT timer interrupt (IRQ 0, vector 32): advance the monotonic
/// tick counter and acknowledge the master PIC.
///
/// PIC EOI is always sent **before** returning to the dispatcher so any
/// subsequent preemptive context switch leaves the 8259A ISR cleanly cleared
/// and never drops future timer ticks.
pub fn handle_timer_irq() {
    TIMER_TICKS.fetch_add(1, Ordering::AcqRel);
    send_eoi(IRQ_TIMER);
}

/// Handle a potential spurious 8259A interrupt (vector 39 or 47).
///
/// Returns `true` if the vector was handled as a spurious PIC interrupt.
pub fn handle_spurious_if_needed(vector: u8) -> bool {
    let (master_isr, slave_isr) = read_isr();
    match classify_spurious(vector, master_isr, slave_isr) {
        SpuriousAction::NotSpurious => false,
        SpuriousAction::SpuriousMasterNoEoi => true,
        SpuriousAction::SpuriousSlaveMasterEoiOnly => {
            // Slave IRQ 15 was spurious, but cascade IRQ 2 on master was set.
            send_eoi(IRQ_TIMER);
            true
        }
    }
}

/// Read `(master_isr, slave_isr)` via 8259A OCW3 (`0x0B`).
fn read_isr() -> (u8, u8) {
    // SAFETY: reading 8259A ISR via OCW3 touches only the PIC command ports.
    unsafe {
        arch::outb(PIC1_CMD, PIC_OCW3_READ_ISR);
        arch::outb(PIC2_CMD, PIC_OCW3_READ_ISR);
        (arch::inb(PIC1_CMD), arch::inb(PIC2_CMD))
    }
}

/// Send a non-specific End-Of-Interrupt (`0x20`) for `irq` (`0..=15`).
pub fn send_eoi(irq: u8) {
    // SAFETY: kernel owns 8259A PIC ports; slave IRQs acknowledge slave then master.
    unsafe {
        if irq >= 8 {
            arch::outb(PIC2_CMD, PIC_EOI);
        }
        arch::outb(PIC1_CMD, PIC_EOI);
    }
}
