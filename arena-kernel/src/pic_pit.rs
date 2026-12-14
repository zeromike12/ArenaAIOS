//! Pure 8259A PIC and 8254 PIT configuration logic (host-testable, ADR-0007).
//!
//! References:
//! * Intel 8259A Programmable Interrupt Controller datasheet (ICW1–ICW4, OCW2/OCW3)
//! * Intel 8254 Programmable Interval Timer datasheet (Mode 2 rate generator)
//!
//! No port I/O lives here; hardware writes live in the binary's `timer` module.

use crate::idt::{VEC_PIC_BASE, VEC_PIC_SPURIOUS_MASTER, VEC_PIC_SPURIOUS_SLAVE};

/// Remapped master PIC base vector (`32` = `0x20`, IRQ 0..7).
pub const PIC1_VECTOR_OFFSET: u8 = VEC_PIC_BASE;

/// Remapped slave PIC base vector (`40` = `0x28`, IRQ 8..15).
pub const PIC2_VECTOR_OFFSET: u8 = VEC_PIC_BASE + 8;

/// ICW1: initialize PIC and expect ICW4 (`0x11`).
pub const PIC_ICW1_INIT_ICW4: u8 = 0x11;

/// Master ICW3: slave PIC connected on IRQ 2 (`1 << 2 = 0x04`).
pub const PIC1_ICW3_SLAVE_IRQ2: u8 = 0x04;

/// Slave ICW3: cascade identity 2 (`0x02`).
pub const PIC2_ICW3_CASCADE_ID: u8 = 0x02;

/// ICW4: 8086/88 mode (`0x01`).
pub const PIC_ICW4_8086: u8 = 0x01;

/// OCW2: non-specific End-Of-Interrupt (`0x20`).
pub const PIC_EOI: u8 = 0x20;

/// OCW3: read In-Service Register (`0x0B`).
pub const PIC_OCW3_READ_ISR: u8 = 0x0b;

/// IMR value masking all 8 lines on one 8259A controller.
pub const PIC_MASK_ALL: u8 = 0xff;

/// Hardware IRQ line for PIT Channel 0 timer.
pub const IRQ_TIMER: u8 = 0;

/// Hardware IRQ line for cascade from slave PIC.
pub const IRQ_CASCADE: u8 = 2;

/// Master PIC spurious IRQ bit (IRQ 7 -> bit 7).
pub const PIC1_ISR_IRQ7_BIT: u8 = 1 << 7;

/// Slave PIC spurious IRQ bit (IRQ 15 -> bit 7 of slave ISR).
pub const PIC2_ISR_IRQ15_BIT: u8 = 1 << 7;

/// Standard PC 8254 PIT input oscillator frequency in Hz (`1.193182 MHz`).
pub const PIT_BASE_HZ: u32 = 1_193_182;

/// Nominal P01 periodic timer frequency in Hz (`~10 ms` per tick).
pub const TIMER_HZ: u32 = 100;

/// PIT command byte: channel 0 (`00`), lobyte/hibyte (`11`), mode 2 rate
/// generator (`010`), binary (`0`) = `0x34`.
pub const PIT_CMD_CH0_RATE_GEN: u8 = 0x34;

/// Spurious-interrupt classification for 8259A PIC vectors 39 (IRQ 7) and 47
/// (IRQ 15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpuriousAction {
    /// Real hardware interrupt; handle normally and send standard EOI.
    NotSpurious,
    /// Spurious IRQ 7 from master PIC (bit 7 of master ISR clear): send NO EOI.
    SpuriousMasterNoEoi,
    /// Spurious IRQ 15 from slave PIC (bit 7 of slave ISR clear): send EOI to
    /// master PIC ONLY (cascade IRQ 2 was asserted), never to slave PIC.
    SpuriousSlaveMasterEoiOnly,
}

/// Compute `(master_imr, slave_imr)` that masks every IRQ except `irq`
/// (`0..=15`).
///
/// For slave IRQs (`8..=15`), cascade line IRQ 2 on the master PIC is also
/// unmasked automatically. Returns `(0xFF, 0xFF)` (all masked, fail-closed)
/// for out-of-range `irq >= 16`.
pub const fn mask_for_single_irq(irq: u8) -> (u8, u8) {
    if irq < 8 {
        (PIC_MASK_ALL & !(1u8 << irq), PIC_MASK_ALL)
    } else if irq < 16 {
        let master = PIC_MASK_ALL & !(1u8 << IRQ_CASCADE);
        let slave = PIC_MASK_ALL & !(1u8 << (irq - 8));
        (master, slave)
    } else {
        (PIC_MASK_ALL, PIC_MASK_ALL)
    }
}

/// Classify whether `vector` is a spurious 8259A interrupt given live ISR reads.
pub const fn classify_spurious(vector: u8, master_isr: u8, slave_isr: u8) -> SpuriousAction {
    if vector == VEC_PIC_SPURIOUS_MASTER {
        if (master_isr & PIC1_ISR_IRQ7_BIT) == 0 {
            SpuriousAction::SpuriousMasterNoEoi
        } else {
            SpuriousAction::NotSpurious
        }
    } else if vector == VEC_PIC_SPURIOUS_SLAVE {
        if (slave_isr & PIC2_ISR_IRQ15_BIT) == 0 {
            SpuriousAction::SpuriousSlaveMasterEoiOnly
        } else {
            SpuriousAction::NotSpurious
        }
    } else {
        SpuriousAction::NotSpurious
    }
}

/// Compute the 16-bit 8254 PIT reload divisor for target frequency `hz`.
///
/// Rejects `hz == 0`, frequencies above `PIT_BASE_HZ`, or frequencies too slow
/// for a 16-bit divisor (`divisor > 65535` or `divisor < 2`, since Mode 2 rate
/// generator requires `divisor >= 2`).
pub const fn pit_divisor(hz: u32) -> Option<u16> {
    if hz == 0 || hz > PIT_BASE_HZ {
        return None;
    }
    // Rounded integer division: (PIT_BASE_HZ + hz/2) / hz
    let div = (PIT_BASE_HZ + hz / 2) / hz;
    if div < 2 || div > u16::MAX as u32 {
        return None;
    }
    Some(div as u16)
}

/// Split a 16-bit PIT divisor into `(low_byte, high_byte)` for lobyte/hibyte
/// port `0x40` writes.
pub const fn pit_divisor_bytes(divisor: u16) -> (u8, u8) {
    ((divisor & 0xff) as u8, (divisor >> 8) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pic_single_irq_mask_is_fail_closed() {
        // IRQ 0 (PIT timer) only: bit 0 clear -> 0xFE, slave all masked -> 0xFF.
        assert_eq!(mask_for_single_irq(IRQ_TIMER), (0xfe, 0xff));
        // Slave IRQ 8: unmasks cascade IRQ 2 on master (0xFB) and bit 0 on slave (0xFE).
        assert_eq!(mask_for_single_irq(8), (0xfb, 0xfe));
        // Slave IRQ 15: cascade on master (0xFB) and bit 7 on slave (0x7F).
        assert_eq!(mask_for_single_irq(15), (0xfb, 0x7f));
        // Out-of-range IRQ fails closed (all masked).
        assert_eq!(mask_for_single_irq(16), (0xff, 0xff));
        assert_eq!(mask_for_single_irq(255), (0xff, 0xff));
    }

    #[test]
    fn spurious_irq_classification_matches_8259a_contract() {
        assert_eq!(
            classify_spurious(VEC_PIC_SPURIOUS_MASTER, 0x00, 0x00),
            SpuriousAction::SpuriousMasterNoEoi
        );
        assert_eq!(
            classify_spurious(VEC_PIC_SPURIOUS_MASTER, PIC1_ISR_IRQ7_BIT, 0x00),
            SpuriousAction::NotSpurious
        );
        assert_eq!(
            classify_spurious(VEC_PIC_SPURIOUS_SLAVE, 0x04, 0x00),
            SpuriousAction::SpuriousSlaveMasterEoiOnly
        );
        assert_eq!(
            classify_spurious(VEC_PIC_SPURIOUS_SLAVE, 0x04, PIC2_ISR_IRQ15_BIT),
            SpuriousAction::NotSpurious
        );
        assert_eq!(
            classify_spurious(VEC_PIC_BASE, 0x00, 0x00),
            SpuriousAction::NotSpurious
        );
    }

    #[test]
    fn pit_divisor_computes_100hz_and_rejects_invalid_rates() {
        let div = pit_divisor(TIMER_HZ).expect("100 Hz divisor");
        assert_eq!(div, 11_932);
        assert_eq!(pit_divisor_bytes(div), (0x9c, 0x2e));

        assert_eq!(pit_divisor(0), None);
        assert_eq!(pit_divisor(18), None, "18 Hz overflows 16-bit divisor");
        assert!(pit_divisor(19).is_some());
        assert_eq!(
            pit_divisor(PIT_BASE_HZ),
            None,
            "mode 2 requires divisor >= 2"
        );
        assert_eq!(pit_divisor(PIT_BASE_HZ + 1), None);
    }
}
