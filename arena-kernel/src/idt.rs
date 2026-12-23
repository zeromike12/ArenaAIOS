//! Pure x86-64 IDT descriptor encoding and trap-frame invariants (host-testable).
//!
//! References:
//! * Intel 64 and IA-32 Architectures Software Developer's Manual, Vol. 3A:
//!   - §6.14.1 64-Bit Mode IDT (16-byte gate descriptors)
//!   - §6.14.2 64-Bit Mode Stack Frame (16-byte RSP alignment before push)
//!   - Table 6-1 Protected-Mode Exceptions and Interrupts (error-code vectors)
//!
//! No inline assembly or raw pointers live here so every IDT gate bitfield,
//! trap-frame offset, and SysV stack-alignment check runs on the host under
//! `#![forbid(unsafe_code)]`.

/// Number of vectors in the x86-64 Interrupt Descriptor Table.
pub const IDT_ENTRIES: usize = 256;

/// IDT limit field (`256 * 16 - 1 = 4095 = 0x0FFF`).
pub const IDT_LIMIT: u16 = (IDT_ENTRIES * core::mem::size_of::<IdtEntry>() - 1) as u16;

/// Byte stride between adjacent fixed-size trap entry stubs in `.text`.
pub const TRAP_STUB_STRIDE: u64 = 16;

/// 64-bit Interrupt Gate type nibble (`0xE`): clears `RFLAGS.IF` on entry.
pub const GATE_TYPE_INTERRUPT64: u8 = 0xE;

/// 64-bit Trap Gate type nibble (`0xF`): leaves `RFLAGS.IF` unchanged.
pub const GATE_TYPE_TRAP64: u8 = 0xF;

/// Exception vector: `#DE` Divide Error.
pub const VEC_DE: u8 = 0;
/// Exception vector: `#NMI` Non-Maskable Interrupt.
pub const VEC_NMI: u8 = 2;
/// Exception vector: `#BP` Breakpoint.
pub const VEC_BP: u8 = 3;
/// Exception vector: `#UD` Invalid Opcode.
pub const VEC_UD: u8 = 6;
/// Exception vector: `#NM` Device Not Available (FPU/SIMD).
pub const VEC_NM: u8 = 7;
/// Exception vector: `#DF` Double Fault (uses IST1).
pub const VEC_DF: u8 = 8;
/// Exception vector: `#TS` Invalid TSS.
pub const VEC_TS: u8 = 10;
/// Exception vector: `#NP` Segment Not Present.
pub const VEC_NP: u8 = 11;
/// Exception vector: `#SS` Stack-Segment Fault.
pub const VEC_SS: u8 = 12;
/// Exception vector: `#GP` General Protection Fault.
pub const VEC_GP: u8 = 13;
/// Exception vector: `#PF` Page Fault.
pub const VEC_PF: u8 = 14;
/// Exception vector: `#MF` x87 Floating-Point Error.
pub const VEC_MF: u8 = 16;
/// Exception vector: `#AC` Alignment Check.
pub const VEC_AC: u8 = 17;
/// Exception vector: `#XM` SIMD Floating-Point Exception.
pub const VEC_XM: u8 = 19;
/// Exception vector: `#CP` Control Protection Exception.
pub const VEC_CP: u8 = 21;
/// Exception vector: `#VC` VMM Communication Exception.
pub const VEC_VC: u8 = 29;
/// Exception vector: `#SX` Security Exception.
pub const VEC_SX: u8 = 30;

/// Remapped 8259A master PIC base vector (IRQ 0 = vector 32).
pub const VEC_PIC_BASE: u8 = 32;
/// PIT channel 0 periodic timer vector (IRQ 0 -> vector 32).
pub const VEC_TIMER: u8 = VEC_PIC_BASE;
/// Master PIC spurious interrupt vector (IRQ 7 -> vector 39).
pub const VEC_PIC_SPURIOUS_MASTER: u8 = VEC_PIC_BASE + 7;
/// Slave PIC spurious interrupt vector (IRQ 15 -> vector 47).
pub const VEC_PIC_SPURIOUS_SLAVE: u8 = VEC_PIC_BASE + 15;

/// One 16-byte 64-bit IDT gate descriptor (Intel SDM Vol. 3A §6.14.1).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    /// Non-present (zeroed) gate descriptor.
    pub const MISSING: Self = Self {
        offset_low: 0,
        selector: 0,
        ist: 0,
        type_attr: 0,
        offset_mid: 0,
        offset_high: 0,
        zero: 0,
    };

    /// Encode a present 64-bit Interrupt Gate (`type = 0xE`, clears `IF`).
    ///
    /// `ist` is masked to bits `0..=2` (`0` = current stack, `1..=7` = TSS IST).
    /// `dpl` is masked to bits `0..=1` (`0` = kernel only).
    pub const fn new_interrupt_gate(handler: u64, selector: u16, ist: u8, dpl: u8) -> Self {
        Self::new_gate(handler, selector, ist, dpl, GATE_TYPE_INTERRUPT64)
    }

    /// Encode a present 64-bit gate descriptor with explicit 4-bit `gate_type`.
    pub const fn new_gate(handler: u64, selector: u16, ist: u8, dpl: u8, gate_type: u8) -> Self {
        let type_attr = 0x80 | ((dpl & 0x3) << 5) | (gate_type & 0x0f);
        Self {
            offset_low: handler as u16,
            selector,
            ist: ist & 0x7,
            type_attr,
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            zero: 0,
        }
    }

    /// Reconstruct the 64-bit handler target address from this gate.
    pub const fn offset(&self) -> u64 {
        (self.offset_low as u64)
            | ((self.offset_mid as u64) << 16)
            | ((self.offset_high as u64) << 32)
    }

    /// Code segment selector recorded in this gate.
    pub const fn selector(&self) -> u16 {
        self.selector
    }

    /// 3-bit IST index (`0` = none, `1..=7` = `TSS.ISTn`).
    pub const fn ist(&self) -> u8 {
        self.ist & 0x7
    }

    /// True when the Present bit (bit 7 of `type_attr`) is set.
    pub const fn is_present(&self) -> bool {
        (self.type_attr & 0x80) != 0
    }

    /// 4-bit gate type nibble (`0xE` interrupt gate, `0xF` trap gate).
    pub const fn gate_type(&self) -> u8 {
        self.type_attr & 0x0f
    }

    /// 2-bit Descriptor Privilege Level.
    pub const fn dpl(&self) -> u8 {
        (self.type_attr >> 5) & 0x3
    }
}

/// Complete register and hardware frame passed to `arena_trap_dispatch`.
///
/// Layout matches `common_trap_entry` push order from lowest address (`r15` at
/// `[rsp + 0]`) upward to the CPU-pushed `ss` at `[rsp + 168]`.
///
/// Total size: `22 * 8 = 176` bytes (`176 % 16 == 0`). Because x86-64 aligns
/// `RSP` down to 16 bytes before pushing the 5-qword hardware frame, `RSP`
/// pointing to `TrapFrame` is 16-byte aligned, so `call arena_trap_dispatch`
/// presents exact SysV AMD64 alignment (`RSP % 16 == 8`) at callee entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrapFrame {
    /// Saved `r15`.
    pub r15: u64,
    /// Saved `r14`.
    pub r14: u64,
    /// Saved `r13`.
    pub r13: u64,
    /// Saved `r12`.
    pub r12: u64,
    /// Saved `r11`.
    pub r11: u64,
    /// Saved `r10`.
    pub r10: u64,
    /// Saved `r9`.
    pub r9: u64,
    /// Saved `r8`.
    pub r8: u64,
    /// Saved `rbp`.
    pub rbp: u64,
    /// Saved `rdi`.
    pub rdi: u64,
    /// Saved `rsi`.
    pub rsi: u64,
    /// Saved `rdx`.
    pub rdx: u64,
    /// Saved `rcx`.
    pub rcx: u64,
    /// Saved `rbx`.
    pub rbx: u64,
    /// Saved `rax`.
    pub rax: u64,
    /// Interrupt or exception vector (`0..=255`).
    pub vector: u64,
    /// Hardware error code (or synthetic `0` for vectors without one).
    pub error_code: u64,
    /// Interrupted instruction pointer pushed by hardware.
    pub rip: u64,
    /// Interrupted code segment selector pushed by hardware.
    pub cs: u64,
    /// Interrupted `RFLAGS` pushed by hardware.
    pub rflags: u64,
    /// Interrupted stack pointer pushed by hardware.
    pub rsp: u64,
    /// Interrupted stack segment selector pushed by hardware.
    pub ss: u64,
}

impl TrapFrame {
    /// Architectural size of the complete saved trap frame (`176` bytes).
    pub const SIZE: usize = 22 * core::mem::size_of::<u64>();
}

/// True when the x86-64 CPU pushes an error code for `vector`
/// (Intel SDM Vol. 3A Table 6-1 plus AMD `#VC`/`#SX`).
pub const fn exception_has_error_code(vector: u8) -> bool {
    matches!(
        vector,
        VEC_DF | VEC_TS | VEC_NP | VEC_SS | VEC_GP | VEC_PF | VEC_AC | VEC_CP | VEC_VC | VEC_SX
    )
}

/// True when `CR2` holds the faulting linear address for `vector`.
pub const fn vector_uses_cr2(vector: u8) -> bool {
    vector == VEC_PF
}

/// Stable ASCII diagnostic name for an x86-64 exception or IRQ vector.
pub const fn exception_name(vector: u8) -> &'static str {
    match vector {
        0 => "divide-error",
        1 => "debug",
        2 => "nmi",
        3 => "breakpoint",
        4 => "overflow",
        5 => "bound-range",
        6 => "invalid-opcode",
        7 => "device-not-available",
        8 => "double-fault",
        9 => "coprocessor-segment-overrun",
        10 => "invalid-tss",
        11 => "segment-not-present",
        12 => "stack-segment-fault",
        13 => "general-protection",
        14 => "page-fault",
        16 => "x87-floating-point",
        17 => "alignment-check",
        18 => "machine-check",
        19 => "simd-floating-point",
        20 => "virtualization",
        21 => "control-protection",
        28 => "hypervisor-injection",
        29 => "vmm-communication",
        30 => "security-exception",
        32 => "irq0-pit-timer",
        33..=47 => "pic-irq",
        _ => "unexpected-vector",
    }
}

/// Compute the address of stub `vector` in the fixed-stride stub array.
pub const fn stub_address(stubs_base: u64, vector: u8) -> u64 {
    stubs_base.wrapping_add((vector as u64) * TRAP_STUB_STRIDE)
}

/// Verify SysV AMD64 stack alignment at entry to `arena_trap_dispatch` for any
/// arbitrary pre-interrupt `rsp` (even unaligned!).
///
/// Intel x86-64 unconditionally aligns `rsp` down to a 16-byte boundary before
/// pushing the 5-qword hardware frame, then our stub + `common_trap_entry`
/// push 17 qwords (`error_code` + `vector` + 15 GPRs), followed by `call`
/// pushing the 8-byte return address.
pub const fn sysv_callee_rsp_after_trap(pre_trap_rsp: u64) -> u64 {
    let hw_base = pre_trap_rsp & !0xfu64;
    let frame_ptr = hw_base.wrapping_sub(TrapFrame::SIZE as u64);
    frame_ptr.wrapping_sub(8)
}

// ---- architectural layout pinning ------------------------------------------
const _: () = assert!(core::mem::size_of::<IdtEntry>() == 16);
const _: () = assert!(core::mem::size_of::<[IdtEntry; IDT_ENTRIES]>() == 4096);
const _: () = assert!(core::mem::size_of::<TrapFrame>() == TrapFrame::SIZE);
const _: () = assert!(TrapFrame::SIZE == 176);
const _: () = assert!(TrapFrame::SIZE.is_multiple_of(16));
const _: () = assert!(core::mem::offset_of!(TrapFrame, r15) == 0);
const _: () = assert!(core::mem::offset_of!(TrapFrame, rax) == 14 * 8);
const _: () = assert!(core::mem::offset_of!(TrapFrame, vector) == 15 * 8);
const _: () = assert!(core::mem::offset_of!(TrapFrame, error_code) == 16 * 8);
const _: () = assert!(core::mem::offset_of!(TrapFrame, rip) == 17 * 8);
const _: () = assert!(core::mem::offset_of!(TrapFrame, cs) == 18 * 8);
const _: () = assert!(core::mem::offset_of!(TrapFrame, rflags) == 19 * 8);
const _: () = assert!(core::mem::offset_of!(TrapFrame, rsp) == 20 * 8);
const _: () = assert!(core::mem::offset_of!(TrapFrame, ss) == 21 * 8);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{DOUBLE_FAULT_IST_INDEX, KERNEL_CS};

    #[test]
    fn idt_entry_round_trips_full_64bit_handler_and_flags() {
        for handler in [
            0x0000_0000_0e4e_5120u64,
            0x0000_7fff_1234_5678u64,
            0xffff_8000_dead_beefu64,
            0xffff_ffff_ffff_fff0u64,
        ] {
            let e = IdtEntry::new_interrupt_gate(handler, KERNEL_CS, DOUBLE_FAULT_IST_INDEX, 0);
            assert_eq!(e.offset(), handler);
            assert_eq!(e.selector(), KERNEL_CS);
            assert_eq!(e.ist(), DOUBLE_FAULT_IST_INDEX);
            assert!(e.is_present());
            assert_eq!(e.gate_type(), GATE_TYPE_INTERRUPT64);
            assert_eq!(e.dpl(), 0);
        }

        let missing = IdtEntry::MISSING;
        assert!(!missing.is_present());
        assert_eq!(missing.offset(), 0);
        assert_eq!(missing.ist(), 0);
    }

    #[test]
    fn idt_entry_masks_ist_and_dpl_fields_safely() {
        let e = IdtEntry::new_interrupt_gate(0x1000, KERNEL_CS, 0xff, 0xff);
        assert_eq!(e.ist(), 7);
        assert_eq!(e.dpl(), 3);
        assert_eq!(e.gate_type(), GATE_TYPE_INTERRUPT64);
        assert!(e.is_present());
    }

    #[test]
    fn error_code_vector_set_matches_x86_64_architecture() {
        let expected_with_ec = [8u8, 10, 11, 12, 13, 14, 17, 21, 29, 30];
        for v in 0..=255u8 {
            assert_eq!(
                exception_has_error_code(v),
                expected_with_ec.contains(&v),
                "vector {v}"
            );
        }
        assert!(vector_uses_cr2(VEC_PF));
        assert!(!vector_uses_cr2(VEC_GP));
        assert!(!vector_uses_cr2(VEC_DF));
    }

    #[test]
    fn exception_names_are_stable_and_nonempty() {
        assert_eq!(exception_name(VEC_DE), "divide-error");
        assert_eq!(exception_name(VEC_BP), "breakpoint");
        assert_eq!(exception_name(VEC_UD), "invalid-opcode");
        assert_eq!(exception_name(VEC_DF), "double-fault");
        assert_eq!(exception_name(VEC_GP), "general-protection");
        assert_eq!(exception_name(VEC_PF), "page-fault");
        assert_eq!(exception_name(VEC_TIMER), "irq0-pit-timer");
        for v in 0..=255u8 {
            assert!(!exception_name(v).is_empty());
        }
    }

    #[test]
    fn sysv_stack_alignment_holds_for_any_interrupted_rsp() {
        for offset in 0..16u64 {
            let pre_rsp = 0x0e4c_4000u64 - offset;
            let callee_rsp = sysv_callee_rsp_after_trap(pre_rsp);
            assert_eq!(
                callee_rsp % 16,
                8,
                "pre_rsp={pre_rsp:#x} must yield callee rsp % 16 == 8, got {callee_rsp:#x}"
            );
        }
    }

    #[test]
    fn stub_address_spacing_is_uniform() {
        let base = 0x0e4e_6000u64;
        assert_eq!(stub_address(base, 0), base);
        assert_eq!(stub_address(base, 8), base + 8 * 16);
        assert_eq!(stub_address(base, 255), base + 255 * 16);
    }
}
