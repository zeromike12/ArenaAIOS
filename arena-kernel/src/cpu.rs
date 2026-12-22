//! Pure x86-64 GDT, TSS64, and IST descriptor encoders (host-testable).
//!
//! References:
//! * Intel 64 and IA-32 Architectures Software Developer's Manual, Vol. 3A:
//!   - §3.4.5 Segment Descriptors (64-bit code/data segments)
//!   - §3.5.1 Segment Descriptor Tables (LGDT/SGDT pseudo-descriptor)
//!   - §7.2.3 TSS Descriptor in 64-bit Mode (16-byte system descriptor)
//!   - §7.7 Task Management in 64-bit Mode (Figure 7-11, 104-byte 64-bit TSS)
//!   - §6.14.5 Interrupt Stack Table (IST1..IST7)
//!
//! No inline assembly or raw pointers live here so every encoding and layout
//! invariant is tested on the host under `#![forbid(unsafe_code)]`.

/// Kernel 64-bit code segment selector (GDT index 1, TI=0, RPL=0).
pub const KERNEL_CS: u16 = 0x08;

/// Kernel 64-bit data segment selector (GDT index 2, TI=0, RPL=0).
pub const KERNEL_DS: u16 = 0x10;

/// User 64-bit data/stack segment selector (GDT index 3, TI=0, RPL=3).
pub const USER_DS: u16 = 0x18 | 3;

/// User 64-bit code segment selector (GDT index 4, TI=0, RPL=3).
pub const USER_CS: u16 = 0x20 | 3;

/// Kernel 64-bit TSS selector (GDT index 5..6, TI=0, RPL=0).
pub const KERNEL_TSS_SELECTOR: u16 = 0x28;

/// Number of 64-bit slots in the kernel GDT:
/// 0 = null, 1 = kernel CS, 2 = kernel DS, 3 = user DS, 4 = user CS,
/// 5..6 = 16-byte TSS64 descriptor.
pub const GDT_QWORDS: usize = 7;

/// GDT limit field (`size_of::<[u64; GDT_QWORDS]>() - 1 = 55 = 0x37`).
pub const GDT_LIMIT: u16 = (GDT_QWORDS * core::mem::size_of::<u64>() - 1) as u16;

/// Architectural `IA32_STAR` MSR value matching the GDT layout:
/// * `SYSCALL` loads `CS = STAR[47:32] = 0x08` (`KERNEL_CS`),
///   `SS = (STAR[47:32] + 8) = 0x10` (`KERNEL_DS`).
/// * `SYSRETQ` loads `SS = (STAR[63:48] + 8) | 3 = 0x1B` (`USER_DS`),
///   `CS = (STAR[63:48] + 16) | 3 = 0x23` (`USER_CS`).
pub const STAR_VALUE: u64 = (0x0010u64 << 48) | ((KERNEL_CS as u64) << 32);

/// 1-based IST index reserved for `#DF` (Double Fault, vector 8).
pub const DOUBLE_FAULT_IST_INDEX: u8 = 1;

/// Dedicated IST stack size in bytes (16 KiB, 16-byte aligned).
pub const IST_STACK_SIZE: usize = 16 * 1024;

/// System descriptor type for an available 64-bit TSS (before `ltr`).
pub const TSS64_TYPE_AVAILABLE: u8 = 0x9;

/// System descriptor type for a busy 64-bit TSS (set by CPU during `ltr`).
pub const TSS64_TYPE_BUSY: u8 = 0xB;

/// Pseudo-descriptor operand for `lgdt`/`sgdt`/`lidt`/`sidt` (10 bytes).
#[repr(C, packed(2))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescriptorTablePointer {
    /// Table byte length minus 1.
    pub limit: u16,
    /// Linear base address of the table.
    pub base: u64,
}

impl DescriptorTablePointer {
    /// Construct a descriptor table pointer from exact byte `limit` and `base`.
    pub const fn new(limit: u16, base: u64) -> Self {
        Self { limit, base }
    }
}

/// 64-bit Task State Segment (Intel SDM Vol. 3A, 104 bytes = `0x68`).
///
/// The 64-bit RSP and IST slots sit at 4-byte-aligned offsets (`0x04`, `0x24`,
/// ...) rather than 8-byte-aligned offsets, so each 64-bit slot is stored as
/// `[low_u32, high_u32]` to give the struct natural 4-byte alignment without
/// `#[repr(packed)]` or unaligned references.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tss64 {
    reserved0: u32,
    rsp: [[u32; 2]; 3],
    reserved1: [u32; 2],
    ist: [[u32; 2]; 7],
    reserved2: [u32; 2],
    reserved3: u16,
    /// Offset from TSS base to the I/O permission bitmap. Set to
    /// `size_of::<Tss64>()` (`104`) to indicate no bitmap is present.
    pub iomap_base: u16,
}

impl Tss64 {
    /// Exact architectural size of a 64-bit TSS in bytes.
    pub const SIZE: usize = 104;

    /// Architectural limit value (`SIZE - 1 = 103 = 0x67`).
    pub const LIMIT: u32 = (Self::SIZE - 1) as u32;

    /// Zeroed TSS with `iomap_base` set past the end of the TSS (no I/O map).
    pub const fn new() -> Self {
        Self {
            reserved0: 0,
            rsp: [[0; 2]; 3],
            reserved1: [0; 2],
            ist: [[0; 2]; 7],
            reserved2: [0; 2],
            reserved3: 0,
            iomap_base: Self::SIZE as u16,
        }
    }

    /// Set privilege stack pointer `RSPn` (`index` in `0..=2`).
    ///
    /// Returns `false` if `index > 2`.
    pub fn set_rsp(&mut self, index: usize, addr: u64) -> bool {
        if index >= 3 {
            return false;
        }
        self.rsp[index] = split_u64(addr);
        true
    }

    /// Read privilege stack pointer `RSPn` (`index` in `0..=2`).
    pub const fn get_rsp(&self, index: usize) -> Option<u64> {
        if index >= 3 {
            return None;
        }
        Some(join_u64(self.rsp[index]))
    }

    /// Set 1-based Interrupt Stack Table entry `IST1..=IST7`.
    ///
    /// Returns `false` if `ist_index` is not in `1..=7` or `top` is not
    /// 16-byte aligned.
    pub fn set_ist(&mut self, ist_index: u8, top: u64) -> bool {
        if ist_index == 0 || ist_index > 7 || !top.is_multiple_of(16) {
            return false;
        }
        self.ist[(ist_index - 1) as usize] = split_u64(top);
        true
    }

    /// Read 1-based Interrupt Stack Table entry `IST1..=IST7`.
    pub const fn get_ist(&self, ist_index: u8) -> Option<u64> {
        if ist_index == 0 || ist_index > 7 {
            return None;
        }
        Some(join_u64(self.ist[(ist_index - 1) as usize]))
    }
}

impl Default for Tss64 {
    fn default() -> Self {
        Self::new()
    }
}

const fn split_u64(v: u64) -> [u32; 2] {
    [v as u32, (v >> 32) as u32]
}

const fn join_u64(parts: [u32; 2]) -> u64 {
    (parts[0] as u64) | ((parts[1] as u64) << 32)
}

/// Encode a 64-bit long-mode flat code segment descriptor (`L=1, D=0, P=1, S=1`).
///
/// `dpl` is masked to 2 bits (`0` = kernel CPL 0, `3` = user CPL 3).
pub const fn encode_code64_descriptor(dpl: u8) -> u64 {
    let limit_low: u64 = 0xffff;
    let limit_high: u64 = 0xf << 48;
    // Access byte: P(1) | DPL(2) | S(1) | E(1) | DC(0) | RW(1) | A(0) = 0x9A | (dpl << 5)
    let access: u64 = (0x9a | (((dpl & 0x3) as u64) << 5)) << 40;
    // Flags nibble: G(1) | D/B(0) | L(1) | AVL(0) = 0xA
    let flags: u64 = 0xa << 52;
    limit_low | access | limit_high | flags
}

/// Encode a 64-bit flat writable data segment descriptor (`P=1, S=1, RW=1`).
///
/// `dpl` is masked to 2 bits (`0` = kernel CPL 0, `3` = user CPL 3).
pub const fn encode_data_descriptor(dpl: u8) -> u64 {
    let limit_low: u64 = 0xffff;
    let limit_high: u64 = 0xf << 48;
    // Access byte: P(1) | DPL(2) | S(1) | E(0) | DC(0) | RW(1) | A(0) = 0x92 | (dpl << 5)
    let access: u64 = (0x92 | (((dpl & 0x3) as u64) << 5)) << 40;
    // Flags nibble: G(1) | D/B(1) | L(0) | AVL(0) = 0xC
    let flags: u64 = 0xc << 52;
    limit_low | access | limit_high | flags
}

/// Encode a 16-byte (two qword) 64-bit Available TSS system descriptor
/// (Intel SDM Vol. 3A §7.2.3: `S=0`, `P=1`, `DPL=0`, `Type=0x9`, `G=0`).
pub const fn encode_tss64_descriptor(base: u64, limit: u32) -> [u64; 2] {
    let limit_low = (limit as u64) & 0xffff;
    let limit_high = (((limit as u64) >> 16) & 0xf) << 48;
    let base_low = (base & 0x00ff_ffff) << 16;
    let base_mid = ((base >> 24) & 0xff) << 56;
    // Access byte: P=1, DPL=0, S=0 (system), Type=0x9 (64-bit Available TSS)
    let access = (0x80u64 | (TSS64_TYPE_AVAILABLE as u64)) << 40;
    let low = limit_low | base_low | access | limit_high | base_mid;
    let high = base >> 32;
    [low, high]
}

/// Decode the 64-bit linear base address from a 16-byte TSS64 descriptor.
pub const fn decode_tss64_base(desc: [u64; 2]) -> u64 {
    let b0_23 = (desc[0] >> 16) & 0x00ff_ffff;
    let b24_31 = (desc[0] >> 56) & 0xff;
    let b32_63 = desc[1] & 0xffff_ffff;
    b0_23 | (b24_31 << 24) | (b32_63 << 32)
}

/// Decode the 20-bit byte limit from a 16-byte TSS64 descriptor.
pub const fn decode_tss64_limit(desc: [u64; 2]) -> u32 {
    let l0_15 = desc[0] & 0xffff;
    let l16_19 = (desc[0] >> 48) & 0xf;
    (l0_15 | (l16_19 << 16)) as u32
}

/// Extract the 4-bit system descriptor type nibble (`0x9` Available, `0xB` Busy).
pub const fn tss64_descriptor_type(desc: [u64; 2]) -> u8 {
    ((desc[0] >> 40) & 0xf) as u8
}

/// Build the complete 7-qword kernel GDT for a TSS at `tss_base`:
/// null, kernel CS (`0x08`), kernel DS (`0x10`), user DS (`0x18`), user CS
/// (`0x20`), and 16-byte TSS64 descriptor (`0x28..0x37`).
pub const fn build_kernel_gdt(tss_base: u64) -> [u64; GDT_QWORDS] {
    let tss_desc = encode_tss64_descriptor(tss_base, Tss64::LIMIT);
    [
        0,
        encode_code64_descriptor(0),
        encode_data_descriptor(0),
        encode_data_descriptor(3),
        encode_code64_descriptor(3),
        tss_desc[0],
        tss_desc[1],
    ]
}

/// Per-CPU kernel scratch block addressed via `IA32_GS_BASE` / `SWAPGS`.
///
/// Field offsets are pinned by compile-time assertions to match `SYSCALL`
/// entry and Ring 3 trap trampolines:
/// * `+0x00`: `kernel_rsp0` — current thread's Ring 0 kernel stack top
/// * `+0x08`: `user_rsp_scratch` — temporary user `RSP` save slot on `SYSCALL`
/// * `+0x10`: `current_tid` — active thread identifier
/// * `+0x18`: `self_addr` — canonical linear address of this `PerCpuData`
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerCpuData {
    /// Active thread's Ring 0 kernel stack top (synchronized with `Tss64.rsp[0]`).
    pub kernel_rsp0: u64,
    /// Temporary scratch slot saving user `RSP` during `SYSCALL` stack switch.
    pub user_rsp_scratch: u64,
    /// Active thread identifier (`0` before scheduler initialization).
    pub current_tid: u64,
    /// Canonical linear address of this `PerCpuData` instance.
    pub self_addr: u64,
}

impl PerCpuData {
    /// Zero-initialized `PerCpuData`.
    pub const fn new() -> Self {
        Self {
            kernel_rsp0: 0,
            user_rsp_scratch: 0,
            current_tid: 0,
            self_addr: 0,
        }
    }
}

impl Default for PerCpuData {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute a 16-byte-aligned stack top inside `[base, base + len)`.
pub const fn align_stack_top(base: u64, len: u64) -> u64 {
    (base.wrapping_add(len)) & !0xfu64
}

/// True when `addr` lies strictly inside the stack range `(bottom, top]`.
pub const fn addr_in_stack(addr: u64, bottom: u64, top: u64) -> bool {
    bottom < top && addr > bottom && addr <= top
}

// ---- architectural layout pinning ------------------------------------------
const _: () = assert!(core::mem::size_of::<Tss64>() == Tss64::SIZE);
const _: () = assert!(core::mem::align_of::<Tss64>() == 4);
const _: () = assert!(core::mem::size_of::<DescriptorTablePointer>() == 10);
const _: () = assert!(core::mem::offset_of!(Tss64, rsp) == 0x04);
const _: () = assert!(core::mem::offset_of!(Tss64, ist) == 0x24);
const _: () = assert!(core::mem::offset_of!(Tss64, iomap_base) == 0x66);
const _: () = assert!(core::mem::align_of::<PerCpuData>() == 64);
const _: () = assert!(core::mem::offset_of!(PerCpuData, kernel_rsp0) == 0x00);
const _: () = assert!(core::mem::offset_of!(PerCpuData, user_rsp_scratch) == 0x08);
const _: () = assert!(core::mem::offset_of!(PerCpuData, current_tid) == 0x10);
const _: () = assert!(core::mem::offset_of!(PerCpuData, self_addr) == 0x18);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code64_and_data_descriptors_match_x86_64_bits() {
        let kcs = encode_code64_descriptor(0);
        // P=1, DPL=0, S=1, Type=0xA (code R/X), G=1, D=0, L=1
        assert_eq!(kcs, 0x00af_9a00_0000_ffff);
        assert_eq!((kcs >> 53) & 1, 1, "L bit must be set for 64-bit code");
        assert_eq!((kcs >> 54) & 1, 0, "D/B bit must be clear when L=1");
        assert_eq!((kcs >> 47) & 1, 1, "Present bit must be set");
        assert_eq!((kcs >> 45) & 3, 0, "Kernel DPL must be 0");

        let kds = encode_data_descriptor(0);
        assert_eq!(kds, 0x00cf_9200_0000_ffff);
        assert_eq!((kds >> 47) & 1, 1, "Present bit must be set");
        assert_eq!((kds >> 45) & 3, 0, "Kernel data DPL must be 0");

        let uds = encode_data_descriptor(3);
        assert_eq!(uds, 0x00cf_f200_0000_ffff);
        assert_eq!((uds >> 47) & 1, 1, "User data Present bit must be set");
        assert_eq!((uds >> 45) & 3, 3, "User data DPL must be 3");
        assert_eq!((uds >> 44) & 1, 1, "User data S bit must be 1");
        assert_eq!((uds >> 53) & 1, 0, "User data L bit must be 0");

        let ucs = encode_code64_descriptor(3);
        assert_eq!(ucs, 0x00af_fa00_0000_ffff);
        assert_eq!((ucs >> 47) & 1, 1, "User code Present bit must be set");
        assert_eq!((ucs >> 45) & 3, 3, "User code DPL must be 3");
        assert_eq!((ucs >> 44) & 1, 1, "User code S bit must be 1");
        assert_eq!((ucs >> 53) & 1, 1, "User code L bit must be 1");
        assert_eq!((ucs >> 54) & 1, 0, "User code D/B bit must be 0");
    }

    #[test]
    fn tss64_descriptor_round_trips_full_64bit_address_and_limit() {
        for base in [
            0x0000_0000_0e4e_5120u64,
            0x0000_7fff_abcd_ef01u64,
            0xffff_8000_1234_5678u64,
            0xffff_ffff_fedc_ba98u64,
        ] {
            let desc = encode_tss64_descriptor(base, Tss64::LIMIT);
            assert_eq!(decode_tss64_base(desc), base);
            assert_eq!(decode_tss64_limit(desc), Tss64::LIMIT);
            assert_eq!(tss64_descriptor_type(desc), TSS64_TYPE_AVAILABLE);
            // Present=1, DPL=0, S=0 (system descriptor), G=0, reserved upper 32 bits zero.
            assert_eq!((desc[0] >> 47) & 1, 1);
            assert_eq!((desc[0] >> 44) & 1, 0);
            assert_eq!((desc[0] >> 45) & 3, 0);
            assert_eq!((desc[0] >> 55) & 1, 0);
            assert_eq!(desc[1] >> 32, 0);
        }
    }

    #[test]
    fn tss64_busy_bit_transition_is_detected() {
        let mut desc = encode_tss64_descriptor(0x1000_2000, Tss64::LIMIT);
        assert_eq!(tss64_descriptor_type(desc), TSS64_TYPE_AVAILABLE);
        // Hardware `ltr` sets bit 41 (type bit 1), changing 0x9 -> 0xB.
        desc[0] |= 1 << 41;
        assert_eq!(tss64_descriptor_type(desc), TSS64_TYPE_BUSY);
        assert_eq!(decode_tss64_base(desc), 0x1000_2000);
    }

    #[test]
    fn tss64_ist_and_rsp_slots_validate_index_and_alignment() {
        let mut tss = Tss64::new();
        assert_eq!(tss.iomap_base, 104);
        assert!(!tss.set_ist(0, 0x2000), "IST index 0 is invalid");
        assert!(!tss.set_ist(8, 0x2000), "IST index 8 is invalid");
        assert!(!tss.set_ist(1, 0x2008), "unaligned IST top rejected");
        assert!(tss.set_ist(DOUBLE_FAULT_IST_INDEX, 0x0000_0001_0004_0000));
        assert_eq!(
            tss.get_ist(DOUBLE_FAULT_IST_INDEX),
            Some(0x0000_0001_0004_0000)
        );
        assert_eq!(tss.get_ist(0), None);
        assert_eq!(tss.get_ist(8), None);

        assert!(tss.set_rsp(0, 0x0000_0000_0e4c_4000));
        assert_eq!(tss.get_rsp(0), Some(0x0000_0000_0e4c_4000));
        assert!(!tss.set_rsp(3, 0x1000));
        assert_eq!(tss.get_rsp(3), None);
    }

    #[test]
    fn kernel_gdt_layout_matches_selectors_and_limit() {
        let gdt = build_kernel_gdt(0x0e4f_1000);
        assert_eq!(GDT_QWORDS, 7);
        assert_eq!(GDT_LIMIT, 0x37);
        assert_eq!(KERNEL_CS, 0x08);
        assert_eq!(KERNEL_DS, 0x10);
        assert_eq!(USER_DS, 0x1B);
        assert_eq!(USER_CS, 0x23);
        assert_eq!(KERNEL_TSS_SELECTOR, 0x28);

        assert_eq!(gdt[0], 0);
        assert_eq!(gdt[(KERNEL_CS / 8) as usize], encode_code64_descriptor(0));
        assert_eq!(gdt[(KERNEL_DS / 8) as usize], encode_data_descriptor(0));
        assert_eq!(
            gdt[((USER_DS & !3) / 8) as usize],
            encode_data_descriptor(3)
        );
        assert_eq!(
            gdt[((USER_CS & !3) / 8) as usize],
            encode_code64_descriptor(3)
        );
        let tss_idx = (KERNEL_TSS_SELECTOR / 8) as usize;
        assert_eq!(tss_idx, 5);
        assert_eq!(
            decode_tss64_base([gdt[tss_idx], gdt[tss_idx + 1]]),
            0x0e4f_1000
        );
    }

    #[test]
    fn star_msr_selector_math_matches_syscall_and_sysretq() {
        let syscall_base = ((STAR_VALUE >> 32) & 0xFFFF) as u16;
        let sysret_base = ((STAR_VALUE >> 48) & 0xFFFF) as u16;
        assert_eq!(STAR_VALUE & 0xFFFF_FFFF, 0);

        // SYSCALL loads CS = STAR[47:32] & !3, SS = (STAR[47:32] + 8) & !3.
        let syscall_cs = syscall_base & !3;
        let syscall_ss = (syscall_base + 8) & !3;
        assert_eq!(syscall_cs, KERNEL_CS);
        assert_eq!(syscall_ss, KERNEL_DS);

        // 64-bit SYSRETQ loads SS = (STAR[63:48] + 8) | 3, CS = (STAR[63:48] + 16) | 3.
        let sysret_ss = (sysret_base + 8) | 3;
        let sysret_cs = (sysret_base + 16) | 3;
        assert_eq!(sysret_ss, USER_DS);
        assert_eq!(sysret_cs, USER_CS);
    }

    #[test]
    fn per_cpu_data_layout_and_default_are_pinned() {
        assert_eq!(core::mem::align_of::<PerCpuData>(), 64);
        assert!(core::mem::size_of::<PerCpuData>() >= 32);
        assert_eq!(core::mem::offset_of!(PerCpuData, kernel_rsp0), 0x00);
        assert_eq!(core::mem::offset_of!(PerCpuData, user_rsp_scratch), 0x08);
        assert_eq!(core::mem::offset_of!(PerCpuData, current_tid), 0x10);
        assert_eq!(core::mem::offset_of!(PerCpuData, self_addr), 0x18);
        assert_eq!(
            PerCpuData::default(),
            PerCpuData {
                kernel_rsp0: 0,
                user_rsp_scratch: 0,
                current_tid: 0,
                self_addr: 0,
            }
        );
    }

    #[test]
    fn stack_alignment_and_bounds_helpers() {
        assert_eq!(align_stack_top(0x1000, 0x4000), 0x5000);
        assert_eq!(align_stack_top(0x1008, 0x4000), 0x5000);
        assert!(addr_in_stack(0x5000, 0x1000, 0x5000));
        assert!(addr_in_stack(0x4f90, 0x1000, 0x5000));
        assert!(!addr_in_stack(0x1000, 0x1000, 0x5000));
        assert!(!addr_in_stack(0x5008, 0x1000, 0x5000));
    }
}
