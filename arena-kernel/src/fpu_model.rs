//! Pure x86-64 FPU/SIMD CPUID feature policy and architectural 512-byte
//! `FXSAVE64` state layout (host-testable, `#![forbid(unsafe_code)]`, ADR-0012).
//!
//! References:
//! * Intel 64 and IA-32 Architectures Software Developer's Manual, Vol. 1:
//!   - §10.5.1 FXSAVE/FXRSTOR Area (Table 10-2, 64-bit mode 512-byte format)
//!   - §11.6.1 MXCSR Control and Status Register (default `0x1F80`)
//! * Intel SDM Vol. 3A:
//!   - §2.5 Control Registers (`CR0.MP`, `CR0.EM`, `CR0.TS`, `CR0.NE`,
//!     `CR4.OSFXSR`, `CR4.OSXMMEXCPT`, `CR4.OSXSAVE`)

#![forbid(unsafe_code)]

/// Size in bytes of the architectural 64-bit `FXSAVE`/`FXRSTOR` save area.
pub const FXSAVE_SIZE: usize = 512;

/// Required byte alignment of the `FXSAVE`/`FXRSTOR` memory operand.
pub const FXSAVE_ALIGN: usize = 16;

/// Architectural default x87 FPU Control Word (`FCW`): 64-bit precision,
/// round-to-nearest-even, all 6 x87 exceptions masked.
pub const DEFAULT_FCW: u16 = 0x037F;

/// Architectural default SSE `MXCSR`: round-to-nearest-even, DAZ=0, FTZ=0,
/// all 6 SIMD exceptions masked (bits 7..=12 set).
pub const DEFAULT_MXCSR: u32 = 0x0000_1F80;

/// Intel SDM fallback `MXCSR_MASK` used if hardware writes `0` at offset `0x1C`
/// during `FXSAVE`.
pub const FALLBACK_MXCSR_MASK: u32 = 0x0000_FFBF;

/// `CR0` bit 1: Monitor Coprocessor (`MP`).
pub const CR0_MP: u64 = 1 << 1;
/// `CR0` bit 2: Emulation (`EM` — must be `0` for hardware x87/SSE).
pub const CR0_EM: u64 = 1 << 2;
/// `CR0` bit 3: Task Switched (`TS` — cleared under eager `FXSAVE`/`FXRSTOR`).
pub const CR0_TS: u64 = 1 << 3;
/// `CR0` bit 5: Numeric Error (`NE` — enables native `#MF` vector 16).
pub const CR0_NE: u64 = 1 << 5;

/// `CR4` bit 9: OS Support for `FXSAVE`/`FXRSTOR` and SSE/SSE2 (`OSFXSR`).
pub const CR4_OSFXSR: u64 = 1 << 9;
/// `CR4` bit 10: OS Support for Unmasked SIMD Exceptions (`#XM`, vector 19).
pub const CR4_OSXMMEXCPT: u64 = 1 << 10;
/// `CR4` bit 18: OS Support for `XSAVE`/`XRSTOR` (`OSXSAVE`, gated off in P05).
pub const CR4_OSXSAVE: u64 = 1 << 18;

/// Byte offset of `FCW` (`u16`) in `FxSaveArea`.
pub const FX_OFF_FCW: usize = 0x00;
/// Byte offset of `FSW` (`u16`) in `FxSaveArea`.
pub const FX_OFF_FSW: usize = 0x02;
/// Byte offset of abridged `FTW` (`u8`) in `FxSaveArea`.
pub const FX_OFF_FTW: usize = 0x04;
/// Byte offset of `MXCSR` (`u32`) in `FxSaveArea`.
pub const FX_OFF_MXCSR: usize = 0x18;
/// Byte offset of `MXCSR_MASK` (`u32`) in `FxSaveArea`.
pub const FX_OFF_MXCSR_MASK: usize = 0x1C;
/// Byte offset of `ST0`/`MM0` (8 × 16-byte slots) in `FxSaveArea`.
pub const FX_OFF_ST0: usize = 0x20;
/// Byte offset of `XMM0` (16 × 16-byte slots) in `FxSaveArea`.
pub const FX_OFF_XMM0: usize = 0xA0;

/// Raw CPUID feature bits inspected for FPU/SIMD policy validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpuCpuidFeatures {
    /// `CPUID.(EAX=1):EDX[0]` — onboard x87 FPU.
    pub fpu: bool,
    /// `CPUID.(EAX=1):EDX[24]` — `FXSAVE`/`FXRSTOR` support.
    pub fxsr: bool,
    /// `CPUID.(EAX=1):EDX[25]` — SSE support.
    pub sse: bool,
    /// `CPUID.(EAX=1):EDX[26]` — SSE2 support.
    pub sse2: bool,
    /// `CPUID.(EAX=1):ECX[26]` — `XSAVE`/`XRSTOR` instruction support.
    pub xsave: bool,
    /// `CPUID.(EAX=1):ECX[28]` — AVX support (gated off by P05 policy).
    pub avx: bool,
    /// `CPUID.(EAX=0xD, ECX=0):EAX|EDX` supported `XCR0` mask (0 if no XSAVE).
    pub xcr0_supported_mask: u64,
    /// `CPUID.(EAX=0xD, ECX=0):ECX` maximum XSAVE save-area size (0 if no XSAVE).
    pub xsave_max_size: u32,
}

impl FpuCpuidFeatures {
    /// Decode feature flags from `CPUID.(EAX=1)` `(ecx, edx)` and optional
    /// `CPUID.(EAX=0xD, ECX=0)` `(xcr0_mask, xsave_max_size)`.
    pub const fn from_cpuid(
        leaf1_ecx: u32,
        leaf1_edx: u32,
        xcr0_supported_mask: u64,
        xsave_max_size: u32,
    ) -> Self {
        let xsave = (leaf1_ecx & (1 << 26)) != 0;
        Self {
            fpu: (leaf1_edx & (1 << 0)) != 0,
            fxsr: (leaf1_edx & (1 << 24)) != 0,
            sse: (leaf1_edx & (1 << 25)) != 0,
            sse2: (leaf1_edx & (1 << 26)) != 0,
            xsave,
            avx: (leaf1_ecx & (1 << 28)) != 0,
            xcr0_supported_mask: if xsave { xcr0_supported_mask } else { 0 },
            xsave_max_size: if xsave { xsave_max_size } else { 0 },
        }
    }
}

/// Active kernel FPU/SIMD save/restore policy selected at boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpuPolicy {
    /// Eager 512-byte `FXSAVE64`/`FXRSTOR64` covering `x87 + SSE + SSE2`, with
    /// `CR4.OSXSAVE = 0` so AVX/XSAVE extensions remain gated off until needed.
    FxsaveSse2Only,
}

impl FpuPolicy {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FxsaveSse2Only => "eager-fxsave-sse2",
        }
    }
}

/// Failure reasons returned when CPU FPU/SIMD baseline requirements fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpuInitError {
    /// Hardware lacks onboard x87 FPU (`CPUID.1:EDX[0]`).
    MissingFpu,
    /// Hardware lacks `FXSAVE`/`FXRSTOR` (`CPUID.1:EDX[24]`).
    MissingFxsr,
    /// Hardware lacks SSE (`CPUID.1:EDX[25]`).
    MissingSse,
    /// Hardware lacks SSE2 (`CPUID.1:EDX[26]`).
    MissingSse2,
}

impl FpuInitError {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingFpu => "fpu-missing-x87",
            Self::MissingFxsr => "fpu-missing-fxsr",
            Self::MissingSse => "fpu-missing-sse",
            Self::MissingSse2 => "fpu-missing-sse2",
        }
    }
}

/// Validate CPUID features against the ArenaOS P05 `x87 + SSE2` baseline policy.
pub const fn select_fpu_policy(features: FpuCpuidFeatures) -> Result<FpuPolicy, FpuInitError> {
    if !features.fpu {
        return Err(FpuInitError::MissingFpu);
    }
    if !features.fxsr {
        return Err(FpuInitError::MissingFxsr);
    }
    if !features.sse {
        return Err(FpuInitError::MissingSse);
    }
    if !features.sse2 {
        return Err(FpuInitError::MissingSse2);
    }
    Ok(FpuPolicy::FxsaveSse2Only)
}

/// Compute target `(CR0, CR4)` values for P05 `FxsaveSse2Only` mode:
/// - `CR0`: `MP = 1`, `NE = 1`, `EM = 0`, `TS = 0`.
/// - `CR4`: `OSFXSR = 1`, `OSXMMEXCPT = 1`, `OSXSAVE = 0` (AVX/XSAVE gated off).
pub const fn compute_fpu_control_regs(cr0: u64, cr4: u64) -> (u64, u64) {
    let next_cr0 = (cr0 & !(CR0_EM | CR0_TS)) | CR0_MP | CR0_NE;
    let next_cr4 = (cr4 & !CR4_OSXSAVE) | CR4_OSFXSR | CR4_OSXMMEXCPT;
    (next_cr0, next_cr4)
}

/// Verify read-back `(CR0, CR4)` matches P05 `FxsaveSse2Only` invariants.
pub const fn verify_fpu_control_regs(cr0: u64, cr4: u64) -> bool {
    let cr0_ok = (cr0 & (CR0_MP | CR0_NE)) == (CR0_MP | CR0_NE) && (cr0 & (CR0_EM | CR0_TS)) == 0;
    let cr4_ok = (cr4 & (CR4_OSFXSR | CR4_OSXMMEXCPT)) == (CR4_OSFXSR | CR4_OSXMMEXCPT)
        && (cr4 & CR4_OSXSAVE) == 0;
    cr0_ok && cr4_ok
}

/// Effective `MXCSR_MASK` per Intel SDM Vol. 1 §11.6.6: if hardware reports `0`,
/// use `FALLBACK_MXCSR_MASK` (`0x0000_FFBF`).
pub const fn effective_mxcsr_mask(raw_mask: u32) -> u32 {
    if raw_mask == 0 {
        FALLBACK_MXCSR_MASK
    } else {
        raw_mask
    }
}

/// Sanitize a candidate `MXCSR` value against `mxcsr_mask` so reserved bits can
/// never raise `#GP` on `FXRSTOR`/`LDMXCSR`.
pub const fn sanitize_mxcsr(mxcsr: u32, raw_mask: u32) -> u32 {
    mxcsr & effective_mxcsr_mask(raw_mask)
}

/// Architectural 512-byte, 16-byte-aligned 64-bit `FXSAVE`/`FXRSTOR` state area.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FxSaveArea {
    /// Raw 512-byte Intel SDM Table 10-2 save buffer.
    pub bytes: [u8; FXSAVE_SIZE],
}

const _: () = assert!(core::mem::size_of::<FxSaveArea>() == FXSAVE_SIZE);
const _: () = assert!(core::mem::align_of::<FxSaveArea>() == FXSAVE_ALIGN);

impl FxSaveArea {
    /// Construct an all-zero save area (useful for `static` initialization;
    /// threads must be initialized via [`Self::clean_default`] before entering
    /// Ring 3).
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0u8; FXSAVE_SIZE],
        }
    }

    /// Construct the clean, leak-free architectural default `x87 + SSE2` state:
    /// `FCW = 0x037F`, `FSW = 0`, `FTW = 0`, `MXCSR = 0x1F80`, and all
    /// `ST0..ST7` and `XMM0..XMM15` registers zeroed.
    pub const fn clean_default() -> Self {
        let mut area = Self::zeroed();
        let fcw = DEFAULT_FCW.to_le_bytes();
        area.bytes[FX_OFF_FCW] = fcw[0];
        area.bytes[FX_OFF_FCW + 1] = fcw[1];
        let mxcsr = DEFAULT_MXCSR.to_le_bytes();
        area.bytes[FX_OFF_MXCSR] = mxcsr[0];
        area.bytes[FX_OFF_MXCSR + 1] = mxcsr[1];
        area.bytes[FX_OFF_MXCSR + 2] = mxcsr[2];
        area.bytes[FX_OFF_MXCSR + 3] = mxcsr[3];
        area
    }

    /// Read x87 FPU Control Word (`FCW`, offset `0x00`).
    pub const fn fcw(&self) -> u16 {
        u16::from_le_bytes([self.bytes[FX_OFF_FCW], self.bytes[FX_OFF_FCW + 1]])
    }

    /// Read x87 FPU Status Word (`FSW`, offset `0x02`).
    pub const fn fsw(&self) -> u16 {
        u16::from_le_bytes([self.bytes[FX_OFF_FSW], self.bytes[FX_OFF_FSW + 1]])
    }

    /// Read abridged x87 Tag Word (`FTW`, offset `0x04`).
    pub const fn ftw(&self) -> u8 {
        self.bytes[FX_OFF_FTW]
    }

    /// Read SSE `MXCSR` register (offset `0x18`).
    pub const fn mxcsr(&self) -> u32 {
        u32::from_le_bytes([
            self.bytes[FX_OFF_MXCSR],
            self.bytes[FX_OFF_MXCSR + 1],
            self.bytes[FX_OFF_MXCSR + 2],
            self.bytes[FX_OFF_MXCSR + 3],
        ])
    }

    /// Read hardware-reported `MXCSR_MASK` (offset `0x1C`).
    pub const fn mxcsr_mask(&self) -> u32 {
        u32::from_le_bytes([
            self.bytes[FX_OFF_MXCSR_MASK],
            self.bytes[FX_OFF_MXCSR_MASK + 1],
            self.bytes[FX_OFF_MXCSR_MASK + 2],
            self.bytes[FX_OFF_MXCSR_MASK + 3],
        ])
    }

    /// Read 128-bit `XMM{idx}` register (`idx` in `0..16`), returning `None` if
    /// out of range.
    pub fn xmm(&self, idx: usize) -> Option<[u8; 16]> {
        if idx >= 16 {
            return None;
        }
        let off = FX_OFF_XMM0 + idx * 16;
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.bytes[off..off + 16]);
        Some(out)
    }

    /// Write 128-bit `XMM{idx}` register (`idx` in `0..16`).
    pub fn set_xmm(&mut self, idx: usize, value: [u8; 16]) -> bool {
        if idx >= 16 {
            return false;
        }
        let off = FX_OFF_XMM0 + idx * 16;
        self.bytes[off..off + 16].copy_from_slice(&value);
        true
    }

    /// Return `true` iff every `ST0..ST7` and `XMM0..XMM15` register is zero,
    /// `FCW == DEFAULT_FCW`, `FSW == 0`, `FTW == 0`, and `MXCSR == DEFAULT_MXCSR`.
    pub fn is_clean_default(&self) -> bool {
        if self.fcw() != DEFAULT_FCW
            || self.fsw() != 0
            || self.ftw() != 0
            || self.mxcsr() != DEFAULT_MXCSR
        {
            return false;
        }
        for &b in &self.bytes[FX_OFF_ST0..FX_OFF_XMM0 + 16 * 16] {
            if b != 0 {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid_policy_requires_x87_fxsr_sse_sse2_and_gates_avx() {
        let base_edx = (1 << 0) | (1 << 24) | (1 << 25) | (1 << 26);
        let full_ecx = (1 << 26) | (1 << 28); // XSAVE + AVX present
        let f = FpuCpuidFeatures::from_cpuid(full_ecx, base_edx, 0x7, 832);
        assert!(f.fpu && f.fxsr && f.sse && f.sse2 && f.xsave && f.avx);
        assert_eq!(f.xcr0_supported_mask, 0x7);
        assert_eq!(f.xsave_max_size, 832);
        assert_eq!(select_fpu_policy(f), Ok(FpuPolicy::FxsaveSse2Only));

        // Fail closed when any required baseline feature is missing.
        assert_eq!(
            select_fpu_policy(FpuCpuidFeatures::from_cpuid(0, base_edx & !(1 << 0), 0, 0)),
            Err(FpuInitError::MissingFpu)
        );
        assert_eq!(
            select_fpu_policy(FpuCpuidFeatures::from_cpuid(0, base_edx & !(1 << 24), 0, 0)),
            Err(FpuInitError::MissingFxsr)
        );
        assert_eq!(
            select_fpu_policy(FpuCpuidFeatures::from_cpuid(0, base_edx & !(1 << 25), 0, 0)),
            Err(FpuInitError::MissingSse)
        );
        assert_eq!(
            select_fpu_policy(FpuCpuidFeatures::from_cpuid(0, base_edx & !(1 << 26), 0, 0)),
            Err(FpuInitError::MissingSse2)
        );
    }

    #[test]
    fn control_register_policy_enables_fxsr_clears_ts_em_and_keeps_osxsave_off() {
        let init_cr0 = 0x8001_0000 | CR0_EM | CR0_TS;
        let init_cr4 = 0x0000_0020 | CR4_OSXSAVE;
        let (cr0, cr4) = compute_fpu_control_regs(init_cr0, init_cr4);
        assert!(verify_fpu_control_regs(cr0, cr4));
        assert_eq!(cr0 & CR0_EM, 0);
        assert_eq!(cr0 & CR0_TS, 0);
        assert_ne!(cr0 & CR0_MP, 0);
        assert_ne!(cr0 & CR0_NE, 0);
        assert_ne!(cr4 & CR4_OSFXSR, 0);
        assert_ne!(cr4 & CR4_OSXMMEXCPT, 0);
        assert_eq!(cr4 & CR4_OSXSAVE, 0);
        assert!(!verify_fpu_control_regs(cr0 | CR0_TS, cr4));
        assert!(!verify_fpu_control_regs(cr0, cr4 | CR4_OSXSAVE));
    }

    #[test]
    fn fxsave_area_clean_default_and_xmm_accessors_match_intel_sdm() {
        let mut area = FxSaveArea::clean_default();
        assert_eq!(area.fcw(), DEFAULT_FCW);
        assert_eq!(area.fsw(), 0);
        assert_eq!(area.ftw(), 0);
        assert_eq!(area.mxcsr(), DEFAULT_MXCSR);
        assert!(area.is_clean_default());

        let pattern = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x01,
        ];
        assert!(area.set_xmm(15, pattern));
        assert!(!area.set_xmm(16, pattern));
        assert_eq!(area.xmm(15), Some(pattern));
        assert_eq!(area.xmm(0), Some([0u8; 16]));
        assert_eq!(area.xmm(16), None);
        assert!(!area.is_clean_default());

        assert_eq!(effective_mxcsr_mask(0), FALLBACK_MXCSR_MASK);
        assert_eq!(effective_mxcsr_mask(0x0000_FFFF), 0x0000_FFFF);
        assert_eq!(sanitize_mxcsr(0xFFFF_FFFF, 0), FALLBACK_MXCSR_MASK);
    }
}
