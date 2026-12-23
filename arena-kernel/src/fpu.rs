//! Hardware FPU/SIMD (`x87 + SSE2`) initialization and eager `FXSAVE64`/
//! `FXRSTOR64` context management (P05, ADR-0012).
//!
//! # Security & Soft-Float Purity Contract
//!
//! 1. Ring 0 Rust code stays compiled strictly soft-float (`x86_64-unknown-none`,
//!    zero compiler-emitted x87/MMX/SSE/AVX instructions or registers).
//! 2. ONLY the three dedicated `global_asm!` symbols in `.text.fpu`
//!    ([`arena_fpu_init_hw`], [`arena_fpu_fxsave`], [`arena_fpu_fxrstor`]) are
//!    allowlisted by `xtask::build::check_kernel_disassembly` to execute
//!    `fninit`, `ldmxcsr`, `fxsave64`, and `fxrstor64`.
//! 3. `CR4.OSXSAVE` stays cleared (`0`) in P05 so AVX/VEX/EVEX instructions in
//!    Ring 3 trap deterministically with `#UD` (vector 6) until a later phase
//!    explicitly enables `XSAVE`/`XCR0`.
//! 4. Every new or reaped thread slot receives [`FxSaveArea::clean_default`]
//!    (`FCW = 0x037F`, `MXCSR = 0x1F80`, zeroed `ST0..7` and `XMM0..15`),
//!    guaranteeing zero cross-thread vector register leakage.

use crate::arch;
use crate::fpu_model::{
    compute_fpu_control_regs, effective_mxcsr_mask, select_fpu_policy, verify_fpu_control_regs,
    FpuCpuidFeatures, FpuPolicy, FxSaveArea, DEFAULT_MXCSR,
};
use crate::runtime;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// Snapshot of the verified live hardware FPU/SIMD configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpuHwState {
    /// Active FPU/SIMD context-switch policy (`FxsaveSse2Only` in P05).
    pub policy: FpuPolicy,
    /// Raw CPUID feature discovery report.
    pub features: FpuCpuidFeatures,
    /// Effective `MXCSR_MASK` reported by hardware (or Intel SDM fallback).
    pub mxcsr_mask: u32,
    /// Verified `CR0` value after initialization.
    pub cr0: u64,
    /// Verified `CR4` value after initialization.
    pub cr4: u64,
}

struct FpuStateCell(UnsafeCell<Option<FpuHwState>>);

// SAFETY: Single-CPU (`-smp 1`); initialized once in `fpu::init` with `IF = 0`
// and published via `FPU_INITIALIZED` release/acquire barrier.
unsafe impl Sync for FpuStateCell {}

static FPU_STATE: FpuStateCell = FpuStateCell(UnsafeCell::new(None));
static FPU_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Clean architectural default save area in `.rodata` used for fast hardware
/// scrubbing on user-thread exit.
static CLEAN_DEFAULT_AREA: FxSaveArea = FxSaveArea::clean_default();

core::arch::global_asm!(
    r#"
    .section .text.fpu, "ax", @progbits

    .balign 16
    .global arena_fpu_init_hw
    .hidden arena_fpu_init_hw
    .type arena_fpu_init_hw, @function
arena_fpu_init_hw:
    # SysV AMD64 argument: edi = initial MXCSR (0x1F80).
    # Uses explicit `sub rsp, 8` (never negative red-zone displacement).
    fninit
    sub rsp, 8
    mov dword ptr [rsp], edi
    ldmxcsr dword ptr [rsp]
    add rsp, 8
    ret
    .size arena_fpu_init_hw, . - arena_fpu_init_hw

    .balign 16
    .global arena_fpu_fxsave
    .hidden arena_fpu_fxsave
    .type arena_fpu_fxsave, @function
arena_fpu_fxsave:
    # SysV AMD64 argument: rdi = 16-byte-aligned *mut FxSaveArea (512 bytes).
    fxsave64 [rdi]
    ret
    .size arena_fpu_fxsave, . - arena_fpu_fxsave

    .balign 16
    .global arena_fpu_fxrstor
    .hidden arena_fpu_fxrstor
    .type arena_fpu_fxrstor, @function
arena_fpu_fxrstor:
    # SysV AMD64 argument: rdi = 16-byte-aligned *const FxSaveArea (512 bytes).
    fxrstor64 [rdi]
    ret
    .size arena_fpu_fxrstor, . - arena_fpu_fxrstor
    "#
);

extern "C" {
    /// Reset x87 state (`fninit`) and load `mxcsr` (`ldmxcsr`).
    ///
    /// # Safety
    ///
    /// `CR0.EM = 0`, `CR0.TS = 0`, `CR4.OSFXSR = 1`, and `mxcsr` must have no
    /// reserved bits set.
    fn arena_fpu_init_hw(mxcsr: u32);

    /// Save live x87 + SSE2 + MXCSR state into `dst` via `fxsave64`.
    ///
    /// # Safety
    ///
    /// `dst` must be 16-byte aligned and valid for 512 bytes of writes;
    /// `CR0.EM = 0`, `CR0.TS = 0`, `CR4.OSFXSR = 1`, and `IF = 0`.
    fn arena_fpu_fxsave(dst: *mut FxSaveArea);

    /// Restore x87 + SSE2 + MXCSR state from `src` via `fxrstor64`.
    ///
    /// # Safety
    ///
    /// `src` must be 16-byte aligned and valid for 512 bytes of reads with a
    /// valid `MXCSR` (no reserved bits set); `CR0.EM = 0`, `CR0.TS = 0`,
    /// `CR4.OSFXSR = 1`, and `IF = 0`.
    fn arena_fpu_fxrstor(src: *const FxSaveArea);
}

/// Discover CPU FPU/SIMD features, enforce the P05 `x87 + SSE2` baseline
/// policy, program `CR0`/`CR4`, initialize clean hardware FPU/SSE state, and
/// probe hardware `MXCSR_MASK`.
///
/// Must execute at CPL 0 with interrupts masked (`IF = 0`).
pub fn init() -> FpuHwState {
    if arch::interrupts_enabled() {
        runtime::fault_fail("fpu-init-if-enabled");
    }

    let (max_basic, _, _, _) = arch::cpuid_subleaf(0, 0);
    if max_basic < 1 {
        runtime::fault_fail("fpu-cpuid-unsupported");
    }
    let (_, _, leaf1_ecx, leaf1_edx) = arch::cpuid_subleaf(1, 0);
    let has_xsave = (leaf1_ecx & (1 << 26)) != 0;
    let (xcr0_mask, xsave_max_size) = if has_xsave && max_basic >= 0xD {
        let (eax, _ebx, ecx, edx) = arch::cpuid_subleaf(0xD, 0);
        (((edx as u64) << 32) | (eax as u64), ecx)
    } else {
        (0, 0)
    };

    let features = FpuCpuidFeatures::from_cpuid(leaf1_ecx, leaf1_edx, xcr0_mask, xsave_max_size);
    let policy = match select_fpu_policy(features) {
        Ok(p) => p,
        Err(e) => runtime::fault_fail(e.as_str()),
    };

    let (target_cr0, target_cr4) = compute_fpu_control_regs(arch::read_cr0(), arch::read_cr4());
    // SAFETY: CPUID verified FPU, FXSR, SSE, and SSE2; `IF = 0` at CPL 0;
    // preserves all paging/long-mode/WP/SMEP/SMAP bits while clearing EM/TS/OSXSAVE.
    unsafe {
        arch::write_cr0(target_cr0);
        arch::write_cr4(target_cr4);
    }

    let live_cr0 = arch::read_cr0();
    let live_cr4 = arch::read_cr4();
    if !verify_fpu_control_regs(live_cr0, live_cr4) {
        runtime::fault_fail("fpu-cr-verify-failed");
    }

    let mut probe = FxSaveArea::zeroed();
    // SAFETY: `CR0`/`CR4` verified above, `DEFAULT_MXCSR = 0x1F80` has zero
    // reserved bits, and `probe` is 16-byte aligned (`align(16)` on `FxSaveArea`).
    unsafe {
        arena_fpu_init_hw(DEFAULT_MXCSR);
        arena_fpu_fxsave(&mut probe as *mut FxSaveArea);
    }

    let hw = FpuHwState {
        policy,
        features,
        mxcsr_mask: effective_mxcsr_mask(probe.mxcsr_mask()),
        cr0: live_cr0,
        cr4: live_cr4,
    };

    // SAFETY: single-CPU `IF = 0` one-time initialization before `FPU_INITIALIZED`
    // transitions to `true`.
    unsafe {
        *FPU_STATE.0.get() = Some(hw);
    }
    FPU_INITIALIZED.store(true, Ordering::Release);
    hw
}

/// Return the initialized hardware FPU/SIMD state snapshot.
#[allow(dead_code)]
pub fn state() -> Option<FpuHwState> {
    if !FPU_INITIALIZED.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: `FPU_STATE` is immutable once `FPU_INITIALIZED` is true.
    unsafe { *FPU_STATE.0.get() }
}

/// Save live hardware x87/SSE2/MXCSR registers into `dst`.
///
/// # Safety
///
/// Must execute with `IF = 0` after [`init`] with `dst` exclusively owned.
#[inline]
pub unsafe fn save(dst: &mut FxSaveArea) {
    debug_assert!(!arch::interrupts_enabled());
    debug_assert!(FPU_INITIALIZED.load(Ordering::Acquire));
    // SAFETY: `FxSaveArea` is 16-byte aligned, 512 bytes, `IF = 0`, FPU initialized.
    unsafe {
        arena_fpu_fxsave(dst as *mut FxSaveArea);
    }
}

/// Restore hardware x87/SSE2/MXCSR registers from `src`.
///
/// # Safety
///
/// Must execute with `IF = 0` after [`init`], and `src` must hold a valid
/// saved or [`FxSaveArea::clean_default`] image.
#[inline]
pub unsafe fn restore(src: &FxSaveArea) {
    debug_assert!(!arch::interrupts_enabled());
    debug_assert!(FPU_INITIALIZED.load(Ordering::Acquire));
    // SAFETY: `FxSaveArea` is 16-byte aligned, 512 bytes, `IF = 0`, FPU initialized.
    unsafe {
        arena_fpu_fxrstor(src as *const FxSaveArea);
    }
}

/// Load the clean architectural default (`FCW = 0x037F`, `MXCSR = 0x1F80`,
/// all `ST0..7` and `XMM0..15` zeroed) into live hardware registers.
///
/// # Safety
///
/// Must execute with `IF = 0` after [`init`].
#[inline]
pub unsafe fn load_clean_default() {
    // SAFETY: `CLEAN_DEFAULT_AREA` is static, 16-byte aligned, and valid.
    unsafe {
        restore(&CLEAN_DEFAULT_AREA);
    }
}
