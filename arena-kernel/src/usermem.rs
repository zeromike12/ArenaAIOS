//! Audited Ring 0 <-> Ring 3 user-memory access layer with `#PF` fixup
//! recovery and hardware `SMEP`/`SMAP` enforcement (ADR-0011).
//!
//! # Security & Safety Contract
//!
//! 1. Raw Rust kernel code NEVER dereferences a Ring 3 pointer directly. All
//!    copies pass through [`copy_from_user`] and [`copy_to_user`].
//! 2. Both entry points validate `[user_addr, user_addr + len)` via
//!    [`arena_abi::syscall::validate_user_range`] (rejecting null-page,
//!    top-guard-page, wraparound, non-canonical, and higher-half kernel
//!    addresses immediately with `ERR_EFAULT`).
//! 3. Actual memory accesses execute in minimal audited `global_asm!` stubs
//!    whose exact faulting instructions (`arena_usermem_copy_from_fault`,
//!    `arena_usermem_copy_to_fault`) map 1:1 to recovery landing pads via
//!    [`lookup_fixup`] (RIP-relative `lea`, zero dynamic relocations).
//! 4. When `CR4.SMAP` is active, only the tight byte loop brackets user memory
//!    accesses with `stac` / `clac`. Normal return, fixup return, trap entry
//!    ([`clac_if_smap`]), and `SYSCALL` entry (`FMASK`) all guarantee
//!    `RFLAGS.AC == 0` outside the copy loop.
//! 5. Zero FPU/SIMD instructions and zero negative `%rsp` red-zone accesses.

use crate::arch;
use crate::runtime;
use arena_abi::syscall::{validate_user_range, ERR_EFAULT};
use core::sync::atomic::{AtomicBool, Ordering};

/// True when `CR4.SMEP` has been verified supported and enabled in hardware.
static SMEP_ENABLED: AtomicBool = AtomicBool::new(false);

/// True when `CR4.SMAP` has been verified supported and enabled in hardware.
static SMAP_ENABLED: AtomicBool = AtomicBool::new(false);

core::arch::global_asm!(
    r#"
    .section .text.usermem, "ax", @progbits

    .balign 16
    .global arena_copy_from_user_asm
    .hidden arena_copy_from_user_asm
    .type arena_copy_from_user_asm, @function
arena_copy_from_user_asm:
    # SysV AMD64 arguments:
    #   rdi = dst (*mut u8, kernel)
    #   rsi = user_src (u64, validated canonical user address)
    #   rdx = len (usize)
    #   rcx = smap_flag (0 or 1)
    # Returns rax = 0 on success, 1 on user page fault.
    test rdx, rdx
    jz 3f
    test rcx, rcx
    jz 1f
    stac
1:
    .global arena_usermem_copy_from_fault
    .hidden arena_usermem_copy_from_fault
arena_usermem_copy_from_fault:
    mov al, byte ptr [rsi]
    mov byte ptr [rdi], al
    inc rsi
    inc rdi
    dec rdx
    jnz 1b
    test rcx, rcx
    jz 3f
    clac
3:
    xor eax, eax
    ret

    .global arena_usermem_copy_from_fixup
    .hidden arena_usermem_copy_from_fixup
arena_usermem_copy_from_fixup:
    test rcx, rcx
    jz 4f
    clac
4:
    mov eax, 1
    ret
    .size arena_copy_from_user_asm, . - arena_copy_from_user_asm

    .balign 16
    .global arena_copy_to_user_asm
    .hidden arena_copy_to_user_asm
    .type arena_copy_to_user_asm, @function
arena_copy_to_user_asm:
    # SysV AMD64 arguments:
    #   rdi = user_dst (u64, validated canonical user address)
    #   rsi = src (*const u8, kernel)
    #   rdx = len (usize)
    #   rcx = smap_flag (0 or 1)
    # Returns rax = 0 on success, 1 on user page fault.
    test rdx, rdx
    jz 3f
    test rcx, rcx
    jz 1f
    stac
1:
    mov al, byte ptr [rsi]
    .global arena_usermem_copy_to_fault
    .hidden arena_usermem_copy_to_fault
arena_usermem_copy_to_fault:
    mov byte ptr [rdi], al
    inc rsi
    inc rdi
    dec rdx
    jnz 1b
    test rcx, rcx
    jz 3f
    clac
3:
    xor eax, eax
    ret

    .global arena_usermem_copy_to_fixup
    .hidden arena_usermem_copy_to_fixup
arena_usermem_copy_to_fixup:
    test rcx, rcx
    jz 4f
    clac
4:
    mov eax, 1
    ret
    .size arena_copy_to_user_asm, . - arena_copy_to_user_asm
    "#
);

extern "C" {
    /// Copy `len` bytes from validated user address `user_src` into kernel
    /// buffer `dst`. Returns `0` on success or `1` if `#PF` fixup triggered.
    ///
    /// # Safety
    ///
    /// * `dst` must be valid for writes of `len` bytes in kernel memory.
    /// * `user_src..user_src+len` must have been validated as canonical user
    ///   memory via [`validate_user_range`].
    /// * `smap` must be `1` only if `SMAP` was verified supported via CPUID.
    fn arena_copy_from_user_asm(dst: *mut u8, user_src: u64, len: usize, smap: u64) -> u64;

    /// Copy `len` bytes from kernel buffer `src` into validated user address
    /// `user_dst`. Returns `0` on success or `1` if `#PF` fixup triggered.
    ///
    /// # Safety
    ///
    /// * `src` must be valid for reads of `len` bytes in kernel memory.
    /// * `user_dst..user_dst+len` must have been validated as canonical user
    ///   memory via [`validate_user_range`].
    /// * `smap` must be `1` only if `SMAP` was verified supported via CPUID.
    fn arena_copy_to_user_asm(user_dst: u64, src: *const u8, len: usize, smap: u64) -> u64;
}

/// Detect and enable hardware `CR4.SMEP` and `CR4.SMAP` if advertised by
/// `CPUID.(EAX=7, ECX=0):EBX`, returning `(smep_enabled, smap_enabled)`.
///
/// Must be called during initialization with `IF = 0`.
pub fn init_smap_smep() -> (bool, bool) {
    let (max_basic, _, _, _) = arch::cpuid_subleaf(0, 0);
    if max_basic < 7 {
        SMEP_ENABLED.store(false, Ordering::Release);
        SMAP_ENABLED.store(false, Ordering::Release);
        return (false, false);
    }

    let (_, ebx, _, _) = arch::cpuid_subleaf(7, 0);
    let has_smep = (ebx & (1 << 7)) != 0;
    let has_smap = (ebx & (1 << 20)) != 0;

    if has_smep {
        let cr4 = arch::read_cr4();
        // SAFETY: `CPUID.(7,0):EBX[7]` confirmed SMEP support at CPL 0.
        unsafe { arch::write_cr4(cr4 | arch::CR4_SMEP) };
        if (arch::read_cr4() & arch::CR4_SMEP) == 0 {
            runtime::fault_fail("cr4-smep-enable-failed");
        }
        SMEP_ENABLED.store(true, Ordering::Release);
    } else {
        SMEP_ENABLED.store(false, Ordering::Release);
    }

    if has_smap {
        let cr4 = arch::read_cr4();
        // SAFETY: `CPUID.(7,0):EBX[20]` confirmed SMAP support at CPL 0; `clac`
        // ensures `RFLAGS.AC = 0` immediately so SMAP enforcement is active.
        unsafe {
            arch::write_cr4(cr4 | arch::CR4_SMAP);
            arch::clac();
        }
        if (arch::read_cr4() & arch::CR4_SMAP) == 0 {
            runtime::fault_fail("cr4-smap-enable-failed");
        }
        SMAP_ENABLED.store(true, Ordering::Release);
    } else {
        SMAP_ENABLED.store(false, Ordering::Release);
    }

    (smep_enabled(), smap_enabled())
}

/// True when `CR4.SMEP` is enabled in hardware.
pub fn smep_enabled() -> bool {
    SMEP_ENABLED.load(Ordering::Acquire)
}

/// True when `CR4.SMAP` is enabled in hardware.
pub fn smap_enabled() -> bool {
    SMAP_ENABLED.load(Ordering::Acquire)
}

/// Execute `clac` when `CR4.SMAP` is enabled so trap/exception/IRQ handlers
/// always execute with `RFLAGS.AC = 0`.
#[inline]
pub fn clac_if_smap() {
    if smap_enabled() {
        // SAFETY: `SMAP_ENABLED` is set only after CPUID + `CR4.SMAP` verification.
        unsafe { arch::clac() };
    }
}

/// Look up the recovery landing pad for a Ring 0 `#PF` occurring at `fault_rip`
/// inside an audited `usermem` copy instruction.
///
/// Uses RIP-relative `lea` so zero dynamic relocations are emitted in static PIE.
pub fn lookup_fixup(fault_rip: u64) -> Option<u64> {
    let from_fault: u64;
    let from_fixup: u64;
    let to_fault: u64;
    let to_fixup: u64;
    // SAFETY: all four symbols are hidden static labels in `.text.usermem`.
    unsafe {
        core::arch::asm!(
            "lea {ff}, [rip + arena_usermem_copy_from_fault]",
            "lea {fx}, [rip + arena_usermem_copy_from_fixup]",
            "lea {tf}, [rip + arena_usermem_copy_to_fault]",
            "lea {tx}, [rip + arena_usermem_copy_to_fixup]",
            ff = out(reg) from_fault,
            fx = out(reg) from_fixup,
            tf = out(reg) to_fault,
            tx = out(reg) to_fixup,
            options(nomem, nostack, preserves_flags)
        );
    }
    if fault_rip == from_fault {
        Some(from_fixup)
    } else if fault_rip == to_fault {
        Some(to_fixup)
    } else {
        None
    }
}

/// Safely copy `dst.len()` bytes from Ring 3 user virtual address `user_src`
/// into kernel slice `dst`.
///
/// Zeroes `dst` and returns `Err(ERR_EFAULT)` on range rejection or user `#PF`.
pub fn copy_from_user(dst: &mut [u8], user_src: u64) -> Result<(), i64> {
    if !validate_user_range(user_src, dst.len()) {
        dst.fill(0);
        return Err(ERR_EFAULT);
    }
    if dst.is_empty() {
        return Ok(());
    }
    let smap = u64::from(smap_enabled());
    // SAFETY: `dst` is valid for writes of `dst.len()` bytes; `user_src` range
    // was validated above; any `#PF` on `user_src` recovers via `lookup_fixup`.
    let status = unsafe { arena_copy_from_user_asm(dst.as_mut_ptr(), user_src, dst.len(), smap) };
    if status != 0 {
        dst.fill(0);
        return Err(ERR_EFAULT);
    }
    Ok(())
}

/// Safely copy `src.len()` bytes from kernel slice `src` into Ring 3 user
/// virtual address `user_dst`.
///
/// Returns `Err(ERR_EFAULT)` on range rejection or user `#PF` (including writes
/// to unmapped or read-only user pages).
#[allow(dead_code)]
pub fn copy_to_user(user_dst: u64, src: &[u8]) -> Result<(), i64> {
    if !validate_user_range(user_dst, src.len()) {
        return Err(ERR_EFAULT);
    }
    if src.is_empty() {
        return Ok(());
    }
    let smap = u64::from(smap_enabled());
    // SAFETY: `src` is valid for reads of `src.len()` bytes; `user_dst` range
    // was validated above; any `#PF` on `user_dst` recovers via `lookup_fixup`.
    let status = unsafe { arena_copy_to_user_asm(user_dst, src.as_ptr(), src.len(), smap) };
    if status != 0 {
        return Err(ERR_EFAULT);
    }
    Ok(())
}
