//! Architecture glue: port I/O, interrupt masking, and the kernel jump.
//!
//! All inline assembly lives here so the unsafe invariants are reviewed in one
//! small file. Every function documents its safety contract.

/// Port I/O write of one byte.
///
/// # Safety
///
/// `port` must be an I/O port the caller is entitled to access.
#[inline]
pub unsafe fn outb(port: u16, value: u8) {
    // SAFETY: contract delegated to the caller.
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Disable maskable interrupts on this CPU (`cli`).
///
/// # Safety
///
/// Caller owns interrupt-state management for the current CPU. The loader
/// calls this exactly once, immediately before transferring to the kernel.
#[inline]
pub unsafe fn disable_interrupts() {
    // SAFETY: contract delegated to the caller.
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack, preserves_flags));
    }
}

/// Halt the CPU until the next interrupt.
#[inline]
pub fn halt() {
    // SAFETY: `hlt` is unprivileged-safe at CPL0 and only stops this CPU.
    unsafe {
        core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
    }
}

/// CPU vendor string (12 bytes) from CPUID leaf 0.
///
/// LLVM reserves `ebx` (it holds the GOT base in position-independent code), so
/// `ebx` cannot be an operand. The canonical workaround: stash `rbx` in a
/// scratch register, run `cpuid`, then `xchg` the result into the Rust variable
/// and the original value back into `rbx`. The block therefore leaves `rbx`
/// exactly as it found it. Vendor layout is `EBX, EDX, ECX`.
pub fn cpu_vendor() -> [u8; 12] {
    let (ebx, edx, ecx): (u32, u32, u32);
    // SAFETY: CPUID leaf 0 exists on every x86-64 CPU. Only the declared
    // outputs and `ebx` (restored by the `xchg`) are modified.
    unsafe {
        core::arch::asm!(
            "mov {saved:r}, rbx",
            "cpuid",
            "xchg {saved:r}, rbx",
            saved = out(reg) ebx,
            inout("eax") 0u32 => _,
            out("ecx") ecx,
            out("edx") edx,
            options(nomem, nostack),
        );
    }
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&ebx.to_le_bytes());
    out[4..8].copy_from_slice(&edx.to_le_bytes());
    out[8..12].copy_from_slice(&ecx.to_le_bytes());
    out
}

/// Read `cr3` so the kernel's serial evidence can record the active page table.
pub fn read_cr3() -> u64 {
    let value: u64;
    // SAFETY: `mov` from cr3 is a privileged read available at CPL0; it has no
    // side effects on memory or control flow.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Read `cr4` to verify 4-level paging (`CR4.LA57 == 0`) before loading the
/// 4-level bootstrap page tables.
pub fn read_cr4() -> u64 {
    let value: u64;
    // SAFETY: `mov` from cr4 is a privileged read available at CPL0; it has no
    // side effects on memory or control flow.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Read `rsp`.
pub fn read_rsp() -> u64 {
    let value: u64;
    // SAFETY: reading the stack pointer has no side effects.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Load the bootstrap 4-level page-table root (`boot_cr3`) and jump to the
/// higher-half kernel with the Boot ABI v2 calling convention.
///
/// Guarantees at the target instruction:
/// * `cr3` = `boot_cr3` (4-level PML4 preserving OVMF lower-half identity
///   mappings in `PML4[0..256]` and mapping the kernel image + boot stack in
///   `PML4[511]`);
/// * `rdi` = physical address of the validated `BootInfo`;
/// * `rsp` = `stack_top` (`KERNEL_BOOT_STACK_VIRT_TOP`, 16-byte aligned,
///   `BootInfo::kernel.stack_size` bytes owned, mapped and zeroed);
/// * every other general-purpose register is zeroed except `rdi` (and `rax`,
///   which holds `entry` for the indirect jump), so the kernel cannot
///   accidentally depend on loader state;
/// * interrupts are disabled (`cli`) and no `ret`-address is required.
///
/// # Safety
///
/// `boot_cr3` must be a valid 4 KiB-aligned 4-level PML4 physical address that
/// identity-maps the currently executing loader code (so the instructions after
/// `mov cr3, rax` keep fetching cleanly) AND maps `entry` (executable) and
/// `[stack_top - stack_size, stack_top)` (writable) in the higher half;
/// `CR4.LA57` must be 0; `handoff` must be the physical address of the filled,
/// validated `BootInfo`; `ExitBootServices` must have already succeeded.
pub unsafe fn jump_to_kernel(boot_cr3: u64, entry: u64, handoff: u64, stack_top: u64) -> ! {
    // Registers are pinned because every instruction below clears a set of
    // them: with `in(reg)` the allocator may put an input in a register that
    // is cleared before it is read.
    //
    // * `rax` carries `boot_cr3` and is loaded into `cr3` first;
    // * `rsi` carries `stack_top` and is loaded into `rsp` immediately after
    //   `cr3` activates the higher-half boot stack mapping;
    // * `rdi` already holds `handoff` in the SysV argument position;
    // * `r9` carries `entry`, is moved to `rax` right before `jmp rax`, and is
    //   then zeroed.
    unsafe {
        core::arch::asm!(
            "cli",
            "mov cr3, rax",
            "mov rsp, rsi",
            "xor ebx, ebx",
            "xor ecx, ecx",
            "xor edx, edx",
            "xor esi, esi",
            "xor ebp, ebp",
            "xor r8, r8",
            "xor r10, r10",
            "xor r11, r11",
            "xor r12, r12",
            "xor r13, r13",
            "xor r14, r14",
            "xor r15, r15",
            "mov rax, r9",
            "xor r9, r9",
            "jmp rax",
            in("rax") boot_cr3,
            in("rsi") stack_top,
            in("rdi") handoff,
            in("r9") entry,
            options(noreturn, nostack)
        );
    }
}
