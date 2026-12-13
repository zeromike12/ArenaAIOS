//! Architecture glue: port I/O, interrupt masking, and the kernel jump.
//!
//! All inline assembly lives here so the unsafe invariants are reviewed in one
//! small file. Every function documents its safety contract.

/// Port I/O read of one byte.
///
/// # Safety
///
/// `port` must be an I/O port the caller is entitled to access (serial,
/// ACPI PM, PCI config, test exit). `options(nomem, nostack)` means no memory
/// is touched by the instruction itself.
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: contract delegated to the caller.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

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

/// Read `rsp`.
pub fn read_rsp() -> u64 {
    let value: u64;
    // SAFETY: reading the stack pointer has no side effects.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Jump to the kernel with the documented calling convention.
///
/// Guarantees at the target instruction:
/// * `rdi` = physical address of the validated `BootInfo`;
/// * `rsp` = `stack_top` (16-byte aligned, `BootInfo::kernel.stack_size` bytes
///   owned, present and zeroed by the loader);
/// * every other general-purpose register is zeroed except `rdi`, so the
///   kernel cannot accidentally depend on loader state;
/// * interrupts are disabled (`cli`) and no `ret`-address is required;
/// * `BootInfo::kernel.image_sha256`/`segments` describe exactly what is loaded.
///
/// # Safety
///
/// `entry` must be the validated kernel entry point inside an executable,
/// identity-mapped segment; `handoff` must be the physical address of the
/// filled, validated `BootInfo`; `stack_top` must satisfy the ABI. The caller
/// must have completed `ExitBootServices` successfully: after this call the
/// loader must never touch firmware services again.
pub unsafe fn jump_to_kernel(entry: u64, handoff: u64, stack_top: u64) -> ! {
    // SAFETY: contract delegated to the caller; the asm block performs only
    // register writes, a stack switch and an indirect jump, and it never
    // returns (`options(noreturn)`).
    // The entry address is loaded into `rax` as the *last* step before the
    // jump, from a register the zeroing below cannot touch.
    //
    // This ordering is the whole point. With `in(reg)` the allocator is free
    // to put `entry` in, say, `r8`, and the `xor r8, r8` two lines later then
    // turns the jump target into 0 — a triple fault with no serial output
    // whatsoever, which is indistinguishable from a hung kernel. Pinning the
    // target in `r9` (not cleared here) and loading `rax` only at the end
    // makes the sequence correct by construction rather than by luck.
    unsafe {
        core::arch::asm!(
            "mov rsp, {stack}",
            "mov rdi, {handoff}",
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
            "jmp rax",
            stack = in(reg) stack_top,
            handoff = in(reg) handoff,
            entry = in("r9") entry,
            options(noreturn, nostack)
        );
    }
}
