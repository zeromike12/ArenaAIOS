//! Kernel architecture glue (ports, CPU control/descriptor registers, halt).
//!
//! Every inline-assembly site for core CPU control lives here so its safety
//! invariants are reviewed in one place.

use crate::cpu::DescriptorTablePointer;

/// Read one I/O port byte.
///
/// # Safety
///
/// `port` must belong to a device the kernel owns (COM1, 8259A PIC, 8254 PIT,
/// test exit).
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    // SAFETY: delegated to the caller.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") port,
            out("al") v,
            options(nomem, nostack, preserves_flags)
        );
    }
    v
}

/// Write one I/O port byte.
///
/// # Safety
///
/// `port` must belong to a device the kernel owns.
#[inline]
pub unsafe fn outb(port: u16, value: u8) {
    // SAFETY: delegated to the caller.
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Perform a short legacy I/O wait delay via POST port `0x80`.
#[inline]
pub fn io_wait() {
    // SAFETY: port 0x80 is the standard no-op POST diagnostic delay port.
    unsafe { outb(arena_abi::ports::IO_WAIT, 0) };
}

/// Disable maskable hardware interrupts (`cli`).
#[inline]
pub fn cli() {
    // SAFETY: clearing RFLAGS.IF at CPL 0 has no memory side effects.
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
}

/// Enable maskable hardware interrupts (`sti`).
///
/// # Safety
///
/// The kernel's GDT, TSS, IDT, exception/IRQ handlers, and interrupt
/// controller must already be fully initialized before unmasking interrupts.
#[inline]
pub unsafe fn sti() {
    // SAFETY: delegated to caller's initialization ordering invariant.
    unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
}

/// Read the CPU interrupt flag (`RFLAGS.IF`, bit 9).
pub fn interrupts_enabled() -> bool {
    let flags: u64;
    // SAFETY: `pushfq/pop` only reads flags.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) flags,
            options(nomem, preserves_flags)
        );
    }
    flags & (1 << 9) != 0
}

/// Read the CPU direction flag (`RFLAGS.DF`, bit 10).
pub fn direction_flag_set() -> bool {
    let flags: u64;
    // SAFETY: `pushfq/pop` only reads flags.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) flags,
            options(nomem, preserves_flags)
        );
    }
    flags & (1 << 10) != 0
}

/// Control register `CR0` bit 3: Task Switched (`TS`).
///
/// Setting `CR0.TS = 1` causes any accidental x87/MMX/SSE/AVX instruction to
/// raise `#NM` (vector 7, Device Not Available) so preemptible kernel code
/// cannot silently rely on unpreserved FPU/SIMD state before P05.
pub const CR0_TS: u64 = 1 << 3;

/// Enable hardware `#NM` trapping on any FPU/SIMD instruction (`CR0.TS = 1`).
#[allow(dead_code)]
pub fn enable_fpu_trap() {
    let cr0 = read_cr0();
    if (cr0 & CR0_TS) == 0 {
        // SAFETY: setting CR0.TS at CPL 0 preserves all paging/protection bits
        // and enforces the P03 prohibition on FPU/SIMD use until P05.
        unsafe { write_cr0(cr0 | CR0_TS) };
    }
}

/// True when `CR0.TS` is set (hardware FPU/SIMD trap active).
#[cfg(feature = "test-exit")]
#[allow(dead_code)]
pub fn fpu_trap_enabled() -> bool {
    (read_cr0() & CR0_TS) != 0
}

/// Read `rsp`.
pub fn read_rsp() -> u64 {
    let v: u64;
    // SAFETY: reading the stack pointer has no side effects.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Read `cr0`.
pub fn read_cr0() -> u64 {
    let v: u64;
    // SAFETY: privileged read with no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Read `cr2` (faulting linear address after `#PF`).
pub fn read_cr2() -> u64 {
    let v: u64;
    // SAFETY: privileged read with no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Read `cr3`.
pub fn read_cr3() -> u64 {
    let v: u64;
    // SAFETY: privileged read with no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Control register `CR4` bit 20: Supervisor Mode Execution Prevention (`SMEP`).
#[allow(dead_code)]
pub const CR4_SMEP: u64 = 1 << 20;

/// Control register `CR4` bit 21: Supervisor Mode Access Prevention (`SMAP`).
#[allow(dead_code)]
pub const CR4_SMAP: u64 = 1 << 21;

/// Architectural MSR address for `IA32_STAR` (`SYSCALL`/`SYSRET` segment bases).
#[allow(dead_code)]
pub const MSR_IA32_STAR: u32 = 0xC000_0081;

/// Architectural MSR address for `IA32_LSTAR` (64-bit `SYSCALL` target `RIP`).
#[allow(dead_code)]
pub const MSR_IA32_LSTAR: u32 = 0xC000_0082;

/// Architectural MSR address for `IA32_CSTAR` (compatibility-mode `SYSCALL` target, unused).
#[allow(dead_code)]
pub const MSR_IA32_CSTAR: u32 = 0xC000_0083;

/// Architectural MSR address for `IA32_FMASK` (`RFLAGS` mask cleared on `SYSCALL`).
#[allow(dead_code)]
pub const MSR_IA32_FMASK: u32 = 0xC000_0084;

/// Architectural MSR address for `IA32_FS_BASE` (64-bit `FS` segment base).
pub const MSR_IA32_FS_BASE: u32 = 0xC000_0100;

/// Architectural MSR address for `IA32_GS_BASE` (active 64-bit `GS` segment base).
pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;

/// Architectural MSR address for `IA32_KERNEL_GS_BASE` (swapped with `IA32_GS_BASE` by `SWAPGS`).
pub const MSR_IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// `IA32_EFER` bit 0: System Call Extensions (`SCE`, enables `SYSCALL`/`SYSRET`).
#[allow(dead_code)]
pub const EFER_SCE: u64 = 1 << 0;

/// Read `cr4`.
pub fn read_cr4() -> u64 {
    let v: u64;
    // SAFETY: privileged read with no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Write `cr4` (for example to enable `CR4.SMEP` or `CR4.SMAP`).
///
/// # Safety
///
/// Caller must preserve required long-mode control bits (`PAE`, etc.) and only
/// enable features verified as supported via `CPUID` at CPL 0.
#[allow(dead_code)]
pub unsafe fn write_cr4(val: u64) {
    // SAFETY: delegated to caller at CPL 0.
    unsafe {
        core::arch::asm!("mov cr4, {}", in(reg) val, options(nostack, preserves_flags));
    }
}

/// Set `RFLAGS.AC = 1` (`stac`) to temporarily permit explicit supervisor
/// accesses to user-mode pages when `CR4.SMAP` is enabled.
///
/// # Safety
///
/// * Must only be invoked on a CPU where `SMAP` support was verified via CPUID
///   (otherwise `stac` raises `#UD`).
/// * Must be paired promptly with [`clac`] on every exit path and never left
///   set across scheduling, general kernel code, or untrusted operations.
#[inline]
#[allow(dead_code)]
pub unsafe fn stac() {
    // SAFETY: delegated to caller; modifies RFLAGS.AC only.
    unsafe { core::arch::asm!("stac", options(nomem, nostack)) };
}

/// Clear `RFLAGS.AC = 0` (`clac`) to re-enable `CR4.SMAP` enforcement.
///
/// # Safety
///
/// Must only be invoked on a CPU where `SMAP` support was verified via CPUID
/// (otherwise `clac` raises `#UD`).
#[inline]
#[allow(dead_code)]
pub unsafe fn clac() {
    // SAFETY: delegated to caller; modifies RFLAGS.AC only.
    unsafe { core::arch::asm!("clac", options(nomem, nostack)) };
}

/// Write `cr0` (for example to enable `CR0.WP`).
///
/// # Safety
///
/// Caller must preserve required long-mode control bits (`PG`, `PE`, `ET`,
/// etc.) and only toggle valid architectural flags at CPL 0.
pub unsafe fn write_cr0(val: u64) {
    // SAFETY: delegated to caller at CPL 0.
    unsafe {
        core::arch::asm!("mov cr0, {}", in(reg) val, options(nostack, preserves_flags));
    }
}

/// Write `cr3` to activate a validated 4-level kernel page-table hierarchy.
///
/// # Safety
///
/// * `pml4_phys` must be the 4 KiB-aligned physical address of a valid,
///   completely mapped PML4 preserving currently executing instructions, active
///   stack, GDT/TSS/IDT/IST1, trap stubs, and required kernel metadata.
/// * Interrupts must be masked (`IF = 0`) during the transition.
pub unsafe fn write_cr3(pml4_phys: u64) {
    // SAFETY: delegated to caller; `mov cr3` acts as a serializing TLB flush
    // for all non-global mappings (P02 sets no Global PTEs).
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
    }
}

/// Invalidate the local CPU TLB entry for virtual address `vaddr` (`invlpg`).
#[inline]
pub fn invlpg(vaddr: u64) {
    // SAFETY: `invlpg` at CPL 0 invalidates only the TLB entry for `vaddr` and
    // never faults even if `vaddr` is unmapped or noncanonical.
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
}

/// Execute `cpuid` for `leaf` and `subleaf` (`eax = leaf`, `ecx = subleaf`),
/// returning `(eax, ebx, ecx, edx)`.
pub fn cpuid_subleaf(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    // SAFETY: `cpuid` is a read-only architectural query instruction; `rbx` is
    // preserved across the instruction because LLVM reserves it.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            ebx_out = out(reg) ebx,
            lateout("edx") edx,
            options(preserves_flags)
        );
    }
    (eax, ebx, ecx, edx)
}

/// Execute `cpuid` for `leaf` (with subleaf `ecx = 0`), returning `(eax, ebx, ecx, edx)`.
pub fn cpuid(leaf: u32) -> (u32, u32, u32, u32) {
    cpuid_subleaf(leaf, 0)
}

/// Read a 64-bit Model-Specific Register (`rdmsr`).
///
/// # Safety
///
/// `msr` must be a valid architectural MSR implemented by the CPU (such as
/// `IA32_EFER = 0xC000_0080`).
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: delegated to caller.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Write a 64-bit Model-Specific Register (`wrmsr`).
///
/// # Safety
///
/// `msr` must be a valid writable architectural MSR and `value` must not set
/// reserved or invalid control bits.
pub unsafe fn wrmsr(msr: u32, value: u64) {
    let lo = value as u32;
    let hi = (value >> 32) as u32;
    // SAFETY: delegated to caller.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags)
        );
    }
}

/// Query CPUID and control registers for architectural paging capabilities.
pub fn inspect_cpu_paging_caps(
) -> Result<crate::paging::CpuPagingCaps, crate::paging::PagingCapError> {
    let (max_ext, _, _, _) = cpuid(0x8000_0000);
    if max_ext < 0x8000_0008 {
        return Err(crate::paging::PagingCapError::UnsupportedPhysWidth);
    }
    let (_, _, _, ext_edx) = cpuid(0x8000_0001);
    let nx_supported = (ext_edx & (1 << 20)) != 0;
    let (addr_sizes, _, _, _) = cpuid(0x8000_0008);
    let phys_bits = (addr_sizes & 0xff) as u8;
    let linear_bits = ((addr_sizes >> 8) & 0xff) as u8;

    let cr0 = read_cr0();
    let cr4 = read_cr4();
    // SAFETY: `IA32_EFER` is architectural on all x86-64 CPUs in long mode.
    let efer = unsafe { rdmsr(crate::paging::MSR_IA32_EFER) };

    Ok(crate::paging::CpuPagingCaps {
        phys_bits,
        linear_bits,
        nx_supported,
        cr0,
        cr4,
        efer,
    })
}

/// Read current code segment selector (`cs`).
#[cfg(feature = "test-exit")]
pub fn read_cs() -> u16 {
    let v: u16;
    // SAFETY: reading segment register has no side effects.
    unsafe {
        core::arch::asm!("mov {:x}, cs", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Read current data segment selector (`ds`).
#[cfg(feature = "test-exit")]
pub fn read_ds() -> u16 {
    let v: u16;
    // SAFETY: reading segment register has no side effects.
    unsafe {
        core::arch::asm!("mov {:x}, ds", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Read current stack segment selector (`ss`).
#[cfg(feature = "test-exit")]
pub fn read_ss() -> u16 {
    let v: u16;
    // SAFETY: reading segment register has no side effects.
    unsafe {
        core::arch::asm!("mov {:x}, ss", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Read current task register selector (`str`).
#[cfg(feature = "test-exit")]
pub fn read_tr() -> u16 {
    let v: u16;
    // SAFETY: `str` reads the task register selector with no side effects.
    unsafe { core::arch::asm!("str {:x}", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// Store the active GDTR (`sgdt`).
#[cfg(feature = "test-exit")]
pub fn sgdt() -> DescriptorTablePointer {
    let mut ptr = DescriptorTablePointer::new(0, 0);
    // SAFETY: `ptr` is a valid writable 10-byte `DescriptorTablePointer` on the stack.
    unsafe {
        core::arch::asm!("sgdt [{}]", in(reg) &mut ptr, options(nostack, preserves_flags));
    }
    ptr
}

/// Store the active IDTR (`sidt`).
#[cfg(feature = "test-exit")]
pub fn sidt() -> DescriptorTablePointer {
    let mut ptr = DescriptorTablePointer::new(0, 0);
    // SAFETY: `ptr` is a valid writable 10-byte `DescriptorTablePointer` on the stack.
    unsafe {
        core::arch::asm!("sidt [{}]", in(reg) &mut ptr, options(nostack, preserves_flags));
    }
    ptr
}

/// Load a kernel-owned GDT (`lgdt`), far-return into `cs`, and reload data
/// segment selectors (`ds`/`es`/`ss` = `ds`, `fs`/`gs` = `0`).
///
/// # Safety
///
/// * `gdtr` must point to a valid, `'static` 64-bit GDT mapped in the active
///   address space.
/// * `cs` must select a present 64-bit CPL 0 code descriptor (`L=1, D=0`).
/// * `ds` must select a present CPL 0 writable data descriptor.
/// * Interrupts must be disabled (`IF = 0`).
pub unsafe fn lgdt_and_reload_segments(gdtr: &DescriptorTablePointer, cs: u16, ds: u16) {
    // SAFETY: explicit disjoint registers (`rdi`, `rsi`, `rdx`, `rax`);
    // RIP-relative target label `2f` is static-PIE compatible; `retfq` pops
    // 64-bit RIP then 64-bit CS cleanly.
    unsafe {
        core::arch::asm!(
            "lgdt [rdi]",
            "push rsi",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ds, dx",
            "mov es, dx",
            "mov ss, dx",
            "xor eax, eax",
            "mov fs, ax",
            "mov gs, ax",
            in("rdi") gdtr,
            in("rsi") cs as u64,
            in("rdx") ds as u64,
            out("rax") _,
        );
    }
}

/// Load the 64-bit Task Register (`ltr`).
///
/// # Safety
///
/// `selector` must refer to a present 64-bit Available TSS descriptor in the
/// currently loaded GDT whose backing `Tss64` remains `'static` and mapped.
pub unsafe fn ltr(selector: u16) {
    // SAFETY: delegated to caller; `ltr` marks the GDT TSS descriptor Busy.
    unsafe {
        core::arch::asm!("ltr ax", in("ax") selector, options(nostack, preserves_flags));
    }
}

/// Load the 256-entry Interrupt Descriptor Table (`lidt`).
///
/// # Safety
///
/// `idtr` must point to a valid `'static` 256-entry IDT whose gates target valid
/// entry stubs using the currently installed kernel `CS` and `TSS` IST stacks.
pub unsafe fn lidt(idtr: &DescriptorTablePointer) {
    // SAFETY: delegated to caller.
    unsafe {
        core::arch::asm!("lidt [{}]", in(reg) idtr, options(readonly, nostack, preserves_flags));
    }
}

/// Halt this CPU until the next enabled interrupt (or permanently if `IF = 0`).
pub fn halt() {
    // SAFETY: `hlt` at CPL 0 suspends execution until the next unmasked IRQ/NMI.
    unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) };
}

/// Atomically unmask interrupts and halt (`sti; hlt`).
///
/// Per Intel SDM Vol. 2B (`STI`), `sti` inhibits maskable interrupts until
/// after the immediately following instruction executes, eliminating the classic
/// lost-wakeup window between checking a runnable queue with `IF = 0` and
/// executing `hlt`.
///
/// # Safety
///
/// Kernel CPU tables, IDT, and interrupt controller must be initialized, and
/// no non-sleepable locks may be held.
pub unsafe fn sti_and_halt() {
    // SAFETY: delegated to caller; `sti` followed immediately by `hlt` is
    // architecturally atomic with respect to maskable IRQ delivery.
    unsafe {
        core::arch::asm!("sti", "hlt", options(nomem, nostack));
    }
}

/// Mask interrupts and halt this CPU permanently. Never returns.
///
/// Used by fail-closed fatal exception/panic paths so an unrecoverable fault
/// never wakes on subsequent timer interrupts or recurses.
pub fn halt_forever() -> ! {
    cli();
    loop {
        halt();
    }
}
