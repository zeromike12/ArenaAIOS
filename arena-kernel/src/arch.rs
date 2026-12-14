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
#[cfg(feature = "test-exit")]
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

/// Read `cr4`.
pub fn read_cr4() -> u64 {
    let v: u64;
    // SAFETY: privileged read with no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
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
