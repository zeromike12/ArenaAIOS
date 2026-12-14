//! Kernel architecture glue (ports, CPU state, halt).
//!
//! Every inline-assembly site in the kernel lives here so its invariants are
//! reviewed in one place.

/// Read one I/O port byte.
///
/// # Safety
///
/// `port` must belong to a device the kernel owns (COM1, ACPI PM, test exit).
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

/// Read the CPU interrupt flag.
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

/// Read `rflags` wholesale.
pub fn read_rflags() -> u64 {
    let flags: u64;
    // SAFETY: as above.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) flags,
            options(nomem, preserves_flags)
        );
    }
    flags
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

/// Halt this CPU until the next interrupt.
pub fn halt() {
    // SAFETY: `hlt` at CPL0; with interrupts disabled this halts permanently,
    // which is exactly the intended "resident kernel" state for P00.
    unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) };
}

/// Terminate the kernel deliberately.
///
/// # Safety
///
/// Terminates for the platform-specific reason given by the caller (`halt`
/// loops are used when no test-exit device is present). Never returns.
pub unsafe fn halt_forever() -> ! {
    loop {
        halt();
    }
}
