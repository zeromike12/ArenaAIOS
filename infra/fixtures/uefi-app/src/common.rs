// P00-E INFRASTRUCTURE FIXTURE shared helpers — NOT the ArenaOS kernel.
//
// Self-contained: no external crates. Drives the emulated 16550 UART (COM1)
// for serial evidence and the QEMU `isa-debug-exit` device for a
// machine-verifiable exit status. Valid only under QEMU with the workflow's
// device configuration (`-device isa-debug-exit,iobase=0xf4,iosize=0x04`).
#![allow(dead_code)]

/// COM1 base port.
pub const SERIAL_COM1: u16 = 0x3f8;
/// QEMU isa-debug-exit iobase (must match run-case.sh).
pub const DEBUG_EXIT_PORT: u16 = 0xf4;
/// isa-debug-exit makes QEMU exit with status `(value << 1) | 1`.
pub const EXIT_SUCCESS_VALUE: u8 = 0x10; // -> QEMU exit code 33
pub const EXIT_FAILURE_VALUE: u8 = 0x11; // -> QEMU exit code 35
pub const EXIT_PANIC_VALUE: u8 = 0x1F; // -> QEMU exit code 63

/// Write one byte to an I/O port.
///
/// # Safety
/// Emits a raw `out` instruction. Safe only when `port` is a device owned by
/// the fixture under QEMU (COM1 or isa-debug-exit); no memory is referenced
/// (`options(nomem, nostack)`). Never call with arbitrary ports on real
/// hardware. The fixture runs exclusively inside the qualification VM.
#[inline(always)]
pub unsafe fn outb(port: u16, value: u8) {
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Program COM1 for 115200 8N1 with FIFOs enabled (QEMU accepts writes
/// unconditionally; this mirrors a normal UART bring-up).
pub fn serial_init() {
    unsafe {
        outb(SERIAL_COM1 + 1, 0x00); // disable UART interrupts
        outb(SERIAL_COM1 + 3, 0x80); // DLAB on
        outb(SERIAL_COM1 + 0, 0x01); // divisor 1 -> 115200 baud
        outb(SERIAL_COM1 + 1, 0x00);
        outb(SERIAL_COM1 + 3, 0x03); // 8 data bits, no parity, 1 stop bit
        outb(SERIAL_COM1 + 2, 0xC7); // enable + clear FIFOs
        outb(SERIAL_COM1 + 4, 0x0B); // DTR + RTS + OUT2
    }
}

/// Write a string to COM1, translating `\n` to CRLF.
pub fn serial_print(text: &str) {
    for &byte in text.as_bytes() {
        if byte == b'\n' {
            unsafe { outb(SERIAL_COM1, b'\r') };
        }
        unsafe { outb(SERIAL_COM1, byte) };
    }
}

/// Signal QEMU via isa-debug-exit. Diverges: QEMU exits before any return.
pub fn debug_exit(value: u8) -> ! {
    unsafe { outb(DEBUG_EXIT_PORT, value) };
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    serial_print("P00E-FIXTURE-PANIC\n");
    debug_exit(EXIT_PANIC_VALUE)
}
