//! COM1 serial diagnostics (16550, polled, no interrupts).
//!
//! The loader owns COM1 until it jumps to the kernel; the kernel re-initialises
//! the same port after `ExitBootServices` with the same settings, so both sides
//! can emit evidence without coordination beyond the port address and baud
//! rate (both in `arena_abi::ports`).

use crate::arch;
use arena_abi::ports::COM1;

/// Program COM1 for 115200 8N1 with FIFOs.
pub fn init() {
    // SAFETY: COM1 is a standard 16550 UART on x86-64 PC/Q35 platforms; writes
    // configure only that device and touch no memory. Firmware may already
    // have configured it; reconfiguring is idempotent.
    unsafe {
        // Line control: DLAB on to program the divisor.
        arch::outb(COM1 + 1, 0x00); // disable UART interrupts
        arch::outb(COM1 + 3, 0x80); // DLAB on
        arch::outb(COM1, 0x01); // divisor 1 (offset 0) = 115200 baud
        arch::outb(COM1 + 1, 0x00);
        arch::outb(COM1 + 3, 0x03); // 8N1
        arch::outb(COM1 + 2, 0xC7); // enable + clear FIFOs
        arch::outb(COM1 + 4, 0x0B); // DTR + RTS + OUT2
    }
}

/// Write one byte, translating `\n` to CRLF.
pub fn put_byte(byte: u8) {
    if byte == b'\n' {
        // SAFETY: COM1 write contract as in `put_raw`.
        unsafe { arch::outb(COM1, b'\r') };
    }
    // SAFETY: COM1 is the diagnostic channel owned by the loader.
    unsafe { arch::outb(COM1, byte) };
}

/// Write an ASCII string.
pub fn print(s: &str) {
    for &b in s.as_bytes() {
        put_byte(b);
    }
}

/// Write an unsigned decimal integer.
pub fn print_u64(mut value: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if value == 0 {
        put_byte(b'0');
        return;
    }
    while value > 0 {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    for &b in &buf[i..] {
        put_byte(b);
    }
}

/// Write a `0x`-prefixed lowercase hexadecimal integer.
pub fn print_hex(value: u64) {
    print("0x");
    let mut started = false;
    for shift in (0..16).rev() {
        let digit = ((value >> (shift * 4)) & 0xf) as u8;
        if digit != 0 || started || shift == 0 {
            started = true;
            let c = if digit < 10 {
                b'0' + digit
            } else {
                b'a' + digit - 10
            };
            put_byte(c);
        }
    }
}

/// Write one byte as two lowercase hex digits (no prefix).
pub fn print_hex_byte(value: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    put_byte(HEX[(value >> 4) as usize]);
    put_byte(HEX[(value & 0xf) as usize]);
}

/// Write `key=value` pairs with a numeric value in both decimal and hex.
pub fn print_kv(key: &str, value: u64) {
    print(" ");
    print(key);
    print("=");
    print_u64(value);
}

/// Write a `key=0x...` pair.
pub fn print_kv_hex(key: &str, value: u64) {
    print(" ");
    print(key);
    print("=");
    print_hex(value);
}
