//! COM1 kernel diagnostics: polled 16550, no interrupts.
//!
//! The loader configured the same UART; the kernel re-initialises it because
//! firmware and boot services may have changed it, and because after
//! `ExitBootServices` the kernel must own every device it touches.
//!
//! Transmission is polled on LSR bit 5 (transmit holding register empty) with
//! a bounded spin. A wedged or absent UART must never hang the kernel: after
//! `TX_TIMEOUT_SPINS` the byte is dropped and the kernel continues (evidence
//! loss is visible as missing markers, never as a false pass).

use crate::arch;
use arena_abi::ports::COM1;

/// Line status register offset.
const LSR: u16 = 5;
/// Transmitter-empty bit.
const LSR_THRE: u8 = 0x20;
/// Bounded wait so an absent UART cannot hang the kernel.
const TX_TIMEOUT_SPINS: u32 = 100_000;

/// Program COM1 for 115200 8N1.
pub fn init() {
    // SAFETY: COM1 is the kernel's diagnostic device; writes configure only
    // that device and touch no memory.
    unsafe {
        arch::outb(COM1 + 1, 0x00);
        arch::outb(COM1 + 3, 0x80);
        arch::outb(COM1 + 0, 0x01);
        arch::outb(COM1 + 1, 0x00);
        arch::outb(COM1 + 3, 0x03);
        arch::outb(COM1 + 2, 0xC7);
        arch::outb(COM1 + 4, 0x0B);
    }
}

fn wait_tx() {
    for _ in 0..TX_TIMEOUT_SPINS {
        // SAFETY: COM1 line status register read.
        if unsafe { arch::inb(COM1 + LSR) } & LSR_THRE != 0 {
            return;
        }
    }
}

/// Write one byte, translating `\n` to CRLF.
pub fn put_byte(b: u8) {
    if b == b'\n' {
        wait_tx();
        // SAFETY: COM1 data register write.
        unsafe { arch::outb(COM1, b'\r') };
    }
    wait_tx();
    // SAFETY: COM1 data register write.
    unsafe { arch::outb(COM1, b) };
}

/// Write an ASCII string.
pub fn print(s: &str) {
    for &b in s.as_bytes() {
        put_byte(b);
    }
}

/// Write an unsigned decimal integer.
pub fn print_u64(mut v: u64) {
    if v == 0 {
        put_byte(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    for &b in &buf[i..] {
        put_byte(b);
    }
}

/// Write `0x` + lowercase hex.
pub fn print_hex(v: u64) {
    print("0x");
    let mut started = false;
    for shift in (0..16).rev() {
        let d = ((v >> (shift * 4)) & 0xf) as u8;
        if d != 0 || started || shift == 0 {
            started = true;
            put_byte(if d < 10 { b'0' + d } else { b'a' + d - 10 });
        }
    }
}

/// Write one byte as two hex digits.
pub fn print_hex_byte(v: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    put_byte(HEX[(v >> 4) as usize]);
    put_byte(HEX[(v & 0xf) as usize]);
}

/// Write a 32-byte digest.
pub fn print_digest(d: &[u8; 32]) {
    for b in d {
        print_hex_byte(*b);
    }
}

/// Write `a`, `b`, `c` with no separators, then a newline.
///
/// Whole-line writes (rather than separate `print` calls for the marker and its
/// separator) keep `marker + " " + ...` **contiguous in `.rodata`**, so the
/// shipped binary contains exactly the evidence strings the purity gate audits.
/// See the note in `guest::Suite::begin`.
pub fn line3(a: &str, b: &str, c: &str) {
    print(a);
    print(b);
    print(c);
    print("\n");
}

/// Write five strings then a newline (see [`line3`]).
pub fn line5(a: &str, b: &str, c: &str, d: &str, e: &str) {
    print(a);
    print(b);
    print(c);
    print(d);
    print(e);
    print("\n");
}

/// ` key=<decimal>`.
pub fn kv(key: &str, v: u64) {
    print(" ");
    print(key);
    print("=");
    print_u64(v);
}

/// ` key=0x<hex>`.
pub fn kv_hex(key: &str, v: u64) {
    print(" ");
    print(key);
    print("=");
    print_hex(v);
}
