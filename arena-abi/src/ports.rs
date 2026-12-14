//! Physical I/O ports used by the ArenaOS product binary.
//!
//! These are *hardware* addresses, not test instrumentation: the kernel
//! initialises COM1 as its diagnostic channel, configures the legacy 8259A PIC
//! and 8254 PIT timer (ADR-0007), and the qualification image deliberately uses
//! QEMU's `isa-debug-exit` device as its test-only termination channel. The
//! normal (`arenaos.img`) image never touches the exit port; see
//! `docs/BOOT-ABI.md` and `arena-kernel/src/variant.rs`.

/// COM1 UART base port (16550-compatible).
pub const COM1: u16 = 0x3f8;

/// Master 8259A PIC command port.
pub const PIC1_CMD: u16 = 0x20;
/// Master 8259A PIC data / IMR port.
pub const PIC1_DATA: u16 = 0x21;
/// Slave 8259A PIC command port.
pub const PIC2_CMD: u16 = 0xa0;
/// Slave 8259A PIC data / IMR port.
pub const PIC2_DATA: u16 = 0xa1;

/// 8254 PIT channel 0 data port (IRQ 0 timer source).
pub const PIT_CH0_DATA: u16 = 0x40;
/// 8254 PIT mode/command register port.
pub const PIT_CMD: u16 = 0x43;

/// Legacy POST diagnostic port used for brief I/O wait delays between 8259A
/// PIC programming writes.
pub const IO_WAIT: u16 = 0x80;

/// QEMU `isa-debug-exit` I/O base (must match the VM specification).
/// The device exits QEMU with status `(value << 1) | 1`.
pub const TEST_EXIT_PORT: u16 = 0xf4;
