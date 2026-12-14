//! Physical I/O ports used by the ArenaOS product binary.
//!
//! These are *hardware* addresses, not test instrumentation: the kernel
//! initialises COM1 as its diagnostic channel, and the qualification image
//! deliberately uses QEMU's `isa-debug-exit` device as its test-only
//! termination channel. The normal (`arenaos.img`) image never touches the
//! exit port; see `docs/BOOT-ABI.md` and `arena-kernel/src/variant.rs`.

/// COM1 UART base port (16550-compatible).
pub const COM1: u16 = 0x3f8;

/// QEMU `isa-debug-exit` I/O base (must match the VM specification).
/// The device exits QEMU with status `(value << 1) | 1`.
pub const TEST_EXIT_PORT: u16 = 0xf4;
