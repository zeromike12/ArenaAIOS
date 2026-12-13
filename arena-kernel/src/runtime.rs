//! Kernel boot behaviours.
//!
//! Three paths exist, all reachable only through [`crate::kernel_main`] after
//! the handoff has been validated:
//!
//! * [`normal_boot`] — the product image. Establishes the resident kernel,
//!   prints its state, and idles. **It never uses the test-only exit.**
//! * [`qualification_boot`] — built for the `qualify` behaviour only. Runs the
//!   guest suite (production code paths plus assertions), then exits through
//!   `isa-debug-exit` so QEMU status and the serial log jointly form evidence.
//! * [`hang_boot`] — built for the `hang` behaviour only. Prints a begin
//!   marker, then idles. The runner must classify a timeout; producing no
//!   ending is the test.
//!
//! [`fault_fail`] is the shared failure sink for a rejected handoff: it exits
//! through the test-only port in qualification builds and halts otherwise.

use crate::arch;
use crate::serial;
use arena_abi::handoff::BootInfo;
use arena_abi::marker;

/// Normal product boot: stay resident. Never returns.
pub fn normal_boot(info: &BootInfo) -> ! {
    serial::print(marker::KERNEL_IDLE);
    serial::kv(" variant", info.boot_variant as u64);
    serial::kv(" fb", info.framebuffer_present as u64);
    serial::kv(" acpi", info.acpi_rsdp_present as u64);
    serial::kv_hex(" image_base", info.kernel.load_address);
    serial::kv_hex(" image_size", info.kernel.image_size);
    serial::print(" state=resident\n");
    // P00 has no scheduler, no timer and no interrupts: the kernel parks the
    // CPU. P01 replaces this with the trap/idle loop.
    loop {
        arch::halt();
    }
}

/// Deliberate-silence boot for timeout qualification.
#[cfg(feature = "test-exit")]
pub fn hang_boot(info: &BootInfo) -> ! {
    serial::print(marker::KERNEL_HANG);
    serial::kv(" variant", info.boot_variant as u64);
    serial::print(" action=idle-forever\n");
    // The hang behaviour is a test-only image; if a build ever supported it
    // without the test-exit feature it would still idle (safe), but the
    // qualification image is expected to be killed by the outer timeout.
    loop {
        arch::halt();
    }
}

/// Qualification boot: run the guest suite, then exit through the test port.
#[cfg(feature = "test-exit")]
pub fn qualification_boot(info: &BootInfo) -> ! {
    let mut suite = crate::guest::Suite::new();
    crate::guest::run_all(&mut suite, info);
    let (passed, failed) = suite.totals();
    let total = passed + failed;
    if failed == 0 && passed > 0 {
        serial::print(marker::KERNEL_TESTPASS);
        serial::kv(" passed", passed as u64);
        serial::kv(" failed", 0);
        serial::kv(" total", total as u64);
        serial::print(" variant=qualify\n");
        test_exit(marker::EXIT_TEST_PASS_VALUE);
    }
    serial::print(marker::KERNEL_TESTFAIL);
    serial::kv(" passed", passed as u64);
    serial::kv(" failed", failed as u64);
    serial::kv(" total", total as u64);
    serial::print(" variant=qualify\n");
    test_exit(marker::EXIT_TEST_FAIL_VALUE);
}

/// Shared fatal path for a rejected or impossible handoff.
pub fn fault_fail(reason: &str) -> ! {
    serial::print(marker::KERNEL_PANIC);
    serial::print(" source=handoff-reject reason=");
    serial::print(reason);
    fatal_action()
}

/// Fatal path for a taken `panic!` or a panicking condition.
///
/// Emits exactly one panic record so a genuine panic is unambiguous in the
/// evidence, then terminates like every other fatal path (test-exit in
/// qualification builds, halt in the product image).
pub fn panic_boot(reason: &str, location: Option<&core::panic::Location<'_>>) -> ! {
    serial::print(marker::KERNEL_PANIC);
    serial::print(" source=kernel reason=");
    serial::print(reason);
    if let Some(loc) = location {
        serial::print(" file=");
        serial::print(loc.file());
        serial::kv_hex(" line", loc.line() as u64);
    }
    fatal_action()
}

/// The single place that decides how a fatal path ends.
///
/// Product builds halt (there is no test device, and none may be used); test
/// builds report through the test-only exit so the runner gets a status. The
/// split lives here so every fatal path behaves identically.
fn fatal_action() -> ! {
    #[cfg(feature = "test-exit")]
    {
        serial::print(" action=test-exit\n");
        test_exit(marker::EXIT_PANIC_VALUE);
    }
    #[cfg(not(feature = "test-exit"))]
    {
        serial::print(" action=halt\n");
        // SAFETY: terminal action; interrupts are disabled so `hlt` is
        // permanent. The product image must not use any test device.
        unsafe { arch::halt_forever() }
    }
}

/// Fatal path for runtime inconsistencies (never for handoff rejection).
pub fn panic_path(reason: &str) -> ! {
    serial::print(marker::KERNEL_PANIC);
    serial::print(" source=runtime reason=");
    serial::print(reason);
    fatal_action()
}

/// Test-only termination through QEMU `isa-debug-exit`.
///
/// # Safety
///
/// Compiled only with the `test-exit` feature (qualification and fault images).
/// The product image contains no reference to the exit port.
#[cfg(feature = "test-exit")]
pub fn test_exit(value: u8) -> ! {
    // A field-name separator keeps the marker literal intact in the artifact;
    // see the note in `guest::Suite::begin`.
    serial::print(marker::TEST_EXIT);
    serial::print(" channel=isa-debug-exit value=");
    serial::print_u64(value as u64);
    serial::print("\n");
    // SAFETY: port 0xf4 is the isa-debug-exit device in the fixed VM spec; the
    // VM exits before the following instructions run.
    unsafe { arch::outb(arena_abi::ports::TEST_EXIT_PORT, value) };
    loop {
        arch::halt();
    }
}

// There is deliberately **no** `test_exit` shim for the product build: the
// symbol must not exist at all in `arenaos.img` (`xtask::purity` asserts it).
// Fatal paths in the product image halt instead.
