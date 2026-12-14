//! Kernel boot behaviours.
//!
//! All paths are reachable only through [`crate::kernel_main`] after the boot
//! handoff has been validated:
//!
//! * [`normal_boot`] — the product image. Installs kernel-owned GDT/TSS/IDT,
//!   remapped 8259A PIC, and 8254 PIT timer, enables interrupts (`IF = 1`),
//!   waits for real hardware timer ticks, emits `ARENAOS-KERNEL-IDLE`, and
//!   remains resident in an interrupt-driven idle loop. **It never uses the
//!   test-only exit.**
//! * [`qualification_boot`] — built for `qualify` only. Runs P00 pristine-image
//!   assertions, installs CPU tables/interrupts via [`init_cpu_and_interrupts`],
//!   runs P01 CPU/exception/timer assertions, then exits via `isa-debug-exit`.
//! * [`hang_boot`] — built for `hang` only. Keeps `IF = 0` and idles silently
//!   so the runner detects a timeout.
//! * [`fatal_exception_boot`] / [`double_fault_boot`] — test-only negative
//!   probes proving fail-closed fatal exception containment and genuine
//!   hardware `#DF` IST1 stack switching.

use crate::arch;
use crate::cpu_tables;
use crate::mm;
use crate::serial;
use crate::timer;
use crate::traps;
use arena_abi::handoff::BootInfo;
use arena_abi::marker;

/// Initial ticks awaited via `hlt` before announcing `ARENAOS-KERNEL-IDLE`
/// (~50 ms at 100 Hz), proving hardware timer interrupts actively wake the CPU.
const NORMAL_INITIAL_TICKS: u64 = 5;

/// Tick delta from `ARENAOS-KERNEL-IDLE` to the first heartbeat (~200 ms at
/// 100 Hz), followed by periodic heartbeats every [`NORMAL_HEARTBEAT_PERIOD`].
const NORMAL_FIRST_HEARTBEAT_DELTA: u64 = 20;
const NORMAL_HEARTBEAT_PERIOD: u64 = 100;

/// Production initialization of kernel-owned GDT, TSS (with IST1), 256-entry
/// IDT, remapped 8259A PIC, and 8254 PIT Channel 0 timer.
///
/// Interrupts remain masked (`IF = 0`) throughout and upon return; callers
/// unmask interrupts (`sti`) only when ready to enter interrupt-driven work.
pub fn init_cpu_and_interrupts() {
    arch::cli();
    cpu_tables::init_gdt_and_tss();
    traps::init_idt();
    timer::init_pic_and_pit();
}

/// Normal product boot: install CPU tables, timer, kernel-owned physical and
/// virtual memory (safe `CR3` switch + bounded kernel heap), enable interrupts,
/// and remain resident in an interrupt-driven idle loop. Never returns.
pub fn normal_boot(info: &BootInfo) -> ! {
    init_cpu_and_interrupts();
    let mem = mm::init_memory(info);
    if mm::heap_verify_integrity().is_err() {
        fault_fail("heap-integrity-failed");
    }

    // SAFETY: kernel-owned GDT, TSS/IST1, 256-entry IDT, remapped 8259A PIC
    // (IRQ 0 only unmasked), 8254 PIT Channel 0, and kernel-owned page tables
    // (`CR3`) are all initialized and validated above.
    unsafe { arch::sti() };

    // Wait for real hardware timer interrupts to wake `hlt` before declaring
    // interrupt-driven idle readiness.
    while timer::ticks() < NORMAL_INITIAL_TICKS {
        arch::halt();
    }
    let idle_ticks = timer::ticks();

    serial::print(marker::KERNEL_IDLE);
    serial::kv("variant", info.boot_variant as u64);
    serial::kv("fb", info.framebuffer_present as u64);
    serial::kv("acpi", info.acpi_rsdp_present as u64);
    serial::kv_hex("image_base", info.kernel.load_address);
    serial::kv_hex("image_size", info.kernel.image_size);
    serial::kv_hex("cr3", mem.new_cr3);
    serial::kv("heap_bytes", mem.heap_size);
    serial::kv("if", arch::interrupts_enabled() as u64);
    serial::kv("ticks", idle_ticks);
    serial::print(" controller=pic8259 timer=pit8254 state=interrupt-idle\n");

    let mut next_heartbeat = idle_ticks.saturating_add(NORMAL_FIRST_HEARTBEAT_DELTA);
    loop {
        arch::halt();
        let now = timer::ticks();
        if now >= next_heartbeat {
            serial::print(marker::KERNEL_HEARTBEAT);
            serial::kv("ticks", now);
            serial::kv("if", arch::interrupts_enabled() as u64);
            serial::print("\n");
            next_heartbeat = now.saturating_add(NORMAL_HEARTBEAT_PERIOD);
        }
    }
}

/// Deliberate-silence boot for timeout qualification.
#[cfg(feature = "test-exit")]
pub fn hang_boot(info: &BootInfo) -> ! {
    arch::cli();
    serial::print(marker::KERNEL_HANG);
    serial::kv(" variant", info.boot_variant as u64);
    serial::print(" action=idle-forever\n");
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

/// Negative qualification boot: install production CPU tables and kernel-owned
/// memory, then execute an unrecoverable `#UD` with no recovery hook to prove
/// fatal exception containment.
#[cfg(feature = "test-exit")]
pub fn fatal_exception_boot(info: &BootInfo) -> ! {
    init_cpu_and_interrupts();
    let _ = mm::init_memory(info);
    crate::test_probes::trigger_fatal_invalid_opcode()
}

/// Negative qualification boot: install production CPU tables (including TSS
/// IST1) and kernel-owned memory, then corrupt `RSP` to a non-canonical
/// address and execute `push rax` to trigger a genuine hardware `#SS` -> `#DF`
/// escalation onto IST1.
#[cfg(feature = "test-exit")]
pub fn double_fault_boot(info: &BootInfo) -> ! {
    init_cpu_and_interrupts();
    let _ = mm::init_memory(info);
    crate::test_probes::trigger_hardware_double_fault()
}

/// Negative qualification boot: install production CPU tables and kernel-owned
/// memory (with unmapped stack guard page), then write directly to the guard
/// page with NO recovery hook armed to prove fatal `#PF` containment.
#[cfg(feature = "test-exit")]
pub fn guard_page_boot(info: &BootInfo) -> ! {
    init_cpu_and_interrupts();
    let mem = mm::init_memory(info);
    crate::test_probes::trigger_fatal_guard_page(mem.stack_guard_addr)
}

/// Shared fatal path for a rejected or impossible handoff.
pub fn fault_fail(reason: &str) -> ! {
    arch::cli();
    serial::print(marker::KERNEL_PANIC);
    serial::print(" source=handoff-reject reason=");
    serial::print(reason);
    fatal_action()
}

/// Shared fatal path for an unexpected or unrecoverable CPU exception.
pub fn exception_fatal(vector: u8, name: &str) -> ! {
    arch::cli();
    serial::print(marker::KERNEL_PANIC);
    serial::print(" source=exception");
    serial::kv("vector", vector as u64);
    serial::print(" name=");
    serial::print(name);
    fatal_action()
}

/// Fatal path for a taken `panic!` or a panicking condition.
///
/// Emits exactly one panic record so a genuine panic is unambiguous in the
/// evidence, then terminates like every other fatal path (test-exit in
/// qualification builds, halt in the product image).
pub fn panic_boot(reason: &str, location: Option<&core::panic::Location<'_>>) -> ! {
    arch::cli();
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
/// Product builds mask interrupts and halt permanently (there is no test
/// device, and none may be used); test builds report through the test-only
/// exit so the runner gets a status.
fn fatal_action() -> ! {
    arch::cli();
    #[cfg(feature = "test-exit")]
    {
        serial::print(" action=test-exit\n");
        test_exit(marker::EXIT_PANIC_VALUE);
    }
    #[cfg(not(feature = "test-exit"))]
    {
        serial::print(" action=halt\n");
        arch::halt_forever()
    }
}

/// Test-only termination through QEMU `isa-debug-exit`.
///
/// Compiled only with the `test-exit` feature (qualification and fault images).
/// The product image contains no reference to the exit port.
#[cfg(feature = "test-exit")]
pub fn test_exit(value: u8) -> ! {
    arch::cli();
    // One literal prefix, so the line survives in the artifact as written.
    serial::print(marker::TEST_EXIT_PREFIX);
    serial::print_u64(value as u64);
    serial::print("\n");
    // SAFETY: port 0xf4 is the isa-debug-exit device in the fixed VM spec; the
    // VM exits before the following instructions run.
    unsafe { arch::outb(arena_abi::ports::TEST_EXIT_PORT, value) };
    arch::halt_forever()
}

// There is deliberately **no** `test_exit` shim for the product build: the
// symbol must not exist at all in `arenaos.img` (`xtask::purity` asserts it).
// Fatal paths in the product image halt permanently instead.
