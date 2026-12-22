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
use crate::sched;
use crate::serial;
use crate::timer;
use crate::traps;
use arena_abi::handoff::BootInfo;
use arena_abi::marker;

/// Initial ticks awaited via scheduler sleep before announcing
/// `ARENAOS-KERNEL-IDLE` (~50 ms at 100 Hz), proving real timer-driven
/// sleep/wake and idle-thread scheduling in production.
const NORMAL_INITIAL_TICKS: u64 = 5;

/// Initial delay before the first heartbeat (~250 ms), followed by periodic
/// heartbeats every 1 s (~100 PIT ticks).
const NORMAL_FIRST_HEARTBEAT_NS: u64 = 250_000_000;
const NORMAL_HEARTBEAT_PERIOD_NS: u64 = 1_000_000_000;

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

/// Permanent production kernel housekeeping and heartbeat thread.
///
/// Executes on its own dynamically allocated guarded stack in `KERNEL_VMAP_BASE`,
/// sleeps using monotonic PIT deadlines (yielding the CPU to the dedicated idle
/// thread between heartbeats), reaps any exited threads, and emits structured
/// serial heartbeats with live monotonic time, thread ID, and context-switch
/// counts. Never exits.
fn kernel_heartbeat_thread(_arg: u64) {
    sched::sleep_ns(NORMAL_FIRST_HEARTBEAT_NS);
    let tid = sched::current_id().as_u64();
    loop {
        let _ = sched::reap_exited_threads();
        let now_ticks = timer::ticks();
        let now_ns = timer::now_ns();
        let st = sched::stats();
        serial::print(marker::KERNEL_HEARTBEAT);
        serial::kv("ticks", now_ticks);
        serial::kv("mono_ns", now_ns);
        serial::kv("tid", tid);
        serial::kv("switches", st.context_switches);
        serial::kv("if", arch::interrupts_enabled() as u64);
        serial::print("\n");
        sched::sleep_ns(NORMAL_HEARTBEAT_PERIOD_NS);
    }
}

/// Normal product boot: install CPU tables, timer, kernel-owned physical and
/// virtual memory (safe `CR3` switch + bounded kernel heap), initialize the
/// preemptive single-CPU scheduler and dedicated idle thread, spawn the
/// permanent heartbeat thread, enable interrupts, verify scheduler readiness,
/// and hand off to resident scheduled execution. Never returns.
pub fn normal_boot(info: &BootInfo) -> ! {
    init_cpu_and_interrupts();
    let mem = mm::init_memory(info);
    // Lower-half identity mappings are gone after `init_memory`; rebind `info`
    // to its permanent higher-half `RO + NX` mapping before any further read.
    let info = mem.boot_info();
    crate::syscall::init();
    if mm::heap_verify_integrity().is_err() {
        fault_fail("heap-integrity-failed");
    }

    let (_boot_id, _idle_id) = sched::init(info);
    if sched::spawn(kernel_heartbeat_thread, 0).is_err() {
        fault_fail("heartbeat-thread-spawn-failed");
    }

    // SAFETY: kernel-owned GDT, TSS/IST1, 256-entry IDT, remapped 8259A PIC
    // (IRQ 0 only unmasked), 8254 PIT Channel 0, kernel-owned page tables
    // (`CR3`), and the preemptive scheduler are all initialized above.
    unsafe { arch::sti() };

    // Sleep via the production scheduler so the heartbeat thread starts and
    // the dedicated idle thread runs on PIT ticks before declaring readiness.
    sched::sleep_ticks(NORMAL_INITIAL_TICKS);
    let idle_ticks = timer::ticks();
    let idle_ns = timer::now_ns();
    let st = sched::stats();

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
    serial::kv("mono_ns", idle_ns);
    serial::print(" scheduler=rr-preemptive");
    serial::kv("threads", st.live_threads as u64);
    serial::kv("switches", st.context_switches);
    serial::print(" controller=pic8259 timer=pit8254 state=interrupt-idle\n");

    // Park the bootstrap thread permanently so the CPU resides cleanly in the
    // dedicated idle thread between periodic heartbeat wakeups.
    sched::park_forever();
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
    crate::test_probes::trigger_fatal_guard_page(mem.stack_guard_va)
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
