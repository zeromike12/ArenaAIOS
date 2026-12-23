//! Serial evidence marker formats.
//!
//! One definition shared by the kernel, the bootloader and host tooling
//! (`xtask`), so evidence producers and consumers cannot drift apart.
//!
//! All markers are printed on COM1 as ASCII, one per line, with a `\r\n`
//! terminator (`serial::Writer` translates `\n`).
//!
//! # Evidence grammar (ABI version 1)
//!
//! ```text
//! ARENAOS-BOOT <field>=<value> ...        loader progress (boot services active)
//! ARENAOS-BOOT-EXITOK <fields>            ExitBootServices returned EFI_SUCCESS
//! ARENAOS-BOOT-EXITSTALE <n>              GetMemoryMap key changed; retried (n = attempts)
//! ARENAOS-BOOT-FAIL reason=<token>        loader fatal failure before handoff
//! ARENAOS-BOOT-EXITOK <fields>            ExitBootServices returned EFI_SUCCESS
//! ARENAOS-KERNEL-ENTRY <fields>           kernel C entry reached (post exit services)
//! ARENAOS-KERNEL-HANDOFF <fields>         handoff validated; fields echo the ABI
//! ARENAOS-KERNEL-REJECT reason=<token>    handoff rejected (fault-injection images)
//! ARENAOS-TEST-BEGIN <name>               guest test case starts
//! ARENAOS-TEST-PASS <name> <detail>       guest test case passed
//! ARENAOS-TEST-FAIL <name> <detail>       guest test case failed
//! ARENAOS-KERNEL-PANIC <token>            explicit panic path taken
//! ARENAOS-KERNEL-EXIT <fields>            test-only termination (never in production)
//! ARENAOS-KERNEL-TESTPASS <fields>        qualification image: all tests passed
//! ARENAOS-KERNEL-TESTFAIL <fields>        qualification image: at least one test failed
//! ARENAOS-KERNEL-HANG <fields>            hang image: deliberately silent from here
//! ARENAOS-KERNEL-IDLE <fields>            normal image: resident idle (no exit)
//! ```

/// Loader progress line prefix.
pub const BOOT: &str = "ARENAOS-BOOT";
/// Loader completed `ExitBootServices` (evidence line: `ARENAOS-BOOT-EXITOK ...`).
pub const BOOT_EXITOK: &str = "ARENAOS-BOOT-EXITOK";
/// Marker the classifier requires exactly once to prove boot services exited.
/// Kept distinct from [`BOOT_EXITOK`] so classification never depends on the
/// loader's free-form stage lines.
pub const BOOT_SUCCESS_MARKER: &str = "ARENAOS-BOOT-EXITOK";
/// Loader retried `ExitBootServices` after a stale map key.
pub const BOOT_EXITSTALE: &str = "ARENAOS-BOOT-EXITSTALE";
/// Loader fatal failure.
pub const BOOT_FAIL: &str = "ARENAOS-BOOT-FAIL";
/// Kernel entered (first serial output after the jump).
pub const KERNEL_ENTRY: &str = "ARENAOS-KERNEL-ENTRY";
/// Kernel validated the handoff.
pub const KERNEL_HANDOFF: &str = "ARENAOS-KERNEL-HANDOFF";
/// Kernel rejected the handoff.
pub const KERNEL_REJECT: &str = "ARENAOS-KERNEL-REJECT";
/// Guest test case started.
pub const TEST_BEGIN: &str = "ARENAOS-TEST-BEGIN";
/// Guest test case passed.
pub const TEST_PASS: &str = "ARENAOS-TEST-PASS";
/// Guest test case failed.
pub const TEST_FAIL: &str = "ARENAOS-TEST-FAIL";
/// Explicit kernel panic path.
pub const KERNEL_PANIC: &str = "ARENAOS-KERNEL-PANIC";
/// Structured CPU exception diagnostic line (fatal or unexpected vector).
pub const KERNEL_EXCEPTION: &str = "ARENAOS-KERNEL-EXCEPTION";
/// Test-only termination through the emulated exit device.
pub const TEST_EXIT: &str = "ARENAOS-KERNEL-EXIT";
/// Qualification image terminated successfully.
pub const KERNEL_TESTPASS: &str = "ARENAOS-KERNEL-TESTPASS";
/// Qualification image terminated with failures.
pub const KERNEL_TESTFAIL: &str = "ARENAOS-KERNEL-TESTFAIL";
/// Hang image announces deliberate silence.
pub const KERNEL_HANG: &str = "ARENAOS-KERNEL-HANG";
/// Normal image is now resident and idle (interrupt-driven in P01).
pub const KERNEL_IDLE: &str = "ARENAOS-KERNEL-IDLE";
/// Normal image periodic heartbeat proving live hardware timer progress.
pub const KERNEL_HEARTBEAT: &str = "ARENAOS-KERNEL-HEARTBEAT";

/// Complete line prefixes, each a **single literal**.
///
/// This is not stylistic. Emitting `marker` and `" test="` as two separate
/// `&str` arguments lets the optimiser and the linker treat them as two
/// independent constants: they may be deduplicated, reordered or merged with
/// unrelated strings, and observation of real release builds shows the
/// marker can end up not followed by its separator at all — which makes the
/// shipped artifact un-auditable for the very strings the purity gate looks
/// for. A single string literal's bytes are contiguous by language guarantee,
/// so these prefixes are always present exactly as written.
///
/// Producer (`arena-kernel`) writes `<prefix><name>`; consumer (`xtask`)
/// parses with the same constants.
pub const TEST_BEGIN_PREFIX: &str = "ARENAOS-TEST-BEGIN test=";
/// See [`TEST_BEGIN_PREFIX`].
pub const TEST_PASS_PREFIX: &str = "ARENAOS-TEST-PASS test=";
/// See [`TEST_BEGIN_PREFIX`].
pub const TEST_FAIL_PREFIX: &str = "ARENAOS-TEST-FAIL test=";
/// Termination line prefix (one literal, same reason as above).
pub const TEST_EXIT_PREFIX: &str = "ARENAOS-KERNEL-EXIT channel=isa-debug-exit value=";

/// Guest test names (order matters: the guest runs them in this order and the
/// parser requires exactly this set, each exactly once).
///
/// Entries 0..13 are the P00 regression suite (executed before mutable `.bss`
/// state invalidates the pristine loaded-image SHA-256 digest); entries 13..18
/// are the P01 CPU table, exception, and hardware timer assertions (exercised
/// after the P02 `CR3` transition); entries 18..25 are the P02 physical
/// allocator, 4-level paging, W^X/NX/guard-page fault, and kernel heap tests;
/// entries 25..34 are the P03 dynamic frame ownership, monotonic clock,
/// multitasking, hardware preemption, sleep/block/wake, idle residency,
/// thread-stack guard/sync, and stress reclamation tests; entries 34..42 are
/// the P04 Ring 3 GDT/SYSCALL MSR, per-process address-space isolation &
/// reclamation, syscall roundtrip, preemptive GPR/FS/GS preservation, Ring 3
/// fault/privileged-instruction containment, adversarial syscall & multi-
/// personality ENOSYS, and non-canonical SYSRETQ guard tests; entries 42..47
/// are the P05 FPU/SIMD policy & control-register, concurrent Ring 3 preemptive
/// XMM/MXCSR/x87 isolation, zero-leak thread-reuse cleanliness, Ring 3 #XM/#MF
/// exception containment, and AVX-gated #UD tests; entries 47..53 are the P06
/// capability handle/rights/stale-handle, shared VMO & global W^X, bounded
/// channel IPC & peer-exit, WaitSet timed/multiplexed blocking, Job/WorkspaceId
/// quota & kill, and adversarial capability syscall / foreign personality tests.
pub const GUEST_TESTS: [&str; 53] = [
    "post-exit-execution",
    "handoff-magic-version-size",
    "handoff-image-identity",
    "handoff-memory-map",
    "handoff-segment-layout",
    "handoff-stack",
    "handoff-framebuffer",
    "handoff-acpi",
    "framework-selfcheck",
    "malformed-reject-magic",
    "malformed-reject-version",
    "malformed-reject-size",
    "malformed-reject-flags",
    "cpu-gdt-tss-installed",
    "cpu-idt-installed",
    "exception-recoverable-bp",
    "exception-error-code-gp",
    "timer-periodic-ticks",
    "mm-cr3-activated",
    "mm-phys-alloc-zero-reuse",
    "mm-vmap-unmap-tlb",
    "mm-fault-guard-page",
    "mm-fault-wp-and-wx-alias",
    "mm-fault-nx-enforce",
    "mm-kernel-heap",
    "mm-dynamic-ownership",
    "clock-monotonic",
    "sched-threads-and-yield",
    "sched-preempt-cpu-bound",
    "sched-sleep-deadline",
    "sched-block-wake-no-lost",
    "sched-idle-residency",
    "sched-stack-guard-and-sync",
    "sched-stress-reclaim-accounting",
    "user-gdt-syscall-msr",
    "user-aspace-isolation-reclaim",
    "user-syscall-roundtrip",
    "user-preempt-gpr-tls",
    "user-fault-kernel-isolation",
    "user-fault-priv-insn",
    "user-syscall-adversarial-personality",
    "user-sysret-canonical-guard",
    "fpu-policy-and-ctrl",
    "fpu-ring3-preempt-xmm-isolation",
    "fpu-ring3-reuse-clean-state",
    "fpu-ring3-fp-fault-containment",
    "fpu-ring3-avx-gated-ud",
    "cap-handle-rights-and-stale",
    "cap-vmo-shared-map-and-wx",
    "cap-channel-ipc-and-peer-exit",
    "cap-waitset-multiplex-and-timeout",
    "cap-job-workspace-quota-and-kill",
    "cap-syscall-adversarial-and-personality",
];

/// Test-only QEMU exit values (`isa-debug-exit` value << 1 | 1).
pub const EXIT_TEST_PASS_VALUE: u8 = 0x10; // status 33
/// Qualification image reported a failed assertion.
pub const EXIT_TEST_FAIL_VALUE: u8 = 0x11; // status 35
/// Explicit panic or fatal exception containment exit (matches P00-E convention).
pub const EXIT_PANIC_VALUE: u8 = 0x1f; // status 63
/// Fault-injection image reproduced the expected rejection.
pub const EXIT_INJECT_OK_VALUE: u8 = 0x12; // status 37
/// Fault-injection image failed to reject the malformed handoff.
pub const EXIT_INJECT_FAIL_VALUE: u8 = 0x13; // status 39
/// The kernel observed `test_behavior` inconsistent with its build.
pub const EXIT_BEHAVIOR_FAIL_VALUE: u8 = 0x14; // status 41
