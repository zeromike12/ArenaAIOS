//! Test-only exception probes and fault triggers (compiled ONLY with `test-exit`).
//!
//! Completely absent from the production kernel (`arenaos.img`). `xtask::purity`
//! asserts that neither these symbols nor any recovery hook exist in the
//! production binary.

use crate::arch;
use crate::idt::{TrapFrame, VEC_BP, VEC_GP, VEC_PF};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};

/// Non-canonical stack address under both 4-level (LA48) and 5-level (LA57)
/// x86-64 paging, used to trigger a genuine hardware `#SS` -> `#DF` escalation
/// onto `TSS.IST1`.
pub const NON_CANONICAL_TEST_RSP: u64 = 0x0100_8000_dead_0000;

/// Invalid GDT selector beyond `GDT_LIMIT = 0x27` (index 5, GDT, RPL 0),
/// causing the CPU to raise `#GP` with hardware-pushed error code `0x28`.
pub const INVALID_GDT_SELECTOR: u16 = 0x28;

const PROBE_NONE: u8 = 0;
const PROBE_BP: u8 = 1;
const PROBE_GP: u8 = 2;
const PROBE_PF_DATA: u8 = 3;
const PROBE_PF_EXEC: u8 = 4;

static ARMED_PROBE: AtomicU8 = AtomicU8::new(PROBE_NONE);

#[derive(Clone, Copy)]
struct ProbeState {
    expected_fault_rip: u64,
    resume_rip: u64,
    fired_count: u32,
    observed_vector: u64,
    observed_error_code: u64,
    observed_rip: u64,
    observed_cr2: u64,
    observed_cs: u64,
    observed_rflags: u64,
    handler_df_was_clear: bool,
}

impl ProbeState {
    const EMPTY: Self = Self {
        expected_fault_rip: 0,
        resume_rip: 0,
        fired_count: 0,
        observed_vector: 0,
        observed_error_code: 0,
        observed_rip: 0,
        observed_cr2: 0,
        observed_cs: 0,
        observed_rflags: 0,
        handler_df_was_clear: false,
    };
}

struct ProbeCell(UnsafeCell<ProbeState>);

// SAFETY: P01/P02 is single-CPU (`-smp 1`) and probes are armed/read strictly
// around synchronous single-threaded guest test instructions.
unsafe impl Sync for ProbeCell {}

static PROBE_STATE: ProbeCell = ProbeCell(UnsafeCell::new(ProbeState::EMPTY));

/// Result of the recoverable `#BP` (`int3`) guest probe.
#[derive(Clone, Copy)]
pub struct BpProbeResult {
    /// Number of times the `#BP` probe fired (must be 1).
    pub fired_count: u32,
    /// Captured vector (must be 3).
    pub vector: u64,
    /// Captured error code (must be 0).
    pub error_code: u64,
    /// Captured `RIP` (must equal `expected_rip`).
    pub observed_rip: u64,
    /// Address of the instruction immediately following `int3`.
    pub expected_rip: u64,
    /// Captured `CS` (must equal `KERNEL_CS`).
    pub cs: u64,
    /// True when `DF` was cleared (`cld`) before entering the Rust handler.
    pub handler_df_clear: bool,
    /// True when `iretq` restored the pre-`int3` `DF = 1` bit in `RFLAGS`.
    pub iretq_restored_df: bool,
    /// True when test GPR sentinels survived unchanged across `int3` + `iretq`.
    pub gprs_preserved: bool,
}

/// Result of the CPU-generated error-code `#GP` guest probe.
#[derive(Clone, Copy)]
pub struct GpProbeResult {
    /// Number of times the `#GP` probe fired (must be 1).
    pub fired_count: u32,
    /// Captured vector (must be 13).
    pub vector: u64,
    /// Captured hardware-pushed error code (must equal `INVALID_GDT_SELECTOR`).
    pub error_code: u64,
    /// Captured faulting `RIP` (must equal `expected_fault_rip`).
    pub observed_rip: u64,
    /// Address of the faulting `mov ds, ax` instruction.
    pub expected_fault_rip: u64,
    /// Live `DS` selector after recovery (must remain `KERNEL_DS`).
    pub ds_after: u16,
}

/// Result of a recoverable hardware `#PF` (vector 14) guest probe.
#[derive(Clone, Copy)]
pub struct PfProbeResult {
    /// Number of times `#PF` fired (`1` when fault expected, `0` when permitted).
    pub fired_count: u32,
    /// Captured vector (`14` when fired).
    pub vector: u64,
    /// Captured CPU-pushed `#PF` error code (`P`, `W/R`, `U/S`, `RSVD`, `I/D`).
    pub error_code: u64,
    /// Captured `CR2` faulting linear address.
    pub cr2: u64,
    /// Captured faulting `RIP`.
    pub observed_rip: u64,
    /// Expected faulting `RIP` (faulting instruction or NX target address).
    pub expected_fault_rip: u64,
}

/// Called from `traps::arena_trap_dispatch` ONLY under `test-exit`.
///
/// Returns `true` if an armed test probe intentionally handled and recovered
/// from this synchronous exception.
#[no_mangle]
pub fn try_handle_recoverable(frame: &mut TrapFrame) -> bool {
    let mode = ARMED_PROBE.load(Ordering::Acquire);
    if mode == PROBE_NONE {
        return false;
    }
    let vec = (frame.vector & 0xff) as u8;
    match (mode, vec) {
        (PROBE_BP, VEC_BP) => {
            ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
            // SAFETY: single-CPU synchronous exception while probe is active.
            unsafe {
                let s = &mut *PROBE_STATE.0.get();
                s.fired_count = s.fired_count.saturating_add(1);
                s.observed_vector = frame.vector;
                s.observed_error_code = frame.error_code;
                s.observed_rip = frame.rip;
                s.observed_cs = frame.cs;
                s.observed_rflags = frame.rflags;
                s.handler_df_was_clear = !arch::direction_flag_set();
            }
            true
        }
        (PROBE_GP, VEC_GP) => {
            // SAFETY: single-CPU synchronous exception while probe is active.
            let (expected_rip, resume_rip) = unsafe {
                let s = &mut *PROBE_STATE.0.get();
                s.fired_count = s.fired_count.saturating_add(1);
                s.observed_vector = frame.vector;
                s.observed_error_code = frame.error_code;
                s.observed_rip = frame.rip;
                s.observed_cs = frame.cs;
                s.observed_rflags = frame.rflags;
                (s.expected_fault_rip, s.resume_rip)
            };
            ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
            if frame.rip == expected_rip && resume_rip != 0 {
                frame.rip = resume_rip;
                true
            } else {
                false
            }
        }
        (PROBE_PF_DATA, VEC_PF) => {
            let cr2 = arch::read_cr2();
            // SAFETY: single-CPU synchronous `#PF` while data probe is armed.
            let (expected_rip, resume_rip) = unsafe {
                let s = &mut *PROBE_STATE.0.get();
                s.fired_count = s.fired_count.saturating_add(1);
                s.observed_vector = frame.vector;
                s.observed_error_code = frame.error_code;
                s.observed_rip = frame.rip;
                s.observed_cr2 = cr2;
                s.observed_cs = frame.cs;
                s.observed_rflags = frame.rflags;
                (s.expected_fault_rip, s.resume_rip)
            };
            ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
            if frame.rip == expected_rip && resume_rip != 0 {
                frame.rip = resume_rip;
                true
            } else {
                false
            }
        }
        (PROBE_PF_EXEC, VEC_PF) => {
            let cr2 = arch::read_cr2();
            // SAFETY: single-CPU synchronous `#PF` on `call rdi` target while
            // NX probe is armed; `call` pushed 8-byte return address onto RSP.
            let (expected_rip, resume_rip) = unsafe {
                let s = &mut *PROBE_STATE.0.get();
                s.fired_count = s.fired_count.saturating_add(1);
                s.observed_vector = frame.vector;
                s.observed_error_code = frame.error_code;
                s.observed_rip = frame.rip;
                s.observed_cr2 = cr2;
                s.observed_cs = frame.cs;
                s.observed_rflags = frame.rflags;
                (s.expected_fault_rip, s.resume_rip)
            };
            ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
            if frame.rip == expected_rip && resume_rip != 0 {
                // Pop the return address pushed by `call rdi` and resume cleanly.
                frame.rsp = frame.rsp.wrapping_add(8);
                frame.rip = resume_rip;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

core::arch::global_asm!(
    r#"
    .section .text.test_probes, "ax", @progbits

    .global arena_test_gp_fault_rip
    .hidden arena_test_gp_fault_rip
    .global arena_test_gp_resume_rip
    .hidden arena_test_gp_resume_rip
    .global arena_test_trigger_gp_asm
    .hidden arena_test_trigger_gp_asm
    .type arena_test_trigger_gp_asm, @function
arena_test_trigger_gp_asm:
    mov ax, 0x28
arena_test_gp_fault_rip:
    mov ds, ax
arena_test_gp_resume_rip:
    ret
    .size arena_test_trigger_gp_asm, . - arena_test_trigger_gp_asm

    .global arena_test_pf_read_fault_rip
    .hidden arena_test_pf_read_fault_rip
    .global arena_test_pf_read_resume_rip
    .hidden arena_test_pf_read_resume_rip
    .global arena_test_pf_read_asm
    .hidden arena_test_pf_read_asm
    .type arena_test_pf_read_asm, @function
arena_test_pf_read_asm:
arena_test_pf_read_fault_rip:
    mov rax, qword ptr [rdi]
arena_test_pf_read_resume_rip:
    ret
    .size arena_test_pf_read_asm, . - arena_test_pf_read_asm

    .global arena_test_pf_write_fault_rip
    .hidden arena_test_pf_write_fault_rip
    .global arena_test_pf_write_resume_rip
    .hidden arena_test_pf_write_resume_rip
    .global arena_test_pf_write_asm
    .hidden arena_test_pf_write_asm
    .type arena_test_pf_write_asm, @function
arena_test_pf_write_asm:
arena_test_pf_write_fault_rip:
    mov qword ptr [rdi], rsi
arena_test_pf_write_resume_rip:
    ret
    .size arena_test_pf_write_asm, . - arena_test_pf_write_asm

    .global arena_test_pf_exec_resume_rip
    .hidden arena_test_pf_exec_resume_rip
    .global arena_test_pf_exec_asm
    .hidden arena_test_pf_exec_asm
    .type arena_test_pf_exec_asm, @function
arena_test_pf_exec_asm:
    call rdi
arena_test_pf_exec_resume_rip:
    ret
    .size arena_test_pf_exec_asm, . - arena_test_pf_exec_asm

    .balign 16
    .global arena_test_preempt_gpr_asm
    .hidden arena_test_preempt_gpr_asm
    .type arena_test_preempt_gpr_asm, @function
arena_test_preempt_gpr_asm:
    # rdi = *const PreemptGprControl
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r15, rdi
    mov rax, qword ptr [r15 + 32]
    mov rbx, qword ptr [r15 + 40]
    mov rcx, qword ptr [r15 + 48]
    mov rdx, qword ptr [r15 + 56]
    mov rsi, qword ptr [r15 + 64]
    mov rdi, qword ptr [r15 + 72]
    mov rbp, qword ptr [r15 + 80]
    mov r8,  qword ptr [r15 + 88]
    mov r9,  qword ptr [r15 + 96]
    mov r10, qword ptr [r15 + 104]
    mov r11, qword ptr [r15 + 112]
    mov r12, qword ptr [r15 + 120]
    mov r13, qword ptr [r15 + 128]
    mov r14, qword ptr [r15 + 136]

1:
    cmp rax, qword ptr [r15 + 32]
    jne 2f
    cmp rbx, qword ptr [r15 + 40]
    jne 2f
    cmp rcx, qword ptr [r15 + 48]
    jne 2f
    cmp rdx, qword ptr [r15 + 56]
    jne 2f
    cmp rsi, qword ptr [r15 + 64]
    jne 2f
    cmp rdi, qword ptr [r15 + 72]
    jne 2f
    cmp rbp, qword ptr [r15 + 80]
    jne 2f
    cmp r8,  qword ptr [r15 + 88]
    jne 2f
    cmp r9,  qword ptr [r15 + 96]
    jne 2f
    cmp r10, qword ptr [r15 + 104]
    jne 2f
    cmp r11, qword ptr [r15 + 112]
    jne 2f
    cmp r12, qword ptr [r15 + 120]
    jne 2f
    cmp r13, qword ptr [r15 + 128]
    jne 2f
    cmp r14, qword ptr [r15 + 136]
    jne 2f
    cmp r15, qword ptr [r15 + 16]
    jne 2f

    add qword ptr [r15 + 0], 1
    cmp qword ptr [r15 + 8], 0
    je 1b
    jmp 3f

2:
    mov qword ptr [r15 + 24], 1

3:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
    .size arena_test_preempt_gpr_asm, . - arena_test_preempt_gpr_asm
    "#
);

extern "C" {
    fn arena_test_trigger_gp_asm();
    fn arena_test_pf_read_asm(addr: u64) -> u64;
    fn arena_test_pf_write_asm(addr: u64, val: u64);
    fn arena_test_pf_exec_asm(target: u64);
    fn arena_test_preempt_gpr_asm(ctrl: *const PreemptGprControl);
}

/// Execute a genuine `int3` breakpoint trap, verifying vector, exact RIP,
/// direction-flag handling (`cld` in stub + `iretq` restore), and GPR
/// preservation across `iretq`.
#[no_mangle]
pub fn run_bp_probe() -> BpProbeResult {
    // SAFETY: single-CPU guest test with no concurrent probe users.
    unsafe {
        core::ptr::write(PROBE_STATE.0.get(), ProbeState::EMPTY);
    }
    ARMED_PROBE.store(PROBE_BP, Ordering::Release);

    let expected_rip: u64;
    let rflags_after: u64;
    let gprs_ok: u64;

    // SAFETY: `int3` vectors through our installed IDT[3] (`#BP` trap), which
    // returns to label `2:` via `iretq`; `cld` clears DF immediately after
    // sampling `rflags_after` so Rust code always sees `DF = 0`.
    unsafe {
        core::arch::asm!(
            "mov r8,  0x1122334455667788",
            "mov r9,  0x8877665544332211",
            "mov r10, 0xcafebabedeadbeef",
            "mov r11, 0x0123456789abcdef",
            "std",
            "int3",
            "2:",
            "pushfq",
            "cld",
            "pop {rflags_after}",
            "lea {expected_rip}, [rip + 2b]",
            "mov rax, 0x1122334455667788",
            "xor r8, rax",
            "mov rax, 0x8877665544332211",
            "xor r9, rax",
            "mov rax, 0xcafebabedeadbeef",
            "xor r10, rax",
            "mov rax, 0x0123456789abcdef",
            "xor r11, rax",
            "or r8, r9",
            "or r10, r11",
            "or r8, r10",
            "test r8, r8",
            "sete al",
            "movzx {gprs_ok}, al",
            expected_rip = out(reg) expected_rip,
            rflags_after = out(reg) rflags_after,
            gprs_ok = out(reg) gprs_ok,
            out("rax") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
        );
    }

    ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
    // SAFETY: probe is disarmed; single-CPU read.
    let s = unsafe { core::ptr::read(PROBE_STATE.0.get()) };

    BpProbeResult {
        fired_count: s.fired_count,
        vector: s.observed_vector,
        error_code: s.observed_error_code,
        observed_rip: s.observed_rip,
        expected_rip,
        cs: s.observed_cs,
        handler_df_clear: s.handler_df_was_clear,
        iretq_restored_df: (rflags_after & (1 << 10)) != 0,
        gprs_preserved: gprs_ok == 1,
    }
}

/// Execute a genuine invalid segment load (`mov ds, 0x28`), triggering a
/// hardware `#GP` (vector 13) with CPU-pushed error code `0x28`, then resume
/// cleanly after the faulting instruction.
#[no_mangle]
pub fn run_gp_error_code_probe() -> GpProbeResult {
    let fault_rip: u64;
    let resume_rip: u64;
    // SAFETY: hidden symbols emitted in `.text.test_probes` above.
    unsafe {
        core::arch::asm!(
            "lea {fault_rip}, [rip + arena_test_gp_fault_rip]",
            "lea {resume_rip}, [rip + arena_test_gp_resume_rip]",
            fault_rip = out(reg) fault_rip,
            resume_rip = out(reg) resume_rip,
            options(nomem, nostack, preserves_flags)
        );
    }

    // SAFETY: single-CPU guest test; initialize probe before arming.
    unsafe {
        let mut init = ProbeState::EMPTY;
        init.expected_fault_rip = fault_rip;
        init.resume_rip = resume_rip;
        core::ptr::write(PROBE_STATE.0.get(), init);
    }
    ARMED_PROBE.store(PROBE_GP, Ordering::Release);

    // SAFETY: `arena_test_trigger_gp_asm` executes `mov ds, 0x28`, which raises
    // `#GP(0x28)` caught by `try_handle_recoverable` and resumed at `ret`.
    unsafe {
        arena_test_trigger_gp_asm();
    }

    ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
    // SAFETY: probe is disarmed; single-CPU read.
    let s = unsafe { core::ptr::read(PROBE_STATE.0.get()) };

    GpProbeResult {
        fired_count: s.fired_count,
        vector: s.observed_vector,
        error_code: s.observed_error_code,
        observed_rip: s.observed_rip,
        expected_fault_rip: fault_rip,
        ds_after: arch::read_ds(),
    }
}

/// Trigger an unrecoverable fatal `#UD` (vector 6) with NO recovery hook armed.
///
/// Used exclusively by the `fatalexc` (`x0`) negative-containment image.
#[no_mangle]
pub fn trigger_fatal_invalid_opcode() -> ! {
    ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
    // SAFETY: deliberate invalid-opcode fault in test-only negative image.
    unsafe {
        core::arch::asm!("ud2", options(noreturn));
    }
}

/// Trigger a genuine hardware `#DF` (vector 8) with IST1 stack switching by
/// setting `RSP` to [`NON_CANONICAL_TEST_RSP`] and executing `push rax`.
///
/// Sequence: `push rax` faults with `#SS` (contributory); attempting to push
/// the `#SS` frame onto the non-canonical stack faults again with `#SS`
/// (contributory); x86-64 hardware escalates to `#DF` (vector 8, error 0) and
/// switches `RSP` to `TSS.IST1` (`DOUBLE_FAULT_STACK`).
///
/// Used exclusively by the `doublefault` (`x1`) negative-containment image.
#[no_mangle]
pub fn trigger_hardware_double_fault() -> ! {
    ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
    // SAFETY: deliberate non-canonical stack corruption in test-only negative
    // image after GDT, TSS (IST1), and IDT are installed; hardware escalates
    // to `#DF` on IST1 and never returns here.
    unsafe {
        core::arch::asm!(
            "cli",
            "mov rsp, {bad_rsp}",
            "push rax",
            "2:",
            "hlt",
            "jmp 2b",
            bad_rsp = in(reg) NON_CANONICAL_TEST_RSP,
            options(noreturn)
        );
    }
}

/// Probe a 64-bit memory read at `addr`, catching any hardware `#PF`.
#[no_mangle]
pub fn run_pf_read_probe(addr: u64) -> PfProbeResult {
    let fault_rip: u64;
    let resume_rip: u64;
    // SAFETY: hidden symbols emitted in `.text.test_probes`.
    unsafe {
        core::arch::asm!(
            "lea {fault_rip}, [rip + arena_test_pf_read_fault_rip]",
            "lea {resume_rip}, [rip + arena_test_pf_read_resume_rip]",
            fault_rip = out(reg) fault_rip,
            resume_rip = out(reg) resume_rip,
            options(nomem, nostack, preserves_flags)
        );
    }
    // SAFETY: single-CPU synchronous probe setup.
    unsafe {
        let mut init = ProbeState::EMPTY;
        init.expected_fault_rip = fault_rip;
        init.resume_rip = resume_rip;
        core::ptr::write(PROBE_STATE.0.get(), init);
    }
    ARMED_PROBE.store(PROBE_PF_DATA, Ordering::Release);
    // SAFETY: deliberate faulting/non-faulting test read caught by `try_handle_recoverable`.
    let _ = unsafe { arena_test_pf_read_asm(addr) };
    ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
    // SAFETY: probe disarmed.
    let s = unsafe { core::ptr::read(PROBE_STATE.0.get()) };
    PfProbeResult {
        fired_count: s.fired_count,
        vector: s.observed_vector,
        error_code: s.observed_error_code,
        cr2: s.observed_cr2,
        observed_rip: s.observed_rip,
        expected_fault_rip: fault_rip,
    }
}

/// Probe a 64-bit memory write `*addr = val`, catching any hardware `#PF`.
#[no_mangle]
pub fn run_pf_write_probe(addr: u64, val: u64) -> PfProbeResult {
    let fault_rip: u64;
    let resume_rip: u64;
    // SAFETY: hidden symbols emitted in `.text.test_probes`.
    unsafe {
        core::arch::asm!(
            "lea {fault_rip}, [rip + arena_test_pf_write_fault_rip]",
            "lea {resume_rip}, [rip + arena_test_pf_write_resume_rip]",
            fault_rip = out(reg) fault_rip,
            resume_rip = out(reg) resume_rip,
            options(nomem, nostack, preserves_flags)
        );
    }
    // SAFETY: single-CPU synchronous probe setup.
    unsafe {
        let mut init = ProbeState::EMPTY;
        init.expected_fault_rip = fault_rip;
        init.resume_rip = resume_rip;
        core::ptr::write(PROBE_STATE.0.get(), init);
    }
    ARMED_PROBE.store(PROBE_PF_DATA, Ordering::Release);
    // SAFETY: deliberate faulting/non-faulting test write caught by `try_handle_recoverable`.
    unsafe { arena_test_pf_write_asm(addr, val) };
    ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
    // SAFETY: probe disarmed.
    let s = unsafe { core::ptr::read(PROBE_STATE.0.get()) };
    PfProbeResult {
        fired_count: s.fired_count,
        vector: s.observed_vector,
        error_code: s.observed_error_code,
        cr2: s.observed_cr2,
        observed_rip: s.observed_rip,
        expected_fault_rip: fault_rip,
    }
}

/// Probe instruction fetch/execution at `target` (which must contain a `ret`
/// instruction `0xC3` if mapped executable), catching any hardware `#PF`
/// instruction-fetch fault (`I/D = 1`).
#[no_mangle]
pub fn run_pf_exec_probe(target: u64) -> PfProbeResult {
    let resume_rip: u64;
    // SAFETY: hidden symbol emitted in `.text.test_probes`.
    unsafe {
        core::arch::asm!(
            "lea {resume_rip}, [rip + arena_test_pf_exec_resume_rip]",
            resume_rip = out(reg) resume_rip,
            options(nomem, nostack, preserves_flags)
        );
    }
    // SAFETY: single-CPU synchronous probe setup.
    unsafe {
        let mut init = ProbeState::EMPTY;
        init.expected_fault_rip = target;
        init.resume_rip = resume_rip;
        core::ptr::write(PROBE_STATE.0.get(), init);
    }
    ARMED_PROBE.store(PROBE_PF_EXEC, Ordering::Release);
    // SAFETY: calls `target` which either faults on NX fetch (caught by
    // `try_handle_recoverable`) or executes `0xC3` (`ret`) when mapped RX.
    unsafe { arena_test_pf_exec_asm(target) };
    ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
    // SAFETY: probe disarmed.
    let s = unsafe { core::ptr::read(PROBE_STATE.0.get()) };
    PfProbeResult {
        fired_count: s.fired_count,
        vector: s.observed_vector,
        error_code: s.observed_error_code,
        cr2: s.observed_cr2,
        observed_rip: s.observed_rip,
        expected_fault_rip: target,
    }
}

/// Trigger an unrecoverable `#PF` write to the unmapped kernel stack guard page
/// with NO recovery hook armed.
///
/// Used exclusively by the `guardfault` (`x2`) negative-containment image.
#[no_mangle]
pub fn trigger_fatal_guard_page(guard_addr: u64) -> ! {
    ARMED_PROBE.store(PROBE_NONE, Ordering::Release);
    // SAFETY: deliberate unmapped guard-page write in test-only negative image
    // after kernel page tables are active; CPU raises fatal `#PF(error=0x2, cr2=guard_addr)`.
    unsafe {
        core::arch::asm!(
            "cli",
            "mov qword ptr [rdi], 0xdead",
            "2:",
            "hlt",
            "jmp 2b",
            in("rdi") guard_addr,
            options(noreturn)
        );
    }
}

/// Control block for [`run_preempt_gpr_loop`] (offsets pinned to match
/// `arena_test_preempt_gpr_asm`).
#[repr(C)]
pub struct PreemptGprControl {
    /// Progress counter incremented by the CPU-bound loop without yielding (`+0`).
    pub iterations: core::sync::atomic::AtomicU64,
    /// Stop flag set to `1` by the test coordinator (`+8`).
    pub stop: core::sync::atomic::AtomicU64,
    /// Expected address of this struct (`self_ptr`, verified against `r15`, `+16`).
    pub self_ptr: core::sync::atomic::AtomicU64,
    /// Set to `1` if any of the 15 GPRs ever diverged across preemption (`+24`).
    pub corrupted: core::sync::atomic::AtomicU64,
    /// Expected 64-bit sentinel values for `rax..r14` (`+32..+144`).
    pub expected: [u64; 14],
}

const _: () = assert!(core::mem::offset_of!(PreemptGprControl, iterations) == 0);
const _: () = assert!(core::mem::offset_of!(PreemptGprControl, stop) == 8);
const _: () = assert!(core::mem::offset_of!(PreemptGprControl, self_ptr) == 16);
const _: () = assert!(core::mem::offset_of!(PreemptGprControl, corrupted) == 24);
const _: () = assert!(core::mem::offset_of!(PreemptGprControl, expected) == 32);

impl PreemptGprControl {
    /// Construct a control block seeded with 14 distinct per-thread 64-bit
    /// register sentinels.
    pub const fn new(seed: u64) -> Self {
        let mut expected = [0u64; 14];
        let mut i = 0;
        while i < 14 {
            let k = (i as u64) + 1;
            expected[i] = seed ^ k.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            i += 1;
        }
        Self {
            iterations: core::sync::atomic::AtomicU64::new(0),
            stop: core::sync::atomic::AtomicU64::new(0),
            self_ptr: core::sync::atomic::AtomicU64::new(0),
            corrupted: core::sync::atomic::AtomicU64::new(0),
            expected,
        }
    }
}

/// Run a CPU-bound assembly loop that NEVER voluntarily yields, sleeps, or
/// halts while continuously verifying all 15 integer GPRs across asynchronous
/// hardware timer preemption.
#[no_mangle]
pub fn run_preempt_gpr_loop(ctrl: &PreemptGprControl) {
    let ptr = ctrl as *const PreemptGprControl;
    ctrl.self_ptr.store(ptr as u64, Ordering::Release);
    // SAFETY: `ptr` points to a live, pinned `PreemptGprControl` matching the
    // compile-time asserted offsets used by `arena_test_preempt_gpr_asm`.
    unsafe {
        arena_test_preempt_gpr_asm(ptr);
    }
}
