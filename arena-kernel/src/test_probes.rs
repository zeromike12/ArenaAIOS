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

/// Invalid GDT selector beyond `GDT_LIMIT = 0x37` (index 9, GDT, RPL 0),
/// causing the CPU to raise `#GP` with hardware-pushed error code `0x48`.
pub const INVALID_GDT_SELECTOR: u16 = 0x48;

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
    mov ax, 0x48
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

/// Execute a genuine invalid segment load (`mov ds, 0x48`), triggering a
/// hardware `#GP` (vector 13) with CPU-pushed error code `0x48`, then resume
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

    // SAFETY: `arena_test_trigger_gp_asm` executes `mov ds, 0x48`, which raises
    // `#GP(0x48)` caught by `try_handle_recoverable` and resumed at `ret`.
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

/// True when `RFLAGS.AC` (bit 18, SMAP user-access override) is currently set.
pub fn alignment_check_flag_set() -> bool {
    let flags: u64;
    // SAFETY: reading `RFLAGS` via `pushfq; pop` has no side effects.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {flags}",
            flags = out(reg) flags,
            options(preserves_flags)
        );
    }
    (flags & (1 << 18)) != 0
}

// ---- P04 Ring 3 position-independent user-mode test payloads (.rodata) -----
//
// All payloads live strictly in `.rodata` behind `#[cfg(feature = "test-exit")]`
// (entire `test_probes` module), so production `arenaos.img` contains zero user
// test payloads and `xtask::build` kernel `.text` disassembly audit inspects
// only real kernel instructions.

/// Payload 1 (123 bytes): positive Ring 3 syscall roundtrip.
///
/// Expects `rdi = USER_DATA_VA`:
/// * Inputs: `+0x00` secret (`u64`), `+0x08` sleep_ns (`u64`),
///   `+0x10` msg_len (`u64`), `+0x18..` msg bytes.
/// * Outputs: `+0x40` `SYS_ABI_VERSION`, `+0x48` `t0_ns`, `+0x50` `t1_ns`,
///   `+0x58` `SYS_DEBUG_LOG` ret, `+0x60` `SYS_YIELD` ret,
///   `+0x68` `SYS_SLEEP_NS` ret, `+0x70` `secret ^ 0x5A5A_5A5A_5A5A_5A5A`.
/// * Terminates cleanly via `SYS_EXIT(42)`.
pub const PAYLOAD_SYSCALL_ROUNDTRIP: &[u8] = &[
    0x49, 0x89, 0xFC, // mov r12, rdi
    0x31, 0xC0, 0x0F, 0x05, 0x49, 0x89, 0x44, 0x24, 0x40, // SYS_ABI_VERSION -> [r12+0x40]
    0xB8, 0x03, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x49, 0x89, 0x44, 0x24,
    0x48, // SYS_CLOCK_MONOTONIC -> [r12+0x48]
    0x49, 0x8D, 0x7C, 0x24, 0x18, 0x49, 0x8B, 0x74, 0x24,
    0x10, // rdi=r12+0x18, rsi=[r12+0x10]
    0xB8, 0x05, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x49, 0x89, 0x44, 0x24,
    0x58, // SYS_DEBUG_LOG -> [r12+0x58]
    0xB8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x49, 0x89, 0x44, 0x24,
    0x60, // SYS_YIELD -> [r12+0x60]
    0x49, 0x8B, 0x7C, 0x24, 0x08, // rdi=[r12+0x08]
    0xB8, 0x04, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x49, 0x89, 0x44, 0x24,
    0x68, // SYS_SLEEP_NS -> [r12+0x68]
    0xB8, 0x03, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x49, 0x89, 0x44, 0x24,
    0x50, // SYS_CLOCK_MONOTONIC -> [r12+0x50]
    0x49, 0x8B, 0x04, 0x24, // rax=[r12]
    0x48, 0xBA, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, // movabs rdx, 0x5A5A...
    0x48, 0x31, 0xD0, 0x49, 0x89, 0x44, 0x24, 0x70, // xor rax, rdx; -> [r12+0x70]
    0xBF, 0x2A, 0x00, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, // SYS_EXIT(42)
    0x0F, 0x0B, // ud2
];

/// Payload 2 (317 bytes): zero-yield Ring 3 hardware preemption GPR + `FS`/`GS`
/// TLS preservation verifier.
///
/// Expects `rdi = USER_DATA_VA` containing:
/// * `+0x00` iterations (`u64`), `+0x08` stop (`u64`), `+0x10` self_ptr (`u64`),
///   `+0x18` corrupted (`u64`), `+0x20..+0x90` expected[0..14] (`rax..r14`),
///   `+0x110` expected_fs (`u64`), `+0x118` expected_gs (`u64`).
/// * Continuously verifies all 15 GPRs (`rax..r15`), `fs:[0]`, and `gs:[0]`
///   without yielding; exits `SYS_EXIT(0)` when `[r15+8] != 0`, or sets
///   `[r15+0x18] = 1` and exits `SYS_EXIT(1)` on any divergence.
pub const PAYLOAD_PREEMPT_GPR_TLS: &[u8] = &[
    0x49, 0x89, 0xFF, 0x49, 0x8B, 0x47, 0x20, 0x49, 0x8B, 0x5F, 0x28, 0x49, 0x8B, 0x4F, 0x30, 0x49,
    0x8B, 0x57, 0x38, 0x49, 0x8B, 0x77, 0x40, 0x49, 0x8B, 0x7F, 0x48, 0x49, 0x8B, 0x6F, 0x50, 0x4D,
    0x8B, 0x47, 0x58, 0x4D, 0x8B, 0x4F, 0x60, 0x4D, 0x8B, 0x57, 0x68, 0x4D, 0x8B, 0x5F, 0x70, 0x4D,
    0x8B, 0x67, 0x78, 0x4D, 0x8B, 0xAF, 0x80, 0x00, 0x00, 0x00, 0x4D, 0x8B, 0xB7, 0x88, 0x00, 0x00,
    0x00, 0x49, 0x3B, 0x47, 0x20, 0x0F, 0x85, 0xDC, 0x00, 0x00, 0x00, 0x49, 0x3B, 0x5F, 0x28, 0x0F,
    0x85, 0xD2, 0x00, 0x00, 0x00, 0x49, 0x3B, 0x4F, 0x30, 0x0F, 0x85, 0xC8, 0x00, 0x00, 0x00, 0x49,
    0x3B, 0x57, 0x38, 0x0F, 0x85, 0xBE, 0x00, 0x00, 0x00, 0x49, 0x3B, 0x77, 0x40, 0x0F, 0x85, 0xB4,
    0x00, 0x00, 0x00, 0x49, 0x3B, 0x7F, 0x48, 0x0F, 0x85, 0xAA, 0x00, 0x00, 0x00, 0x49, 0x3B, 0x6F,
    0x50, 0x0F, 0x85, 0xA0, 0x00, 0x00, 0x00, 0x4D, 0x3B, 0x47, 0x58, 0x0F, 0x85, 0x96, 0x00, 0x00,
    0x00, 0x4D, 0x3B, 0x4F, 0x60, 0x0F, 0x85, 0x8C, 0x00, 0x00, 0x00, 0x4D, 0x3B, 0x57, 0x68, 0x0F,
    0x85, 0x82, 0x00, 0x00, 0x00, 0x4D, 0x3B, 0x5F, 0x70, 0x0F, 0x85, 0x78, 0x00, 0x00, 0x00, 0x4D,
    0x3B, 0x67, 0x78, 0x0F, 0x85, 0x6E, 0x00, 0x00, 0x00, 0x4D, 0x3B, 0xAF, 0x80, 0x00, 0x00, 0x00,
    0x0F, 0x85, 0x61, 0x00, 0x00, 0x00, 0x4D, 0x3B, 0xB7, 0x88, 0x00, 0x00, 0x00, 0x0F, 0x85, 0x54,
    0x00, 0x00, 0x00, 0x4D, 0x3B, 0x7F, 0x10, 0x0F, 0x85, 0x4A, 0x00, 0x00, 0x00, 0x64, 0x48, 0x8B,
    0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0x49, 0x3B, 0x87, 0x10, 0x01, 0x00, 0x00, 0x0F, 0x85, 0x34,
    0x00, 0x00, 0x00, 0x65, 0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0x49, 0x3B, 0x87, 0x18,
    0x01, 0x00, 0x00, 0x0F, 0x85, 0x1E, 0x00, 0x00, 0x00, 0x49, 0x8B, 0x47, 0x20, 0x49, 0x83, 0x07,
    0x01, 0x49, 0x83, 0x7F, 0x08, 0x00, 0x0F, 0x84, 0x25, 0xFF, 0xFF, 0xFF, 0x31, 0xFF, 0xB8, 0x01,
    0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B, 0x49, 0xC7, 0x47, 0x18, 0x01, 0x00, 0x00, 0x00, 0xBF,
    0x01, 0x00, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B,
];

/// Payload 3a (17 bytes): Ring 3 `mov rax, [rdi]` -> `#PF(0x5)` on kernel VA.
pub const PAYLOAD_FAULT_READ: &[u8] = &[
    0x48, 0x8B, 0x07, // mov rax, [rdi]
    0xBF, 0xAD, 0x0B, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, // SYS_EXIT(0xbad)
    0x0F, 0x0B, // ud2
];

/// Payload 3b (17 bytes): Ring 3 `mov [rdi], rax` -> `#PF(0x7)` on `USER_RX` page.
pub const PAYLOAD_FAULT_WRITE: &[u8] = &[
    0x48, 0x89, 0x07, // mov [rdi], rax
    0xBF, 0xAD, 0x0B, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, // SYS_EXIT(0xbad)
    0x0F, 0x0B, // ud2
];

/// Payload 3c (16 bytes): Ring 3 `jmp rdi` -> `#PF(0x15)` on `USER_RW` NX page.
pub const PAYLOAD_FAULT_EXEC_NX: &[u8] = &[
    0xFF, 0xE7, // jmp rdi
    0xBF, 0xAD, 0x0B, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, // SYS_EXIT(0xbad)
    0x0F, 0x0B, // ud2
];

/// Payload 4 (15 bytes): Ring 3 privileged `cli` -> `#GP(0)` containment.
pub const PAYLOAD_PRIV_CLI_GP: &[u8] = &[
    0xFA, // cli
    0xBF, 0xAD, 0x0B, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, // SYS_EXIT(0xbad)
    0x0F, 0x0B, // ud2
];

/// Payload 5a (152 bytes): adversarial Ring 3 syscall pointers, oversized
/// buffer length, and unknown syscall number `999`.
///
/// Expects `rdi = USER_DATA_VA`:
/// * Inputs: `+0x00` kernel_va, `+0x08` unmapped_user_va,
///   `+0x10` non_canonical_va, `+0x18` wrap_va (`0x7FFF_FFFF_EFE0`).
/// * Outputs: `+0x40..+0x70` (`EFAULT, EFAULT, EFAULT, EFAULT, EFAULT, EINVAL, ENOSYS`).
/// * Exits cleanly via `SYS_EXIT(0)`.
pub const PAYLOAD_SYSCALL_ADVERSARIAL: &[u8] = &[
    0x49, 0x89, 0xFC, // mov r12, rdi
    0x49, 0x8B, 0x3C, 0x24, 0xBE, 0x08, 0x00, 0x00, 0x00, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x0F, 0x05,
    0x49, 0x89, 0x44, 0x24, 0x40, // kernel_va -> [r12+0x40]
    0x31, 0xFF, 0xBE, 0x08, 0x00, 0x00, 0x00, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x49, 0x89,
    0x44, 0x24, 0x48, // null ptr -> [r12+0x48]
    0x49, 0x8B, 0x7C, 0x24, 0x08, 0xBE, 0x08, 0x00, 0x00, 0x00, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x0F,
    0x05, 0x49, 0x89, 0x44, 0x24, 0x50, // unmapped_user_va -> [r12+0x50]
    0x49, 0x8B, 0x7C, 0x24, 0x10, 0xBE, 0x08, 0x00, 0x00, 0x00, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x0F,
    0x05, 0x49, 0x89, 0x44, 0x24, 0x58, // non_canonical_va -> [r12+0x58]
    0x49, 0x8B, 0x7C, 0x24, 0x18, 0xBE, 0x40, 0x00, 0x00, 0x00, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x0F,
    0x05, 0x49, 0x89, 0x44, 0x24, 0x60, // wrap_va (len 0x40) -> [r12+0x60]
    0x4C, 0x89, 0xE7, 0xBE, 0x00, 0x04, 0x00, 0x00, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x49,
    0x89, 0x44, 0x24, 0x68, // oversized len 0x400 -> [r12+0x68]
    0xB8, 0xE7, 0x03, 0x00, 0x00, 0x0F, 0x05, 0x49, 0x89, 0x44, 0x24,
    0x70, // syscall 999 -> [r12+0x70]
    0x31, 0xFF, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B, // SYS_EXIT(0); ud2
];

/// Payload 5b (27 bytes): non-Native ABI personality (`Linux` / `WindowsNt`)
/// `ENOSYS` verifier. Invokes `SYS_ABI_VERSION` -> `[r12]`, `SYS_EXIT(0)` ->
/// `[r12+8]`, then traps via `ud2` (`#UD` at offset `0x19`).
pub const PAYLOAD_PERSONALITY_ENOSYS: &[u8] = &[
    0x49, 0x89, 0xFC, // mov r12, rdi
    0x31, 0xC0, 0x0F, 0x05, 0x49, 0x89, 0x04, 0x24, // SYS_ABI_VERSION -> [r12]
    0x31, 0xFF, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x49, 0x89, 0x44, 0x24,
    0x08, // SYS_EXIT(0) -> [r12+8]
    0x0F, 0x0B, // ud2 (offset 0x19)
];

/// Payload 6a (5 bytes): placed at `0x0000_7FFF_FFFF_E000`, jumps (`rel32`) to
/// `0x0000_7FFF_FFFF_FFF9`.
pub const PAYLOAD_NONCANON_JMP: &[u8] = &[0xE9, 0xF4, 0x1F, 0x00, 0x00];

/// Payload 6b (7 bytes): placed at offset `0xFF9` of page `0x0000_7FFF_FFFF_F000`
/// (`0x0000_7FFF_FFFF_FFF9..0x0000_8000_0000_0000`), executing `mov eax, 0; syscall`
/// so hardware delivers non-canonical `RCX = 0x0000_8000_0000_0000` to `arena_syscall_entry`.
pub const PAYLOAD_NONCANON_SYSCALL: &[u8] = &[0xB8, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x05];

// ---- P05 Ring 3 FPU/SIMD qualification payloads (in `.rodata`, test-exit only) ----

/// P05 Payload 1 (626 bytes): loads per-thread `MXCSR` (`+0x18`), x87 `ST(0)`
/// (`+0x20`), and all 16 registers `XMM0..XMM15` (`+0x100..+0x200`), then loops
/// zero-yield verifying every byte of `XMM0..XMM15`, `MXCSR`, and `ST(0)` on
/// every iteration across PIT preemption, followed by a `SYS_YIELD(2)` check.
pub const PAYLOAD_FPU_PREEMPT: &[u8] = &[
    0x49, 0x89, 0xFF, 0x41, 0x0F, 0xAE, 0x57, 0x18, 0x41, 0xDD, 0x47, 0x20, 0x66, 0x41, 0x0F, 0x6F,
    0x87, 0x00, 0x01, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0x8F, 0x10, 0x01, 0x00, 0x00, 0x66, 0x41,
    0x0F, 0x6F, 0x97, 0x20, 0x01, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0x9F, 0x30, 0x01, 0x00, 0x00,
    0x66, 0x41, 0x0F, 0x6F, 0xA7, 0x40, 0x01, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0xAF, 0x50, 0x01,
    0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0xB7, 0x60, 0x01, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0xBF,
    0x70, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0x87, 0x80, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F,
    0x6F, 0x8F, 0x90, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0x97, 0xA0, 0x01, 0x00, 0x00, 0x66,
    0x45, 0x0F, 0x6F, 0x9F, 0xB0, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0xA7, 0xC0, 0x01, 0x00,
    0x00, 0x66, 0x45, 0x0F, 0x6F, 0xAF, 0xD0, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0xB7, 0xE0,
    0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0xBF, 0xF0, 0x01, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F,
    0x87, 0x00, 0x02, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0x8F, 0x10, 0x02, 0x00, 0x00, 0x66, 0x41,
    0x0F, 0x7F, 0x97, 0x20, 0x02, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0x9F, 0x30, 0x02, 0x00, 0x00,
    0x66, 0x41, 0x0F, 0x7F, 0xA7, 0x40, 0x02, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0xAF, 0x50, 0x02,
    0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0xB7, 0x60, 0x02, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0xBF,
    0x70, 0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0x87, 0x80, 0x02, 0x00, 0x00, 0x66, 0x45, 0x0F,
    0x7F, 0x8F, 0x90, 0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0x97, 0xA0, 0x02, 0x00, 0x00, 0x66,
    0x45, 0x0F, 0x7F, 0x9F, 0xB0, 0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0xA7, 0xC0, 0x02, 0x00,
    0x00, 0x66, 0x45, 0x0F, 0x7F, 0xAF, 0xD0, 0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0xB7, 0xE0,
    0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0xBF, 0xF0, 0x02, 0x00, 0x00, 0x31, 0xC9, 0x49, 0x8B,
    0x84, 0xCF, 0x00, 0x01, 0x00, 0x00, 0x49, 0x3B, 0x84, 0xCF, 0x00, 0x02, 0x00, 0x00, 0x0F, 0x85,
    0x18, 0x01, 0x00, 0x00, 0x48, 0xFF, 0xC1, 0x48, 0x83, 0xF9, 0x20, 0x72, 0xE1, 0x41, 0x0F, 0xAE,
    0x5F, 0x30, 0x41, 0x8B, 0x47, 0x30, 0x41, 0x3B, 0x47, 0x18, 0x0F, 0x85, 0xFC, 0x00, 0x00, 0x00,
    0x41, 0xDD, 0x57, 0x28, 0x49, 0x8B, 0x47, 0x28, 0x49, 0x3B, 0x47, 0x20, 0x0F, 0x85, 0xEA, 0x00,
    0x00, 0x00, 0x49, 0xFF, 0x07, 0x49, 0x83, 0x7F, 0x08, 0x00, 0x0F, 0x84, 0x1C, 0xFF, 0xFF, 0xFF,
    0xB8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x66, 0x41, 0x0F, 0x7F, 0x87, 0x00, 0x02, 0x00, 0x00,
    0x66, 0x41, 0x0F, 0x7F, 0x8F, 0x10, 0x02, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0x97, 0x20, 0x02,
    0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0x9F, 0x30, 0x02, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0xA7,
    0x40, 0x02, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0xAF, 0x50, 0x02, 0x00, 0x00, 0x66, 0x41, 0x0F,
    0x7F, 0xB7, 0x60, 0x02, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x7F, 0xBF, 0x70, 0x02, 0x00, 0x00, 0x66,
    0x45, 0x0F, 0x7F, 0x87, 0x80, 0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0x8F, 0x90, 0x02, 0x00,
    0x00, 0x66, 0x45, 0x0F, 0x7F, 0x97, 0xA0, 0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0x9F, 0xB0,
    0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0xA7, 0xC0, 0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F,
    0xAF, 0xD0, 0x02, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0xB7, 0xE0, 0x02, 0x00, 0x00, 0x66, 0x45,
    0x0F, 0x7F, 0xBF, 0xF0, 0x02, 0x00, 0x00, 0x31, 0xC9, 0x49, 0x8B, 0x84, 0xCF, 0x00, 0x01, 0x00,
    0x00, 0x49, 0x3B, 0x84, 0xCF, 0x00, 0x02, 0x00, 0x00, 0x75, 0x31, 0x48, 0xFF, 0xC1, 0x48, 0x83,
    0xF9, 0x20, 0x72, 0xE5, 0x41, 0x0F, 0xAE, 0x5F, 0x30, 0x41, 0x8B, 0x47, 0x30, 0x41, 0x3B, 0x47,
    0x18, 0x75, 0x19, 0x41, 0xDD, 0x57, 0x28, 0x49, 0x8B, 0x47, 0x28, 0x49, 0x3B, 0x47, 0x20, 0x75,
    0x0B, 0x31, 0xFF, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B, 0x49, 0xC7, 0x47, 0x10,
    0x01, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05,
    0x0F, 0x0B,
];

/// P05 Payload 2 (167 bytes): dirties `MXCSR`, `ST(0)`, and all `XMM0..XMM15`
/// with secret non-zero bytes, then exits cleanly (`SYS_EXIT(0)`).
pub const PAYLOAD_FPU_DIRTY_EXIT: &[u8] = &[
    0x49, 0x89, 0xFF, 0x41, 0x0F, 0xAE, 0x57, 0x18, 0x41, 0xDD, 0x47, 0x20, 0x66, 0x41, 0x0F, 0x6F,
    0x87, 0x00, 0x01, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0x8F, 0x10, 0x01, 0x00, 0x00, 0x66, 0x41,
    0x0F, 0x6F, 0x97, 0x20, 0x01, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0x9F, 0x30, 0x01, 0x00, 0x00,
    0x66, 0x41, 0x0F, 0x6F, 0xA7, 0x40, 0x01, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0xAF, 0x50, 0x01,
    0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0xB7, 0x60, 0x01, 0x00, 0x00, 0x66, 0x41, 0x0F, 0x6F, 0xBF,
    0x70, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0x87, 0x80, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F,
    0x6F, 0x8F, 0x90, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0x97, 0xA0, 0x01, 0x00, 0x00, 0x66,
    0x45, 0x0F, 0x6F, 0x9F, 0xB0, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0xA7, 0xC0, 0x01, 0x00,
    0x00, 0x66, 0x45, 0x0F, 0x6F, 0xAF, 0xD0, 0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0xB7, 0xE0,
    0x01, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x6F, 0xBF, 0xF0, 0x01, 0x00, 0x00, 0x31, 0xFF, 0xB8, 0x01,
    0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B,
];

/// P05 Payload 3 (149 bytes): snapshots live initial `FCW` (`+0x00`), `FSW`
/// (`+0x02`), `MXCSR` (`+0x04`), and all `XMM0..XMM15` (`+0x10..+0x110`) before
/// touching any FPU/SIMD register, then exits (`SYS_EXIT(0)`).
pub const PAYLOAD_FPU_INSPECT_CLEAN: &[u8] = &[
    0x49, 0x89, 0xFF, 0x41, 0xD9, 0x3F, 0x41, 0xDD, 0x7F, 0x02, 0x41, 0x0F, 0xAE, 0x5F, 0x04, 0x66,
    0x41, 0x0F, 0x7F, 0x47, 0x10, 0x66, 0x41, 0x0F, 0x7F, 0x4F, 0x20, 0x66, 0x41, 0x0F, 0x7F, 0x57,
    0x30, 0x66, 0x41, 0x0F, 0x7F, 0x5F, 0x40, 0x66, 0x41, 0x0F, 0x7F, 0x67, 0x50, 0x66, 0x41, 0x0F,
    0x7F, 0x6F, 0x60, 0x66, 0x41, 0x0F, 0x7F, 0x77, 0x70, 0x66, 0x41, 0x0F, 0x7F, 0xBF, 0x80, 0x00,
    0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0x87, 0x90, 0x00, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0x8F,
    0xA0, 0x00, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0x97, 0xB0, 0x00, 0x00, 0x00, 0x66, 0x45, 0x0F,
    0x7F, 0x9F, 0xC0, 0x00, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0xA7, 0xD0, 0x00, 0x00, 0x00, 0x66,
    0x45, 0x0F, 0x7F, 0xAF, 0xE0, 0x00, 0x00, 0x00, 0x66, 0x45, 0x0F, 0x7F, 0xB7, 0xF0, 0x00, 0x00,
    0x00, 0x66, 0x45, 0x0F, 0x7F, 0xBF, 0x00, 0x01, 0x00, 0x00, 0x31, 0xFF, 0xB8, 0x01, 0x00, 0x00,
    0x00, 0x0F, 0x05, 0x0F, 0x0B,
];

/// P05 Payload 4 (19 bytes): executes SSE2 `movdqa xmm0, [rdi + 1]` on a
/// 16-byte-aligned `USER_DATA_VA` (unaligned operand `addr % 16 == 1`), which
/// raises a genuine Ring 3 SSE2 `#GP(0)` (vector 13) at `USER_CODE_VA`.
pub const PAYLOAD_FPU_FAULT_SSE_ALIGN: &[u8] = &[
    0x66, 0x0F, 0x6F, 0x47, 0x01, 0xBF, 0xAD, 0x0B, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F,
    0x05, 0x0F, 0x0B,
];

/// P05 Payload 5 (25 bytes): unmasks x87 zero-divide (`FCW = 0x037B`) and
/// executes `1.0 / 0.0; fwait` to trigger a genuine Ring 3 `#MF` (vector 16).
pub const PAYLOAD_FPU_FAULT_MF: &[u8] = &[
    0xD9, 0x2F, 0xDD, 0x47, 0x08, 0xDD, 0x47, 0x10, 0xDE, 0xF9, 0x9B, 0xBF, 0xAD, 0x0B, 0x00, 0x00,
    0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B,
];

/// P05 Payload 6 (18 bytes): executes VEX-encoded `vxorps xmm0, xmm0, xmm0`
/// (`C5 F8 57 C0`), which must trap `#UD` (vector 6) while `CR4.OSXSAVE == 0`.
pub const PAYLOAD_FPU_AVX_UD: &[u8] = &[
    0xC5, 0xF8, 0x57, 0xC0, 0xBF, 0xAD, 0x0B, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05,
    0x0F, 0x0B,
];
