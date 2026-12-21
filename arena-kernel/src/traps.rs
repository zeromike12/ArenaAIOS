//! 256-entry IDT assembly entry stubs and Rust exception/IRQ dispatcher.
//!
//! # ABI and stack-alignment invariants
//!
//! * All 256 stubs live in a contiguous, 16-byte-strided block
//!   (`[arena_trap_stubs_start, arena_trap_stubs_end)`), giving zero dynamic
//!   relocations in the static-PIE ELF.
//! * Vectors without a CPU-pushed error code push a synthetic `0` so every
//!   stub delivers the identical 22-qword (`176`-byte) [`TrapFrame`].
//! * `arena_common_trap_entry` saves all 15 GPRs, executes `cld` (System V
//!   AMD64 requires `DF = 0` at callee entry), passes `rsp` as `rdi`
//!   (`&mut TrapFrame`), and calls `arena_trap_dispatch` with `rsp % 16 == 8`
//!   (since hardware 16-byte-aligns `rsp` before pushing the 5-qword frame and
//!   `176 % 16 == 0`).
//! * On return, all 15 GPRs are restored, `vector`/`error_code` are popped
//!   (`add rsp, 16`), and `iretq` atomically restores `RIP`, `CS`, `RFLAGS`
//!   (including the interrupted code's `DF` and `IF`), `RSP`, and `SS`.
//! * Unexpected CPU exceptions emit structured serial diagnostics and fail
//!   closed via a reentrancy latch (`IN_FATAL_EXCEPTION`) so secondary faults
//!   cannot cause uncontrolled recursion or silent triple-fault resets.

use crate::arch;
use crate::cpu::addr_in_stack;
use crate::cpu_tables;
use crate::idt::{
    exception_name, vector_uses_cr2, TrapFrame, IDT_ENTRIES, TRAP_STUB_STRIDE, VEC_DF, VEC_PF,
    VEC_PIC_SPURIOUS_MASTER, VEC_PIC_SPURIOUS_SLAVE, VEC_TIMER,
};
use crate::runtime;
use crate::sched_core::UserFaultInfo;
use crate::serial;
use crate::timer;
use arena_abi::marker;
use core::sync::atomic::{AtomicBool, Ordering};

/// Reentrancy guard preventing recursive exception storms on fatal faults.
static IN_FATAL_EXCEPTION: AtomicBool = AtomicBool::new(false);

core::arch::global_asm!(
    r#"
    .section .text.trap_stubs, "ax", @progbits

    .macro arena_stub_noerr vec
        .balign 16
        push 0
        push \vec
        jmp arena_common_trap_entry
    .endm

    .macro arena_stub_err vec
        .balign 16
        push \vec
        jmp arena_common_trap_entry
    .endm

    .balign 16
    .global arena_trap_stubs_start
    .hidden arena_trap_stubs_start
arena_trap_stubs_start:
    arena_stub_noerr 0
    arena_stub_noerr 1
    arena_stub_noerr 2
    arena_stub_noerr 3
    arena_stub_noerr 4
    arena_stub_noerr 5
    arena_stub_noerr 6
    arena_stub_noerr 7
    arena_stub_err   8
    arena_stub_noerr 9
    arena_stub_err   10
    arena_stub_err   11
    arena_stub_err   12
    arena_stub_err   13
    arena_stub_err   14
    arena_stub_noerr 15
    arena_stub_noerr 16
    arena_stub_err   17
    arena_stub_noerr 18
    arena_stub_noerr 19
    arena_stub_noerr 20
    arena_stub_err   21
    arena_stub_noerr 22
    arena_stub_noerr 23
    arena_stub_noerr 24
    arena_stub_noerr 25
    arena_stub_noerr 26
    arena_stub_noerr 27
    arena_stub_noerr 28
    arena_stub_err   29
    arena_stub_err   30
    arena_stub_noerr 31

    .set _arena_vec, 32
    .rept 224
        arena_stub_noerr _arena_vec
        .set _arena_vec, _arena_vec + 1
    .endr

    .balign 16
    .global arena_trap_stubs_end
    .hidden arena_trap_stubs_end
arena_trap_stubs_end:

    .balign 16
    .global arena_common_trap_entry
    .hidden arena_common_trap_entry
    .type arena_common_trap_entry, @function
arena_common_trap_entry:
    # Conditional `swapgs` iff the trap originated in Ring 3 (`(saved_cs & 3) == 3`).
    # At this point: [rsp+0]=vector, [rsp+8]=error_code, [rsp+16]=rip, [rsp+24]=cs.
    test qword ptr [rsp + 24], 3
    jz 1f
    swapgs
1:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    cld
    mov rdi, rsp
    call arena_trap_dispatch

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16

    # Conditional `swapgs` iff returning to Ring 3 (`(saved_cs & 3) == 3`).
    # At this point: [rsp+0]=rip, [rsp+8]=cs, [rsp+16]=rflags, [rsp+24]=rsp, [rsp+32]=ss.
    test qword ptr [rsp + 8], 3
    jz 2f
    swapgs
2:
    iretq
    .size arena_common_trap_entry, . - arena_common_trap_entry
    "#
);

/// Read the relocated start and end addresses of the 256-stub block via
/// RIP-relative `lea` (zero dynamic relocations in static PIE).
pub fn stub_table_bounds() -> (u64, u64) {
    let start: u64;
    let end: u64;
    // SAFETY: `arena_trap_stubs_start` and `arena_trap_stubs_end` are hidden
    // static symbols emitted in `.text.trap_stubs` above.
    unsafe {
        core::arch::asm!(
            "lea {start}, [rip + arena_trap_stubs_start]",
            "lea {end}, [rip + arena_trap_stubs_end]",
            start = out(reg) start,
            end = out(reg) end,
            options(nomem, nostack, preserves_flags)
        );
    }
    (start, end)
}

/// Install the kernel-owned 256-entry IDT targeting the assembly trap stubs.
pub fn init_idt() {
    let (start, end) = stub_table_bounds();
    let expected_span = (IDT_ENTRIES as u64) * TRAP_STUB_STRIDE;
    if end.wrapping_sub(start) != expected_span {
        runtime::fault_fail("idt-stub-stride-mismatch");
    }
    cpu_tables::init_idt(start);
}

/// Primary Rust trap/interrupt entry point invoked by `arena_common_trap_entry`.
///
/// # Safety
///
/// Called exclusively from `arena_common_trap_entry` with `frame` pointing to a
/// valid, 16-byte-aligned [`TrapFrame`] on the current stack, `DF = 0`, and
/// `IF = 0` (Interrupt Gate entry).
#[no_mangle]
pub unsafe extern "C" fn arena_trap_dispatch(frame: &mut TrapFrame) {
    // Guarantee `RFLAGS.AC = 0` inside every trap/IRQ/exception handler when
    // `CR4.SMAP` is active (even if preempted or faulted inside `usermem`).
    crate::usermem::clac_if_smap();

    let vec = (frame.vector & 0xff) as u8;

    // 1. Hardware timer IRQ (8254 PIT Channel 0 -> PIC IRQ 0 -> vector 32).
    //    Enter IRQ depth (forbidding any MM/heap access), increment ticks and
    //    acknowledge the master PIC EOI ONCE before any switch, advance
    //    scheduler deadlines/slices, leave IRQ depth (IF still 0), and
    //    preempt if required. On return, `arena_common_trap_entry` restores
    //    ALL 15 GPRs and executes `iretq`.
    if vec == VEC_TIMER {
        crate::sync::irq_enter();
        timer::handle_timer_irq();
        let need_preempt = crate::sched::on_timer_tick();
        crate::sync::irq_exit();
        if need_preempt {
            crate::sched::preempt_current();
        }
        return;
    }

    // 2. Spurious 8259A PIC interrupts (IRQ 7 / vector 39, IRQ 15 / vector 47).
    if (vec == VEC_PIC_SPURIOUS_MASTER || vec == VEC_PIC_SPURIOUS_SLAVE)
        && timer::handle_spurious_if_needed(vec)
    {
        return;
    }

    // 3. Ring 0 `usermem` `#PF` exception-fixup recovery (production path):
    //    recovers only exact registered user-copy instructions without kernel
    //    panic, clearing `RFLAGS.AC` in the saved frame before returning.
    if vec == VEC_PF && (frame.cs & 3) == 0 {
        if let Some(fixup_rip) = crate::usermem::lookup_fixup(frame.rip) {
            frame.rip = fixup_rip;
            frame.rflags &= !(1 << 18);
            return;
        }
    }

    // 4. Ring 3 user-mode fault containment (production path): terminate the
    //    offending user thread cleanly with `ThreadExitStatus::Faulted` while
    //    leaving the kernel and all sibling threads alive and responsive.
    //    `#DF` (vector 8) always escalates to the fatal kernel path.
    if vec != VEC_DF && (frame.cs & 3) == 3 {
        let cr2 = if vec == VEC_PF { arch::read_cr2() } else { 0 };
        crate::sched::fault_current_user_thread(UserFaultInfo {
            vector: vec,
            error_code: frame.error_code,
            cr2,
            rip: frame.rip,
        });
    }

    // 5. Test-only recoverable exception probes (COMPLETELY ABSENT from
    //    production builds without `test-exit`).
    #[cfg(feature = "test-exit")]
    if crate::test_probes::try_handle_recoverable(frame) {
        return;
    }

    // 4. Unexpected / fatal CPU exception or unexpected interrupt vector:
    //    fail closed without uncontrolled recursion or silent reset.
    arch::cli();
    if IN_FATAL_EXCEPTION.swap(true, Ordering::AcqRel) {
        arch::halt_forever();
    }

    let name = exception_name(vec);
    let cr2 = if vector_uses_cr2(vec) {
        arch::read_cr2()
    } else {
        0
    };
    let handler_rsp = arch::read_rsp();
    let (ist1_bottom, ist1_top) = cpu_tables::ist1_bounds();
    let ist_active = addr_in_stack(handler_rsp, ist1_bottom, ist1_top);

    serial::print(marker::KERNEL_EXCEPTION);
    serial::kv("vector", vec as u64);
    serial::print(" name=");
    serial::print(name);
    serial::kv_hex("error", frame.error_code);
    serial::kv_hex("rip", frame.rip);
    serial::kv_hex("rsp", frame.rsp);
    serial::kv_hex("rflags", frame.rflags);
    serial::kv_hex("cs", frame.cs);
    serial::kv_hex("ss", frame.ss);
    serial::kv_hex("cr2", cr2);
    serial::kv_hex("handler_rsp", handler_rsp);
    serial::kv("ist_active", ist_active as u64);
    serial::print("\n");

    runtime::exception_fatal(vec, name);
}
