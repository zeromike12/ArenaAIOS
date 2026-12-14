//! Audited x86-64 kernel context-switch and new-thread entry trampoline (P03).
//!
//! # ABI & Safety Contract
//!
//! 1. **`arena_switch_context(old_rsp_out: *mut u64, new_rsp: u64)`:**
//!    - Called strictly with interrupts masked (`IF = 0`), zero locks held
//!      (`sync::assert_can_switch()`), and `old_rsp_out` pointing to a valid,
//!      non-aliased `u64` slot in static `.bss` (`SAVED_RSPS`).
//!    - Pushes the 7 qwords matching [`crate::sched_core::SwitchFrame`]
//!      (`rflags, rbx, rbp, r12, r13, r14, r15`) on top of the `call`-pushed
//!      return `rip`, writes the resulting `RSP` to `*old_rsp_out`, switches
//!      `RSP = new_rsp`, pops the 7 qwords from the target stack, executes
//!      `cld` (guaranteeing `DF = 0` per SysV AMD64), and executes `ret` to
//!      resume the target thread's saved `rip`.
//!    - Because `IF = 0` on both entry and exit, interrupts are restored ONLY
//!      after returning to the resumed context:
//!      - Cooperative switch: dropping the caller's [`crate::sync::IrqGuard`]
//!        restores that thread's exact pre-switch `IF`.
//!      - Preempted thread: returning through `arena_trap_dispatch` ->
//!        `arena_common_trap_entry` restores ALL 15 GPRs from
//!        [`crate::idt::TrapFrame`] and executes `iretq`, atomically restoring
//!        the interrupted `RIP`, `CS`, `RFLAGS` (including original `IF` and
//!        `DF`), `RSP`, and `SS`.
//!      - New thread: `ret` enters `arena_thread_trampoline`, which calls
//!        `arena_thread_entry_rust` with exact SysV alignment (`RSP % 16 == 8`)
//!        and enables `IF = 1` before invoking `entry(arg)`.
//!
//! 2. **FPU / SIMD / Red-Zone Policy:**
//!    - `arena-kernel` targets `x86_64-unknown-none` (soft-float, no red zone),
//!      verified by `xtask::build::check_kernel_elf` (zero FPU/MMX/SSE/AVX
//!      instructions and zero negative `%rsp` red-zone references).
//!    - `CR0.TS = 1` is also enabled at runtime so any accidental FPU/SIMD
//!      instruction traps immediately with `#NM` (vector 7) until P05.

core::arch::global_asm!(
    r#"
    .section .text.context, "ax", @progbits

    .balign 16
    .global arena_switch_context
    .hidden arena_switch_context
    .type arena_switch_context, @function
arena_switch_context:
    # rdi = old_rsp_out (*mut u64)
    # rsi = new_rsp (u64, points to target SwitchFrame)
    pushfq
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov qword ptr [rdi], rsp
    mov rsp, rsi

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    popfq
    cld
    ret
    .size arena_switch_context, . - arena_switch_context

    .balign 16
    .global arena_thread_trampoline
    .hidden arena_thread_trampoline
    .type arena_thread_trampoline, @function
arena_thread_trampoline:
    # Entered via `ret` from `arena_switch_context` on a new thread's first run:
    #   rsp == stack_top (16-byte aligned!)
    #   r12 == entry_fn as u64
    #   r13 == arg (u64)
    #   rbp == 0 (clean frame terminator)
    #   IF  == 0, DF == 0
    # `call` pushes 8-byte return address -> `rsp % 16 == 8` (exact SysV ABI).
    mov rdi, r12
    mov rsi, r13
    call arena_thread_entry_rust
1:
    cli
    hlt
    jmp 1b
    .size arena_thread_trampoline, . - arena_thread_trampoline
    "#
);

extern "C" {
    /// Switch kernel execution stacks using [`crate::sched_core::SwitchFrame`].
    ///
    /// # Safety
    ///
    /// * Interrupts MUST be disabled (`IF = 0`) and zero locks may be held.
    /// * `old_rsp_out` must point to valid writable memory for the outgoing
    ///   thread's saved stack pointer and must not alias any live Rust `&mut`.
    /// * `new_rsp` must point to a valid, 16-byte-aligned-origin
    ///   [`crate::sched_core::SwitchFrame`] on a mapped writable stack.
    pub fn arena_switch_context(old_rsp_out: *mut u64, new_rsp: u64);
}

/// Return the static-PIE relocated address of `arena_thread_trampoline` via
/// RIP-relative `lea` (zero dynamic relocations).
pub fn thread_trampoline_addr() -> u64 {
    let addr: u64;
    // SAFETY: `arena_thread_trampoline` is a hidden static symbol in `.text.context`.
    unsafe {
        core::arch::asm!(
            "lea {addr}, [rip + arena_thread_trampoline]",
            addr = out(reg) addr,
            options(nomem, nostack, preserves_flags)
        );
    }
    addr
}
