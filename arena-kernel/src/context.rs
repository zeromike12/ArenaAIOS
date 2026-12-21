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

    .balign 16
    .global arena_user_thread_trampoline
    .hidden arena_user_thread_trampoline
    .type arena_user_thread_trampoline, @function
arena_user_thread_trampoline:
    # Entered via `ret` from `arena_switch_context` on a new Ring 3 user
    # thread's first dispatch:
    #   rsp == stack_top (16-byte aligned!)
    #   rbp == 0, IF == 0, DF == 0
    # Keeps `IF = 0` until `arena_enter_usermode` atomically enables `IF = 1`
    # on transition to CPL 3 via `iretq`.
    call arena_user_thread_entry_rust
1:
    cli
    hlt
    jmp 1b
    .size arena_user_thread_trampoline, . - arena_user_thread_trampoline

    .balign 16
    .global arena_enter_usermode
    .hidden arena_enter_usermode
    .type arena_enter_usermode, @function
arena_enter_usermode:
    # SysV AMD64 arguments:
    #   rdi = user_rip
    #   rsi = user_rsp
    #   rdx = user_arg (delivered to Ring 3 in rdi)
    # Preconditions: IF = 0, DF = 0, CR3 = user PML4, TSS.RSP0 / PER_CPU.kernel_rsp0
    # set to this thread's kernel stack top, GS_BASE = &PER_CPU,
    # KERNEL_GS_BASE = user gs_base, FS_BASE = user fs_base.
    #
    # Load USER_DS (0x1B) into DS and ES only; NEVER touch FS or GS so
    # IA32_FS_BASE and IA32_GS_BASE / IA32_KERNEL_GS_BASE remain intact.
    mov ax, 0x1b
    mov ds, ax
    mov es, ax

    # Construct hardware IRETQ frame:
    #   SS     = USER_DS (0x1B)
    #   RSP    = user_rsp (rsi)
    #   RFLAGS = USER_RFLAGS_INIT (0x202: IF=1, bit1=1, IOPL=0, AC=0)
    #   CS     = USER_CS (0x23)
    #   RIP    = user_rip (rdi)
    push 0x1b
    push rsi
    push 0x202
    push 0x23
    push rdi

    # Deliver `user_arg` in `rdi` and zero all other user-visible GPRs so zero
    # kernel pointers or stack contents leak into Ring 3.
    mov rdi, rdx
    xor eax, eax
    xor ebx, ebx
    xor ecx, ecx
    xor edx, edx
    xor esi, esi
    xor ebp, ebp
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    xor r12d, r12d
    xor r13d, r13d
    xor r14d, r14d
    xor r15d, r15d

    swapgs
    iretq
    .size arena_enter_usermode, . - arena_enter_usermode
    "#
);

// Pin assembly immediate constants against architectural definitions.
const _: () = assert!(crate::cpu::USER_DS == 0x1B);
const _: () = assert!(crate::cpu::USER_CS == 0x23);
const _: () = assert!(arena_abi::syscall::USER_RFLAGS_INIT == 0x0202);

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

    /// Transition atomically from Ring 0 into Ring 3 at `(user_rip, user_rsp)`
    /// with `rdi = user_arg` and all other user-visible GPRs zeroed. Never returns.
    ///
    /// # Safety
    ///
    /// * Interrupts MUST be disabled (`IF = 0`) and zero locks may be held.
    /// * `CR3` must hold the target user address space's validated PML4.
    /// * `TSS.RSP0` and `PER_CPU.kernel_rsp0` must hold this thread's 16-byte-
    ///   aligned guarded Ring 0 kernel stack top.
    /// * `IA32_GS_BASE` must equal `&PER_CPU`, `IA32_KERNEL_GS_BASE` must hold
    ///   this thread's validated canonical user `gs_base`, and `IA32_FS_BASE`
    ///   must hold this thread's validated canonical user `fs_base`.
    /// * `user_rip` and `user_rsp` must be validated canonical lower-half user
    ///   addresses.
    pub fn arena_enter_usermode(user_rip: u64, user_rsp: u64, user_arg: u64) -> !;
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

/// Return the static-PIE relocated address of `arena_user_thread_trampoline`
/// via RIP-relative `lea` (zero dynamic relocations).
#[allow(dead_code)]
pub fn user_thread_trampoline_addr() -> u64 {
    let addr: u64;
    // SAFETY: `arena_user_thread_trampoline` is a hidden static symbol in `.text.context`.
    unsafe {
        core::arch::asm!(
            "lea {addr}, [rip + arena_user_thread_trampoline]",
            addr = out(reg) addr,
            options(nomem, nostack, preserves_flags)
        );
    }
    addr
}
