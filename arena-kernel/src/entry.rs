//! Kernel entry shim.
//!
//! Rust cannot express "entered with `rdi` + a pre-set `rsp` and no return
//! address", so the first instructions are a tiny bit of assembly that:
//!
//! 1. masks interrupts and clears the direction flag (the System V ABI
//!    requires DF = 0; no code may assume firmware left it clear),
//! 2. aligns `rsp` to 16 bytes and subtracts 8 so the `call` into
//!    `kernel_main` presents the standard SysV frame,
//! 3. forwards the handoff pointer in `rdi` as the first SysV argument,
//! 4. never returns (`hlt` loop if `kernel_main` ever did).
//!
//! `extern "C"` matches the SysV AMD64 ABI used by `x86_64-unknown-none`.

core::arch::global_asm!(
    r#"
    .section .text._start, "ax", @progbits
    .global _start
    .type _start, @function
_start:
    cli
    cld
    and rsp, -16
    sub rsp, 8
    call kernel_main
1:
    hlt
    jmp 1b
    .size _start, . - _start
    "#
);

extern "C" {
    /// Provided by `main.rs`.
    fn kernel_main(handoff: u64) -> !;
}
