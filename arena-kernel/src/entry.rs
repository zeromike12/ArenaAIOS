//! Kernel entry shim.
//!
//! Rust cannot express "entered with `rdi` + a pre-set `rsp` and no return
//! address", so the first instructions are a tiny bit of assembly that:
//!
//! 1. masks interrupts and clears the direction flag (the System V ABI
//!    requires DF = 0; no code may assume firmware left it clear),
//! 2. aligns `rsp` to 16 bytes so `call kernel_main` (which pushes an 8-byte
//!    return address) delivers exact SysV AMD64 entry alignment (`rsp % 16 == 8`),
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
    call kernel_main
1:
    hlt
    jmp 1b
    .size _start, . - _start
    "#
);
