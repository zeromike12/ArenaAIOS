# Project state — P01 CPU Tables, Exceptions, and Interrupts

Date: 2026-12-14
Status: IN_PROGRESS (P01 authorized by M/C; active implementation on `arena/p01-cpu-tables-interrupts`)
Accepted phase: P00 Foundation (authoritative mainline `main` @ `a36cb8105187c155c3e51c3dbfb1f4842d48d9d8`, CI run [49203602749](https://github.com/zeromike12/ArenaAIOS/actions/runs/49203602749))
Accepted source SHA: `a36cb8105187c155c3e51c3dbfb1f4842d48d9d8`
Current authorized phase: P01 — CPU Tables, Exceptions and Interrupts (`arena/p01-cpu-tables-interrupts`)
Proposed next phase: P02 — Physical and virtual memory (only after P01 review and M acceptance)

## Accepted P00 baseline verification

Before making substantive P01 changes, the accepted P00 baseline (`a36cb8105187c155c3e51c3dbfb1f4842d48d9d8`) was verified locally in the Antigravity Ubuntu 24.04 environment (`rustc 1.100.1`, QEMU `8.2.2`, OVMF `ad23261d43116abc3747d59a7837fbf578c9586a8993f4eeba064cd07eccb083`, explicit TCG):

- `./tools/bootstrap.sh && ./tools/doctor.sh`: `OK` (`bootstrap` 19 s).
- `cargo xtask doctor`: `OK`.
- `cargo xtask test --lane quick`: `PASS` (`9754 ms`, 90 workspace host unit tests, formatting, Clippy, production purity).
- `cargo xtask test --lane guest`: `PASS` (`19304 ms`, guest boot `3817 ms`, 13/13 P00 guest assertions).

## Active P01 scope

1. **Kernel-owned CPU tables:** 64-bit GDT (`KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`, 64-bit TSS descriptor `0x18`), 64-bit TSS loaded via `ltr`, dedicated 16-byte-aligned IST1 stack (`16 KiB`) for `#DF` double-fault containment, deliberate segment/CS/TR reload replacing firmware descriptors.
2. **256-entry IDT and exception handling:** fixed-stride static-PIE entry stubs covering error-code and no-error-code vectors, full GPR preservation, `cld`, exact SysV AMD64 stack alignment, structured serial diagnostics (`vector`, `name`, `error`, `rip`, `rsp`, `rflags`, `cs`, `ss`, `cr2`, `ist_active`), fail-closed fatal containment without recursion/reset, and `test-exit`-gated recoverable (`#BP`, `#GP` error-code) and hardware `#DF`/IST qualification.
3. **Interrupt controller and periodic timer (ADR-0007):** remapped legacy 8259A PIC (vectors `32..47`, all IRQs masked except IRQ 0, explicit spurious IRQ 7/15 handling and EOI) and 8254 PIT Channel 0 (~100 Hz periodic ticks), monotonic tick progression, and interrupt-driven normal idle loop (ADR-0005 update).
4. **P00 invariant preservation:** loaded-image SHA-256 verification executes before mutable kernel tables modify `.bss`/`.data`; firmware page tables and boot allocations remain untouched; production purity and all P00 regression cases remain enforced.

## Open decisions

- License selection (pending M).
- Reference physical hardware and KVM/hardware qualification cadence for later phases (current evidence is TCG-only).
- Access/merge policy for `main` (M retains merge authority; C retains independent review authority).
