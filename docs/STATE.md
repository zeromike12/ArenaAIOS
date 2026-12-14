# Project state — P01 CPU Tables, Exceptions, and Interrupts

Date: 2026-12-14
Status: READY_FOR_REVIEW (P01 CPU Tables, Exceptions, and Interrupts — C reviews independently, M accepts; P02 not started)
Accepted phase: P00 Foundation (authoritative mainline `main` @ `a36cb8105187c155c3e51c3dbfb1f4842d48d9d8`, CI run [49203602749](https://github.com/zeromike12/ArenaAIOS/actions/runs/49203602749))
Accepted source SHA: `a36cb8105187c155c3e51c3dbfb1f4842d48d9d8`
Current candidate branch: `arena/p01-cpu-tables-interrupts`
Tested implementation SHA: `54a2b95edd6879ce2589284164cf9ed854a6f596`
Proposed next phase: P02 — Physical and virtual memory (only after C review and M acceptance; see `docs/P02-HANDOFF.md`)

## Summary of P01 implementation

1. **Kernel-owned CPU tables (`arena-kernel/src/cpu.rs`, `cpu_tables.rs`, `arch.rs`):**
   - Pure, `#![forbid(unsafe_code)]`, host-tested encoders for 64-bit code/data GDT descriptors (`KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`), 16-byte 64-bit TSS descriptor (`KERNEL_TSS_SELECTOR = 0x18`), 104-byte `Tss64` with compile-time Intel SDM offset assertions, `DescriptorTablePointer`, and IST stack bounds/alignment helpers.
   - Replaces inherited UEFI GDT/TSS deliberately via `lgdt`, 64-bit far return (`retfq`), `ds`/`es`/`ss`/`fs`/`gs` reload, and `ltr`.
   - Dedicated 16 KiB 16-byte-aligned static `.bss` `DOUBLE_FAULT_STACK` bound to `TSS.IST1` (`DOUBLE_FAULT_IST_INDEX = 1`).

2. **256-entry IDT, entry stubs, and exception handling (`arena-kernel/src/idt.rs`, `traps.rs`, `test_probes.rs`):**
   - Pure host-tested `IdtEntry` bitfield encoders, 22-qword (`176`-byte) `TrapFrame` layout, error-code vector classification (`8, 10, 11, 12, 13, 14, 17, 21, 29, 30`), and SysV AMD64 stack-alignment checks.
   - 256 fixed-stride (16-byte) static-PIE assembly stubs in `.text.trap_stubs` (zero extra dynamic relocations), common 15-GPR save/restore, `cld`, exact `rsp % 16 == 8` at `arena_trap_dispatch`, and `iretq` return.
   - Vector 8 (`#DF`) bound to `IST1`; all 256 vectors installed as Present DPL 0 64-bit Interrupt Gates (`0x8E`).
   - Structured serial diagnostics (`ARENAOS-KERNEL-EXCEPTION vector=... name=... error=... rip=... rsp=... rflags=... cs=... ss=... cr2=... handler_rsp=... ist_active=...`) and fail-closed containment guarded by an atomic fatal-reentrancy latch (`IN_FATAL_EXCEPTION`).
   - All test-only exception triggers and recovery probes (`test_probes.rs`) are gated strictly behind `feature = "test-exit"` and verified absent from `arenaos.img` by `xtask::purity`.

3. **Interrupt controller, periodic timer, and interrupt-driven idle (`arena-kernel/src/pic_pit.rs`, `timer.rs`, `runtime.rs`, ADR-0007, ADR-0005):**
   - Selected remapped dual 8259A PIC (vectors `32..47`, all lines masked except IRQ 0, explicit OCW3 ISR spurious IRQ 7/15 handling) + 8254 PIT Channel 0 Mode 2 rate generator (~100 Hz, `divisor = 11932`), documented in `docs/decisions/ADR-0007-pic-pit-timer.md`.
   - Interrupts stay masked (`IF = 0`) until GDT, TSS/IST1, IDT, PIC, and PIT are fully configured.
   - Production `normal_boot` enables `IF = 1`, waits via `hlt` for live timer ticks, emits `ARENAOS-KERNEL-IDLE ... if=1 ticks=... controller=pic8259 timer=pit8254 state=interrupt-idle`, and remains resident emitting `ARENAOS-KERNEL-HEARTBEAT` as monotonic ticks advance (ADR-0005 amended).

4. **Verification, regressions, and P00 invariant preservation (`arena-abi`, `arena-boot`, `arena-kernel/src/guest.rs`, `xtask`, `.github/workflows/product.yml`):**
   - All 13 P00 guest assertions run before `init_cpu_and_interrupts()` mutates static `.bss` tables so `handoff-image-identity` continues verifying the pristine loaded-image SHA-256 window unchanged.
   - Added 5 P01 guest assertions (`cpu-gdt-tss-installed`, `cpu-idt-installed`, `exception-recoverable-bp`, `exception-error-code-gp`, `timer-periodic-ticks` -> 18/18 total in `q`) plus 2 dedicated negative containment boots: `x0` (fatal `#UD` containment, status 63) and `x1` (genuine hardware non-canonical stack `#SS` -> `#DF` escalation with IST1 stack switch `ist_active=1`, status 63).
   - Local qualification on `54a2b95edd6879ce2589284164cf9ed854a6f596` (`dirty=false`): `cargo fmt --check`, host + target Clippy, 108/108 workspace host unit tests, `quick` (`3336 ms`), `guest` (`23683 ms`, boot `3668 ms`), `accept --mode full` (`133576 ms`, all 11 cases PASS/EXPECTED), and independent archive verification (`383` manifest entries) all PASS.

## Open decisions

- License selection (pending M).
- Reference physical hardware and KVM/hardware qualification cadence for later phases (current evidence is TCG-only).
- Access/merge policy for `main` (M retains merge authority; C retains independent review authority; PR opened from `arena/p01-cpu-tables-interrupts`, not self-merged).
