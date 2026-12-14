# ADR-0007 — Remapped 8259A PIC and 8254 PIT timer for P01

- **Status:** proposed (P01)
- **Context:** P01 requires a kernel-owned interrupt controller and periodic
  hardware timer so ArenaOS transitions from a permanently parked `cli; hlt`
  kernel into an interrupt-driven kernel with monotonic timer ticks and
  interrupt-enabled idle execution. At P01, the kernel still executes on
  inherited UEFI identity page tables (P02 builds kernel-owned page tables),
  runs single-CPU (`-smp 1`) on QEMU `-machine pc,accel=tcg`, and has no ACPI
  MADT parser or external dependencies.
- **Constraints:**
  - Must not rely on MMIO page-table attributes or unverified MMIO mappings
    inherited from UEFI firmware before P02 establishes kernel page tables.
  - Must not require ACPI AML/MADT parsing or third-party crates.
  - Must remap hardware IRQs cleanly away from x86 CPU exception vectors
    (`0..31`), mask all unused IRQ lines by default (fail-closed), handle
    spurious IRQs without false EOIs, and deliver reliable periodic ticks under
    QEMU TCG without long calibration loops.
  - Must not build multiple redundant controller implementations.
- **Alternatives:**
  1. **Local APIC + I/O APIC + LAPIC Timer:** requires mapping or assuming UEFI
     identity-mapped UC MMIO at `0xFEE0_0000` / `0xFEC0_0000`, parsing ACPI
     MADT (or hardcoding APIC addresses without verification), calibrating the
     LAPIC timer against a reference clock (PIT or ACPI PM timer), and still
     masking the legacy 8259A PIC first. Unjustified complexity and MMIO
     risk before P02 virtual memory and ACPI parsing exist.
  2. **HPET (High Precision Event Timer):** requires ACPI HPET table discovery
     and MMIO mapping before P02 page tables exist.
  3. **Remapped dual 8259A PIC + 8254 PIT Channel 0 (Mode 2 rate generator)** —
     **chosen**.
- **Decision:**
  - Initialize the master (`0x20`/`0x21`) and slave (`0xA0`/`0xA1`) 8259A PICs
    with ICW1–ICW4, remapping IRQ 0–7 to IDT vectors `32..39` (`0x20..0x27`)
    and IRQ 8–15 to IDT vectors `40..47` (`0x28..0x2F`).
  - Mask all 16 IRQ lines (`0xFF` on both master and slave) during
    initialization; unmask **only** IRQ 0 (`0xFE` on master, `0xFF` on slave)
    after the IDT, handlers, and PIT are configured and before enabling `IF`.
  - Program 8254 PIT Channel 0 (`0x43` command `0x34`: channel 0, lobyte/hibyte,
    mode 2 rate generator, binary) with divisor `11932` (`1_193_182 / 100 ≈
    100 Hz`, ~10 ms nominal period) written to port `0x40`.
  - Handle IRQ 0 (vector 32) by incrementing a monotonic `AtomicU64` tick
    counter (`Ordering::Relaxed`/`Release`) and sending non-specific EOI
    (`0x20`) to the master PIC (`0x20`).
  - Handle spurious IRQ 7 (vector 39) and IRQ 15 (vector 47) by reading the
    In-Service Register (OCW3 `0x0B`): for spurious IRQ 7, send no EOI; for
    spurious IRQ 15, send EOI only to master (`0x20`), never slave (`0xA0`).
- **Consequences:**
  - Zero MMIO dependencies; works deterministically on inherited UEFI page
    tables without modifying CR3 or touching ACPI tables.
  - Pure port-I/O and PIC/PIT encoding logic is host-testable in
    `arena_kernel` (`#![forbid(unsafe_code)]`).
  - Single-CPU only; no SMP IPI support, no MSI/MSI-X, and TCG tick cadence is
    subject to emulator scheduling jitter (no real-time wall-clock precision is
    claimed in P01).
  - Kept behind narrow internal interfaces (`pic`, `pit`, `timer::ticks()`) so
    later phases can swap in LAPIC/IOAPIC/TSC without rewriting exception
    handling or kernel callers.
- **Affected interfaces and tests:**
  - `arena-abi/src/ports.rs`: PIC (`0x20`, `0x21`, `0xA0`, `0xA1`), PIT (`0x40`,
    `0x43`), and I/O wait (`0x80`) port constants.
  - `arena-kernel`: pure PIC/PIT configuration encoders + host unit tests;
    guest tests `timer-periodic-ticks` and production `normal` interrupt-driven
    idle verification.
- **Reconsideration trigger:**
  - P03 (monotonic clock precision / preemption tuning), P22 (SMP/AP startup
    and IPIs), or P26 (physical reference hardware where legacy 8259A PIC may
    be absent or routed through IOAPIC): supersede with ACPI MADT discovery,
    LAPIC + I/O APIC, and TSC/HPET/LAPIC timer, masking the 8259A PIC cleanly.
