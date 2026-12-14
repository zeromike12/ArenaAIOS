# ADR-0005 — Test-only termination via a separate image, never in the product

- **Status:** accepted (P00), amended for P01 interrupt-driven idle
- **Context:** Guest tests must end with a machine-verifiable status, but the
  product image must have a normal boot behaviour that does not depend on a
  test device. A kernel that exits via QEMU's `isa-debug-exit` in production
  would be a fake.
- **Decision:**
  - The normal product image (`arenaos.img`, kernel built **without** the
    `test-exit` feature) never references the exit port, never compiles in
    test-only exception triggers or recovery hooks, and never emits test
    markers. After validating the handoff and installing its kernel-owned
    GDT/TSS/IDT, 8259A PIC, and 8254 PIT timer, it enables interrupts (`IF = 1`),
    waits via `hlt` for real hardware timer ticks, emits `ARENAOS-KERNEL-IDLE`
    (`if=1 state=interrupt-idle`) with live tick state, and remains resident in
    an interrupt-driven `hlt` idle loop emitting bounded
    `ARENAOS-KERNEL-HEARTBEAT` status lines as monotonic timer ticks advance.
  - Qualification, hang, panic, handoff-fault, fatal-exception, and
    double-fault probe images are built with `test-exit` and are distinct
    artifacts with distinct hashes. Only they may terminate through
    `isa-debug-exit` or install test-only exception probes/triggers.
  - `variant::cross_check` refuses a handoff behaviour the binary was not built
    for, in every direction (`behavior-not-normal`, `behavior-not-qualify`, …).
  - `xtask::purity` asserts on the built binaries that the production kernel
    contains no test marker strings, no `test_exit` symbol, no qualification
    boot symbols, and no test-only exception trigger/recovery symbols.
- **Consequences:** evidence for the normal image is now stronger than P00's
  parked halt: it proves the production kernel installed its CPU tables,
  received real hardware timer interrupts with `IF = 1`, advanced monotonic
  ticks across `ARENAOS-KERNEL-IDLE` and `ARENAOS-KERNEL-HEARTBEAT`, remained
  resident until the runner deadline without using any test exit device, and
  emitted no test markers. The qualification and negative images prove the same
  core paths plus explicit assertions and fault containment. All families are
  reported separately in `summary.json`.
- **Reconsideration trigger:** when P03 introduces a real kernel thread
  scheduler or P07 introduces an init service, update the normal residency
  evidence contract to reflect scheduled execution while keeping `isa-debug-exit`
  strictly out of production images.

