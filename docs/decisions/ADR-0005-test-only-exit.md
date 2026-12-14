# ADR-0005 — Test-only termination via a separate image, never in the product

- **Status:** accepted (P00)
- **Context:** Guest tests must end with a machine-verifiable status, but the
  product image must have a normal boot behaviour that does not depend on a
  test device. A kernel that exits via QEMU's `isa-debug-exit` in production
  would be a fake.
- **Decision:**
  - The normal product image (`arenaos.img`, kernel built **without** the
    `test-exit` feature) never references the exit port. It validates, prints
    `ARENAOS-KERNEL-IDLE`, and stays resident (`hlt` loop with `IF = 0`).
  - Qualification, hang, panic and fault images are built with `test-exit`
    and are distinct artifacts with distinct hashes. Only they may terminate
    through `isa-debug-exit`.
  - `variant::cross_check` refuses a handoff behaviour the binary was not built
    for, in both directions (`behavior-not-normal`, `behavior-not-qualify`, …).
  - `xtask` asserts on the built binaries that the production kernel contains
    no test marker strings and no `test_exit` symbol.
- **Consequences:** evidence for the normal image is "resident, stopped by the
  runner deadline, and emitted no test strings", which is a weaker-looking but
  honest claim; the qualification image proves the same boot path plus the
  suite. Both are reported separately in `summary.json` (`family=normal` vs
  `family=qualify`).
- **Reconsideration trigger:** P01 introduces real interrupt-driven idle; the
  normal path then becomes "idle loop with interrupts enabled", still without
  any test device.

