# P01 Engineering Handoff — CPU Tables, Traps, and Interrupts

Status: Prerequisite gate (`P00 Foundation`) is `READY_FOR_REVIEW`; begin P01 only after C review and M acceptance.

## 1. Entry machine state handed off by P00

When `arena-kernel::_start` receives control from `arena-boot`:

- **Execution mode:** 64-bit long mode, identity-mapped via UEFI's active `CR3` paging structures (the kernel does not build its own page tables yet; that belongs to P02).
- **Interrupts:** `RFLAGS.IF = 0` (`cli` executed by loader and reinforced in `_start`), firmware watchdog disabled, no IDT installed (`lidt` never executed), legacy PIC / APIC not yet reconfigured.
- **Relocated memory regions (`EfiLoaderData`, type `2`):**
  - `BootInfo` handoff page (`rdi` -> `0x100` bytes validated at entry via `arena_abi::validate::validate`).
  - Relocated static-PIE kernel window `[kernel.load_address, kernel.load_address + kernel.image_size)` containing 3 page-disjoint `PT_LOAD` segments (`R E`, `R`, `RW` + `PT_DYNAMIC`), already verified via `window_sha256`.
  - Kernel stack `[kernel.stack_top - kernel.stack_size, kernel.stack_top)` (`KERNEL_STACK_SIZE = 96 KiB`, 16-byte aligned at `kernel_main`).
  - Loader arena containing `memory_map.entries` (`MemoryDescriptor[]`) and `kernel.segments` (`SegmentRecord[8]`).
- **Firmware memory discipline:** `EfiBootServicesData` and `EfiBootServicesCode` were never freed before `ExitBootServices`. In P01, the kernel must treat `BootInfo`, the relocated kernel window, the active stack, the loader arena, ACPI tables, and GOP MMIO as reserved — only P02 constructs the frame allocator over `EfiConventionalMemory`.

## 2. P01 Scope (`docs/ROADMAP.md`)

Implement minimal, fail-closed CPU control structures and exception/interrupt foundations:

1. **GDT & TSS:**
   - Replace firmware descriptors with kernel-owned 64-bit GDT (kernel code/data selectors, TSS descriptor loaded with `ltr`).
   - Provide at least one dedicated **IST** stack (e.g., for `#DF` double fault) sized cleanly and mapped in static kernel `.bss` or boot-time owned memory.
2. **IDT & exception handlers:**
   - Load a 256-entry 64-bit IDT covering CPU exceptions (`#DE` `0`, `#NMI` `2`, `#BP` `3`, `#UD` `6`, `#DF` `8`, `#GP` `13`, `#PF` `14`, etc.).
   - Emit structured serial diagnostics (`vector`, `error_code`, `rip`, `rsp`, `cr2`, `rflags`) on unexpected faults and terminate/fail closed rather than silent triple-faulting.
   - Preserve test-controlled exception recovery/reporting paths (gated appropriately under qualification builds) so `#DE` / `#UD` / `#PF` / `#DF` triggers and return semantics can be proven in guest execution without corrupting production purity (`xtask::purity`).
3. **Timer interrupt bring-up:**
   - Mask legacy 8259 PIC cleanly (or configure APIC + PIT/LAPIC timer cleanly as chosen by ADR), program a periodic tick, enable `IF = 1` in normal kernel execution, and transition `ARENAOS-KERNEL-IDLE` from `cli; hlt` to a real interrupt-driven idle loop (triggering ADR-0005 reconsideration for normal image heartbeat/residency as approved by C/M).
   - Guard APIC/PIC assumptions against TCG/hardware timing variance in timeout budgets.

## 3. Verification targets for P01

- **Host unit tests:** pure descriptor encoders (GDT/TSS/IDT entry bitfields, IST/DPL/present flags, alignment and selector checks) and updated classifier rules.
- **Guest qualification tests (QEMU/OVMF TCG):**
  - P00 regression suite (`validate`, handoff integrity, purity, negative faults `f0..f4`, hang/panic) continues passing unchanged.
  - Guest assertions verifying GDT/CS/TR/IDT active, intentional synchronous exception delivery (e.g. `#BP` or controlled `#DE`/`#UD` under test hook) with exact vector/IP capture and clean return, timer tick increments while `IF = 1`, and fatal unrecoverable exception containment (clean shutdown/panic instead of reset loop).
- **KVM/bare-metal note:** Any behavior sensitive to APIC calibration or real interrupt timing must explicitly state TCG vs KVM/hardware status per `AGENTS.md` #11 and #14.

## 4. Non-goals (keep out of P01)

- Do **not** build the physical frame allocator or rewrite `CR3` page tables (`P02`).
- Do **not** start SMP APs (`P22`), Ring 3 / syscalls (`P04`), or SSE/XSAVE policy (`P05`).
- Do **not** weaken `xtask::purity` or leak `test-exit` code paths into the normal kernel binary.
