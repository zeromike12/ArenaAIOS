# Limitations and unverified behaviour (P01)

Everything here is a deliberate P01 boundary or a known gap. Nothing in this
list is a surprise found later; if something is missing, that is a bug in this
document.

## 1. Environment truth

| Claim | Status |
|---|---|
| Builds and runs under QEMU/OVMF on x86-64 TCG | **Verified** (local Antigravity + CI, real guest boots) |
| Runs on physical hardware | **Not claimed, not tested.** No bare-metal boot has been attempted. |
| KVM / hardware acceleration | **Not used.** The VM spec pins `accel=tcg` explicitly (ADR-0003). |
| Other hypervisors, other firmware | **Not tested.** Only `-machine pc` with OVMF code+vars pflash. |
| Physical memory layout | Physical addresses for image, stack, handoff and arena are chosen dynamically via UEFI `AllocatePages(AllocateAnyPages, EfiLoaderData)`; firmware without enough contiguous `EfiConventionalMemory` fails closed with `reason=allocate-failed`. |

## 2. Kernel capabilities implemented vs. deferred

Implemented as of P01:
- Kernel-owned 64-bit GDT (`KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`, 64-bit TSS
  descriptor `0x18`), 64-bit TSS loaded via `ltr`, and dedicated 16 KiB
  16-byte-aligned IST1 stack for `#DF` double-fault containment.
- Kernel-owned 256-entry 64-bit IDT (all Present DPL=0 Interrupt Gates) with
  fixed-stride static-PIE entry stubs, full 15-GPR save/restore, `cld`, exact
  SysV AMD64 stack alignment, structured serial diagnostics, and fail-closed
  fatal containment with a reentrancy latch.
- Remapped dual 8259A PIC (vectors `32..47`, all IRQs masked except IRQ 0,
  spurious IRQ 7/15 ISR handling) and 8254 PIT Channel 0 periodic timer
  (~100 Hz), monotonic `AtomicU64` tick progression, and interrupt-driven normal
  resident idle (`ARENAOS-KERNEL-IDLE` + `ARENAOS-KERNEL-HEARTBEAT`).

Still deliberately absent (deferred to later roadmap phases):
- Kernel-owned page tables, physical frame allocator, kernel heap, and guard
  pages (P02; P01 continues running on inherited UEFI identity page tables).
- Local APIC, I/O APIC, HPET, TSC calibration, and ACPI MADT parsing (see
  ADR-0007; deferred to P03/P22/P26).
- Monotonic wall-clock time precision, kernel threads, and preemption/scheduler
  (P03).
- Ring 3 user mode, privilege transitions, and syscalls (P04).
- FPU/SSE/SIMD state management and XSAVE policy (P05; `x86_64-unknown-none`
  soft-float generates zero XMM/YMM/ZMM instructions in the kernel).
- SMP application processor startup and locking for multi-core (P22).
- PCI/VirtIO drivers, filesystem, network, and framebuffer pixel writes.

## 3. Interrupt controller and timer limitations (ADR-0007)

* **Legacy 8259A PIC + 8254 PIT only:** Single-CPU only (`-smp 1`), no IPIs,
  no MSI/MSI-X, and relies on `-machine pc` virtual-wire PIC routing. Physical
  x86-64 machines that route interrupts exclusively via IOAPIC/LAPIC require
  the APIC migration planned for later phases.
* **TCG timing variance:** PIT Channel 0 is programmed for nominal ~100 Hz
  (`divisor = 11932`, ~10 ms period), but QEMU TCG interrupt delivery is subject
  to host scheduling jitter. P01 asserts strictly monotonic tick progression and
  real interrupt-driven wakeups, not hard real-time jitter bounds.
* **Exception handling in production:** All CPU exceptions in production builds
  are fail-closed fatal diagnostics (`cli; hlt` loop). Test-only recoverable
  exception probes (`#BP`, `#GP(0x28)`) and fault triggers (`#UD`, non-canonical
  `#DF`) exist exclusively under `feature = "test-exit"` and are verified absent
  from `arenaos.img` by `xtask::purity`.
* **Pristine-image digest ordering:** `BootInfo::kernel.image_sha256` covers the
  entire loaded kernel window including `.bss`. In `qualify`,
  `handoff-image-identity` runs before `init_cpu_and_interrupts()` mutates
  static GDT/TSS/IDT tables in `.bss`.

## 4. Boot path and test-coverage limits (carried from P00)

* **Static PIE (`R_X86_64_RELATIVE` only), one embedded kernel, 16 MiB window,
  8 segment records, identity mapping only.**
* **Stale-map retry** is implemented and classified, but no deterministic test
  forces a real OVMF stale map key race.
* **Handoff fault injection** is applied after `ExitBootServices` and pre-flight
  validation (corruption between producer validation and consumer use).
* **TCG-only, single-CPU evidence:** Guest qualification does not prove KVM or
  bare-metal behaviour.
* **No bit-for-bit PE/ESP reproducibility claim:** per-run artifact identities
  are pinned in receipts and `artifact-hashes.sha256`.
* **Product-purity check** verifies raw byte absence of forbidden strings and
  `readelf -sW` absence of test-only boot/exit/probe symbols in the built normal
  kernel ELF and loader PE.
