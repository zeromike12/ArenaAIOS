# Limitations and unverified behaviour (P02)

Everything here is a deliberate P02 boundary or a known gap. Nothing in this
list is a surprise found later; if something is missing, that is a bug in this
document.

## 1. Environment truth

| Claim | Status |
|---|---|
| Builds and runs under QEMU/OVMF on x86-64 TCG (256 MiB & 512 MiB) | **Verified** (local Antigravity + CI, real guest boots) |
| Runs on physical hardware | **Not claimed, not tested.** No bare-metal boot has been attempted. |
| KVM / hardware acceleration | **Not used.** The VM spec pins `accel=tcg` explicitly (ADR-0003). |
| Other hypervisors, other firmware | **Not tested.** Only `-machine pc` with OVMF code+vars pflash. |
| Physical memory layout | Physical addresses for image, stack, handoff and arena are chosen dynamically via UEFI `AllocatePages(AllocateAnyPages, EfiLoaderData)`; allocator metadata is placed dynamically in verified `EfiConventionalMemory`. |

## 2. Kernel capabilities implemented vs. deferred

Implemented as of P02:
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
- Validated UEFI memory-map parser, reservation splitter, active inherited
  page-table frame walker, and dynamically-placed region-indexed physical frame
  allocator (`reserved_bits` + `allocated_bits` + 1-byte per-frame
  `FrameMapState` = `320 KiB` per `1 GiB` of managed conventional RAM) with
  mandatory frame zeroing on assignment/reassignment and invalid/double/
  reserved/still-mapped free detection.
- Kernel-owned x86-64 4-level page tables (`PML4 -> PDPT -> PD -> PT`, 4 KiB
  granularity), CPU paging capability inspection (fail closed on `LA57` or
  missing `NX`), `EFER.NXE` and `CR0.WP` enable + verification, safe `CR3`
  transition with `IF = 0`, filtered higher-half direct map (`HHDM_BASE`) with
  strict W^X across all HHDM and non-HHDM aliases (refcounted `Protected(1..=254)`,
  `ExclusiveRw`, direct HHDM bypass rejection, atomic map failure), unmapped
  page 0 + stack guard page + heap guard pages, and conservative UC
  (`PCD | PWT`) framebuffer mapping.
- Bounded higher-half kernel heap (`KERNEL_HEAP_BASE`, default 2 MiB capped to
  available RAM) with boundary-tag coalescing, arbitrary power-of-two alignment,
  explicit exhaustion handling, metadata integrity verification, range-scoped
  `HeapMemory`/`RawHeapMemory` access (no whole-heap mutable slice aliasing live
  allocations), and Rust `alloc` (`#[global_allocator]`) support.

Still deliberately absent (deferred to later roadmap phases):
- Monotonic wall-clock time precision, kernel threads, blocking/yield, and
  preemptive scheduling (P03).
- Ring 3 user mode, per-process user address spaces, higher-half kernel image
  relocation (ABI v2), and safe syscall entry/exit (P04).
- FPU/SSE/SIMD state management and XSAVE policy (P05; `x86_64-unknown-none`
  soft-float generates zero XMM/YMM/ZMM instructions in the kernel).
- Demand paging, swapping, copy-on-write, and huge-page (2 MiB / 1 GiB) mapping
  or splitting.
- Local APIC, I/O APIC, HPET, TSC calibration, and ACPI MADT parsing (see
  ADR-0007; deferred to P03/P22/P26).
- SMP application processor startup, cross-CPU TLB shootdowns, and SMP-safe
  allocator spinlocks (P22).
- PCI/VirtIO drivers, filesystem, network, and framebuffer pixel writes (P09+).

## 3. Memory management limitations (ADR-0008)

* **Single-CPU and interrupt-context restriction:** P02 runs strictly single-CPU
  (`-smp 1`). Physical allocator, page-table, and heap operations serialize via
  an interrupt-masking single-CPU critical section with an atomic reentrancy
  latch (`MM_LOCKED`). Interrupt and exception handlers MUST NOT allocate from
  the kernel heap or mutate page tables; any reentrant attempt fails closed.
  Preemptive multi-threading (P03) and SMP (P22) will introduce IRQ-safe
  spinlocks and cross-CPU TLB shootdowns.
* **No reclamation of firmware/loader memory:** `EfiBootServicesCode`,
  `EfiBootServicesData`, `EfiLoaderCode`, `EfiLoaderData`, and inherited UEFI
  page-table frames remain permanently reserved after `ExitBootServices` and
  after the kernel `CR3` switch.
* **4 KiB page granularity only:** Both identity kernel mappings and the
  filtered HHDM use 4 KiB PTEs (~0.2% RAM overhead, ~508 KiB on 256 MiB VM) so
  every reserved frame and W^X alias demotion operates at single-page precision
  without huge-page splitting.
* **Dynamic mapping alias limits:** Managed physical frames allow at most one
  non-HHDM writable (`RW + NX`) mapping (`ExclusiveRw`) or up to 254
  simultaneous non-HHDM protected (`RO`/`RX`) mappings (`Protected(1..=254)`),
  consuming 320 KiB of dynamically placed metadata per 1 GiB of managed RAM
  (~68 KiB on 256 MiB VM; ~148 KiB on 512 MiB VM). Shared writable non-HHDM
  aliases are not supported in P02.
* **Conservative framebuffer caching:** Framebuffer MMIO is mapped strong
  uncacheable (`PCD | PWT`) without modifying `IA32_PAT` MSRs. Write-combining
  (`WC`) optimization waits for display rendering benchmarks in P09.
* **Identity-mapped kernel image in lower half:** The static-PIE kernel image
  remains at its UEFI-allocated lower-half physical address (`vaddr == paddr`)
  in P02 to preserve Boot ABI v1 unchanged; moving the kernel to the higher
  half is deferred to P04 when lower-half user address spaces are introduced.
* **5-level paging (`LA57`) unsupported:** P02 explicitly detects `CR4.LA57`
  and fails closed rather than silently corrupting 4-level page-table walks.
* **Bounded kernel heap:** Heap size is fixed at initialization (default 2 MiB,
  bounded by available RAM) and does not dynamically grow on exhaustion.
* **Miri execution environment:** The pinned stable toolchain (`rust-toolchain.toml`,
  `rustc 1.100.1`) does not ship the nightly `miri` component, so Miri was not
  executed in local or CI verification. Instead, aliasing soundness is enforced
  structurally by `HeapMemory`/`RawHeapMemory` (zero whole-heap slices), verified
  by `TrackingHeapMemory` payload-disjointness assertions in `heap.rs`, and
  covered by the Miri-ready raw-pointer host test `arena-kernel/tests/heap_aliasing.rs`.

## 4. Interrupt controller, boot path, and test-coverage limits (carried from P00/P01)

* **Legacy 8259A PIC + 8254 PIT only (ADR-0007):** Single-CPU only (`-smp 1`),
  no IPIs, no MSI/MSI-X, TCG tick cadence subject to host scheduling jitter.
* **Exception handling in production:** All CPU exceptions in production builds
  (including `#PF` and `#DF`) are fail-closed fatal diagnostics (`cli; hlt`
  loop). Test-only recoverable `#BP`/`#GP`/`#PF` probes and fatal fault triggers
  exist exclusively under `feature = "test-exit"` and are verified absent from
  `arenaos.img` by `xtask::purity`.
* **Pristine-image digest ordering:** `BootInfo::kernel.image_sha256` covers the
  entire loaded kernel window including `.bss`. In `qualify`,
  `handoff-image-identity` runs before `init_cpu_and_interrupts()` and
  `mm::init_memory()` mutate static `.bss` state.
* **Static PIE (`R_X86_64_RELATIVE` only), one embedded kernel, 16 MiB window,
  8 segment records.**
* **Stale-map retry** is implemented and classified, but no deterministic test
  forces a real OVMF stale map key race.
* **TCG-only, single-CPU evidence:** Guest qualification does not prove KVM or
  bare-metal behaviour.
* **No bit-for-bit PE/ESP reproducibility claim:** per-run artifact identities
  are pinned in receipts and `artifact-hashes.sha256`.
