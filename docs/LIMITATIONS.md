# Limitations and unverified behaviour (P03)

Everything here is a deliberate P03 boundary or a known gap. Nothing in this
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

Implemented as of P03:
- Kernel-owned 64-bit GDT (`KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`, 64-bit TSS
  descriptor `0x18`), 64-bit TSS loaded via `ltr`, and dedicated 16 KiB
  16-byte-aligned IST1 stack for `#DF` double-fault containment.
- Kernel-owned 256-entry 64-bit IDT (all Present DPL=0 Interrupt Gates) with
  fixed-stride static-PIE entry stubs, full 15-GPR save/restore, `cld`, exact
  SysV AMD64 stack alignment, structured serial diagnostics, and fail-closed
  fatal containment with a reentrancy latch.
- Remapped dual 8259A PIC (vectors `32..47`, all IRQs masked except IRQ 0,
  spurious IRQ 7/15 ISR handling) and 8254 PIT Channel 0 periodic timer
  (`1_193_182 Hz`, divisor `11_932`, ~99.9985 Hz) with exact rational
  monotonic clock conversion (`clock.rs`), non-premature quantized sleep
  deadlines (`+1` guard tick), and wrap-safe deadline helpers.
- Validated UEFI memory-map parser, reservation splitter, active inherited
  page-table frame walker, and dynamically-placed region-indexed physical frame
  allocator (`reserved_bits` + `allocated_bits` + 1-byte per-frame
  `FrameMapState` = `320 KiB` per `1 GiB` of managed conventional RAM) with
  mandatory frame zeroing, `Infrastructure` protection for active page tables,
  and strict ownership validation separating privileged bootstrap mappings from
  ordinary runtime dynamic mappings.
- Kernel-owned x86-64 4-level page tables (`PML4 -> PDPT -> PD -> PT`, 4 KiB
  granularity), `EFER.NXE` and `CR0.WP` verification, safe `CR3` transition,
  filtered HHDM (`HHDM_BASE`) with cross-alias W^X enforcement
  (`ExclusiveRw` / `Protected(1..=253)`), unmapped page 0 + boot stack guard +
  heap guards, bounded higher-half kernel heap (`KERNEL_HEAP_BASE`, range-scoped
  `RawHeapMemory` + Rust `#[global_allocator]`), and 64-slot guarded kernel
  thread stack allocator (`THREAD_STACK_VMAP_BASE`, 4 KiB unmapped lower guard
  + 16 KiB `RW+NX` stack, atomic rollback, unmap-before-free, active-`RSP`
  self-free protection).
- Single-CPU preemptive multitasking kernel (`sched_core.rs`, `context.rs`,
  `sched.rs`, `sync.rs`): generation-checked `ThreadId`, bounded 64-thread TCB
  table, explicit bootstrap and dedicated unkillable/unblockable idle threads,
  audited cooperative (`SwitchFrame`) and interrupt-driven (`TrapFrame` +
  `iretq`, full 15-GPR preservation) context switching, FIFO round-robin
  scheduler (2-tick ≈ 20 ms time slice), cooperative yield, deadline sleep,
  race-free `WaitEvent`/channel blocking & wakeup, deferred stack reclamation,
  single-CPU `IrqGuard`/`IrqLock<T>` synchronization, and production
  `normal_boot` scheduled idle + heartbeat execution.
- Three-layer FPU/SIMD and red-zone prohibition until P05: soft-float target,
  automated `xtask::build` ELF disassembly audit (zero FPU/MMX/SSE/AVX and zero
  direct negative `(%rsp)` red-zone spills), and hardware `CR0.TS = 1` `#NM`
  trap enforcement.

Still deliberately absent (deferred to later roadmap phases):
- Ring 3 user mode, per-process user address spaces, higher-half kernel image
  relocation (Boot ABI v2), and safe syscall entry/exit (P04).
- FPU/SSE/AVX state management and XSAVE/FXSAVE policy (P05).
- Capabilities, object tables, and synchronous/asynchronous IPC (P06).
- Native executable (ELF) userspace loader (P07).
- Demand paging, swapping, copy-on-write, and huge-page (2 MiB / 1 GiB) mapping
  or splitting.
- Local APIC, I/O APIC, HPET, TSC calibration, and ACPI MADT parsing (see
  ADR-0007; deferred to P22/P26).
- SMP application processor startup, cross-CPU TLB shootdowns, and SMP-safe
  spinlocks (P22).
- Priority scheduling classes, SMP load balancing, and real-time deadlines.
- PCI/VirtIO drivers, filesystem, network, and framebuffer pixel writes (P09+).

## 3. Clock, execution, and scheduler limitations (ADR-0009)

* **Coarse PIT timer resolution and TCG jitter:** Monotonic time is backed by
  8254 PIT Channel 0 (`1_193_182 Hz / 11_932 ≈ 99.9985 Hz`, ~10.00015 ms per
  tick). Nanosecond representations (`MonotonicInstant::as_nanos()`,
  `timer::now_ns()`) are quantized to PIT ticks — ArenaOS does **not** claim
  wall-clock accuracy or sub-millisecond precision. Under QEMU TCG, virtual
  timer delivery is additionally subject to host OS scheduling jitter.
* **Single-CPU synchronization only:** `IrqGuard` and `IrqLock<T>` provide
  single-CPU IRQ-safe mutual exclusion and non-reentrancy detection; they do
  not perform cross-CPU spinning and are not SMP-safe. Lock ordering forbids
  holding `SCHED` and `MM` simultaneously, forbids entering `MM` (including
  heap allocation) from IRQ/exception handlers, and forbids blocking or context
  switching while any non-sleepable lock is held.
* **Fixed bounded thread and stack capacity:** `MAX_THREADS = 64` (2 reserved
  for bootstrap and idle, leaving 62 dynamically spawnable threads) and
  `MAX_THREAD_STACK_SLOTS = 64` (16 KiB usable stack + 4 KiB unmapped guard
  page per slot). Stack growth is not supported; overflowing a 16 KiB thread
  stack faults deterministically into its unmapped lower guard page (`#PF`).
* **FPU/SIMD strictly prohibited in kernel until P05:** `CR0.TS = 1` causes any
  x87/MMX/SSE/AVX instruction to fault with `#NM` (vector 7, fatal containment).
* **No preemption inside critical sections or kernel heap/MM operations:**
  Because `MM` and `SCHED` mask interrupts (`IrqLock`), long operations inside
  `MM` delay PIT tick delivery until lock release; heap and stack operations
  are intentionally bounded and fast.

## 4. Memory management limitations (carried from P02, ADR-0008)

* **No reclamation of firmware/loader memory:** `EfiBootServices*`,
  `EfiLoader*`, and inherited UEFI page-table frames remain permanently
  reserved after `ExitBootServices` and after the kernel `CR3` switch.
* **4 KiB page granularity only:** Identity kernel mappings, filtered HHDM,
  kernel heap, and dynamic thread stacks all use 4 KiB PTEs.
* **Dynamic mapping alias limits:** Managed physical frames allow at most one
  non-HHDM writable (`RW + NX`) mapping (`ExclusiveRw`), up to 253
  simultaneous non-HHDM protected (`RO`/`RX`) mappings (`Protected(1..=253)`),
  or permanent active page-table tagging (`Infrastructure`). Shared writable
  non-HHDM aliases are not supported.
* **Conservative framebuffer caching:** Framebuffer MMIO is mapped strong
  uncacheable (`PCD | PWT`) without modifying `IA32_PAT` MSRs.
* **Identity-mapped kernel image in lower half:** Static-PIE kernel image
  remains at its UEFI-allocated lower-half physical address (`vaddr == paddr`)
  to preserve Boot ABI v1; moving the kernel to the higher half waits for P04.
* **5-level paging (`LA57`) unsupported:** Detected and rejected fail-closed.
* **Bounded kernel heap:** Fixed at initialization (default 2 MiB, bounded by
  available RAM); does not dynamically grow on exhaustion.
* **Miri execution environment:** The pinned stable toolchain (`rust-toolchain.toml`,
  `rustc 1.100.1`) does not ship nightly `miri`; aliasing soundness is enforced
  structurally by `HeapMemory`/`RawHeapMemory`, verified by
  `TrackingHeapMemory` in `heap.rs`, and covered by the Miri-ready raw-pointer
  host test `arena-kernel/tests/heap_aliasing.rs`.

## 5. Interrupt controller, boot path, and test-coverage limits (carried from P00/P01)

* **Legacy 8259A PIC + 8254 PIT only (ADR-0007):** Single-CPU only (`-smp 1`),
  no IPIs, no MSI/MSI-X.
* **Exception handling in production:** All CPU exceptions in production builds
  (including `#PF`, `#NM`, and `#DF`) are fail-closed fatal diagnostics
  (`cli; hlt` loop). Test-only recoverable `#BP`/`#GP`/`#PF` probes,
  preemption register probes, and fatal fault triggers exist exclusively under
  `feature = "test-exit"` and are verified absent from `arenaos.img` by
  `xtask::purity`.
* **Pristine-image digest ordering:** `BootInfo::kernel.image_sha256` covers the
  entire loaded kernel window including `.bss`. In `qualify`,
  `handoff-image-identity` runs before `init_cpu_and_interrupts()`,
  `mm::init_memory()`, and `sched::init()` mutate static `.bss` state.
* **Static PIE (`R_X86_64_RELATIVE` only), one embedded kernel, 16 MiB window,
  8 segment records.**
* **Stale-map retry** is implemented and classified, but no deterministic test
  forces a real OVMF stale map key race.
* **TCG-only, single-CPU evidence:** Guest qualification does not prove KVM or
  bare-metal behaviour.
* **No bit-for-bit PE/ESP reproducibility claim:** per-run artifact identities
  are pinned in receipts and `artifact-hashes.sha256`.
