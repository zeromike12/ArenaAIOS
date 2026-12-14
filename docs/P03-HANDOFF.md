# P03 Engineering Handoff — Clock, Execution, and Scheduler

Status: Prerequisite gate (`P02 Physical and Virtual Memory`) is
`READY_FOR_REVIEW`; begin P03 only after C independent review and M acceptance.

## 1. Entry machine state handed off by P02

After `arena-kernel` validates `BootInfo` and executes
`runtime::init_cpu_and_interrupts()` followed by `mm::init_memory(info)`:

- **Execution mode:** 64-bit long mode, single CPU (`-smp 1`), running on
  **kernel-owned 4-level x86-64 page tables** (`CR3 = new_cr3`, distinct from
  inherited UEFI `old_cr3`, backed by owned conventional RAM).
- **Hardware protection flags active and verified:**
  - `CR0.PG = 1`, `CR0.WP = 1` (supervisor write-protection enforced).
  - `CR4.PAE = 1`, `CR4.LA57 = 0` (4-level 48-bit paging verified).
  - `IA32_EFER.LMA = 1`, `IA32_EFER.NXE = 1` (hardware NX enforced).
- **CPU descriptor tables and interrupt controller (P01, preserved post-CR3):**
  - Kernel-owned 64-bit GDT (`KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`, busy
    64-bit TSS `0x18`), `TSS.IST1` bound to 16 KiB `DOUBLE_FAULT_STACK`,
    256-entry IDT (`#DF` on `IST1`, all Present DPL=0 Interrupt Gates).
  - Remapped dual 8259A PIC (`32..47`, IRQ 0 unmasked) + 8254 PIT Channel 0
    Mode 2 (~100 Hz, `divisor = 11932`, monotonic `timer::ticks()`).
- **Virtual address space layout (ADR-0008, 4 KiB pages, supervisor-only `U/S=0`):**
  - Page 0 (`0x0..0x1000`): **unmapped**.
  - Kernel `.text` (`RX`), `.rodata` (`RO+NX`), `.data`/`.bss` (`RW+NX`) at
    relocated identity addresses — **not mapped in HHDM** (zero writable aliases).
  - Active boot stack `[stack_bottom + 4 KiB, stack_top)` (`RW+NX`, 92 KiB)
    with **unmapped 4 KiB guard page** at `[stack_bottom, stack_bottom + 4 KiB)`.
  - `BootInfo`, loader memory-map/segment slices, and ACPI RSDP (`RO+NX`);
    GOP framebuffer (`RW+NX+PCD+PWT`).
  - Filtered HHDM at `0xFFFF_8000_0000_0000 .. +16 TiB`: maps managed
    conventional RAM, allocator metadata, and kernel page tables (`RW+NX`,
    demoted to `RO+NX` with `invlpg` while any protected non-HHDM mapping
    exists, and restored to `RW+NX` only when the final protected mapping is
    removed). Per-frame `FrameMapState` enforces exclusive non-HHDM writable
    ownership (`ExclusiveRw`) or refcounted protected aliases
    (`Protected(1..=254)`), blocks direct HHDM `protect`/`unmap` bypasses, and
    requires unmapping a managed frame before `free_frame` will release it.
  - Bounded kernel heap at `0xFFFF_9000_0000_1000` (default 2 MiB, `RW+NX`)
    flanked by unmapped lower (`0xFFFF_9000_0000_0000`) and upper
    (`KERNEL_HEAP_BASE + heap_size`) guard pages, backed by range-scoped
    `RawHeapMemory` (no whole-heap slice aliasing live allocations) and wired
    to Rust `alloc` via `#[global_allocator]`.
  - Dynamic kernel `vmap` window at `0xFFFF_A000_0000_0000 .. +512 GiB` for
    per-thread kernel stacks with guard pages and future kernel mappings.

## 2. P03 Scope (`docs/ROADMAP.md`)

1. **Monotonic time abstraction:**
   - Establish a clean monotonic clock / tick-to-nanosecond time source over the
     existing PIT (or calibrated monotonic counter per P03 ADR) with bounded
     wrap-safe arithmetic and explicit TCG jitter accounting.
2. **Kernel threads and context switching:**
   - Allocate per-thread kernel stacks in `KERNEL_VMAP_BASE` backed by owned
     physical frames from `mm` with an **unmapped guard page below every thread
     stack** (reusing P02's `PageTableRoot` and `FrameTracker`, and always
     unmapping thread stack pages before freeing their backing frames).
   - Implement explicit, audited x86-64 callee-saved context switch assembly
     (SysV AMD64 registers + `RSP` + `RFLAGS`; keep FPU/SIMD deferral explicit
     for P05).
   - Maintain a clean thread lifecycle state machine: `Ready`, `Running`,
     `Blocked`/`Sleeping`, `Exited`, plus deterministic stack/TCB reclamation
     after exit (never freeing a stack while still executing on it).
3. **Preemptive scheduler, blocking, yield, and sleep/wakeup:**
   - Drive preemptive time-slicing from the timer IRQ (respecting the P02
     invariant that IRQ handlers must not allocate from the heap or re-enter
     `mm::with_mm` while held).
   - Implement cooperative `yield`, timer-based `sleep`, event/wait-queue
     blocking and wakeup, idle thread residency in normal product boot, and
     deterministic stress/fairness/cleanup tests.
4. **Synchronization upgrade for P03:**
   - Replace or wrap `MM_LOCKED` with an IRQ-safe single-CPU critical section /
     lock primitive safe under preemptive thread switches (still single-CPU;
     SMP spinlocks wait for P22).

## 3. Critical invariants to preserve

- Keep `handoff-image-identity` executing before mutable `.bss` state modifies
  the loaded image window in `qualify`.
- Preserve per-frame `FrameMapState` W^X alias enforcement (no conflicting
  writable/protected aliases, unmap before `free_frame`, no direct HHDM bypass)
  and range-scoped `RawHeapMemory` aliasing safety (never materialize a
  whole-heap `&mut [u8]` slice spanning live allocations).
- Keep all P00, P01, and P02 assertions passing (including post-`CR3` CPU
  tests, W^X/NX/guard-page `#PF` tests, `x0`/`x1`/`x2` negative containment
  boots, and `q512` multi-RAM qualification).
- Keep `arenaos.img` free of all `test-exit` code, test markers, and exception
  recovery probes (`xtask::purity`).
- Do **not** build Ring 3 user mode / syscalls (`P04`), FPU/SIMD context
  switching (`P05`), capabilities/IPC (`P06`), or SMP AP startup (`P22`).
