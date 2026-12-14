# P04 Engineering Handoff — User Mode, Address Spaces, and Syscalls

Status: Prerequisite gate (`P03 Clock, Execution, and Scheduler`) is
`READY_FOR_REVIEW`; begin P04 only after C independent review and M acceptance.

## 1. Entry machine state handed off by P03

After `arena-kernel` validates `BootInfo` and executes
`runtime::init_cpu_and_interrupts()`, `mm::init_memory(info)`, and
`sched::init(info)`:

- **Execution mode:** 64-bit long mode, single CPU (`-smp 1`), running on
  **kernel-owned 4-level x86-64 page tables** (`CR3 = new_cr3`, `CR0.PG = 1`,
  `CR0.WP = 1`, `CR0.TS = 1`, `CR4.PAE = 1`, `CR4.LA57 = 0`, `EFER.LMA = 1`,
  `EFER.NXE = 1`).
- **CPU descriptor tables, traps, and timer (P01/P03):**
  - Kernel-owned 64-bit GDT (`KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`, busy
    64-bit TSS `0x18`), `TSS.IST1` bound to 16 KiB `DOUBLE_FAULT_STACK`,
    256-entry IDT (`#DF` on `IST1`, all Present DPL=0 Interrupt Gates).
  - Remapped dual 8259A PIC (`32..47`, IRQ 0 unmasked) + 8254 PIT Channel 0
    (`1_193_182 Hz`, divisor `11_932`, ~99.9985 Hz), monotonic clock
    (`clock.rs` + `timer::now_instant()` / `timer::now_ns()`).
- **Physical & virtual memory ownership (P02/P03, ADR-0008, ADR-0009):**
  - Region-indexed physical frame allocator with frame zeroing, `Infrastructure`
    protection on active page tables, and strict separation between privileged
    bootstrap mappings (`map_bootstrap_page`) and ordinary dynamic mappings
    (`map_page`).
  - Filtered HHDM at `0xFFFF_8000_0000_0000` with cross-alias W^X enforcement
    (`ExclusiveRw`, `Protected(1..=253)`, `Infrastructure`).
  - Bounded higher-half kernel heap at `0xFFFF_9000_0000_1000` (default 2 MiB,
    range-scoped `RawHeapMemory`, `#[global_allocator]`, flanked by unmapped
    lower/upper guard pages).
  - Dynamic kernel `vmap` window (`KERNEL_VMAP_BASE = 0xFFFF_A000_0000_0000`)
    and 64-slot guarded thread stack allocator at `THREAD_STACK_VMAP_BASE =
    0xFFFF_A000_0100_0000` (4 KiB unmapped lower guard + 16 KiB `RW+NX` stack
    per thread, atomic rollback, unmap-before-free, active-`RSP` self-free
    guard).
- **Preemptive multitasking & synchronization (P03, ADR-0009):**
  - Bounded 64-slot FIFO round-robin scheduler (`DEFAULT_TIME_SLICE_TICKS = 2`
    ≈ 20 ms) with explicit bootstrap context (slot 0), unkillable/unblockable
    dedicated idle thread (slot 1), cooperative `SwitchFrame` switching,
    asynchronous `TrapFrame` + `iretq` preemption (full 15-GPR preservation),
    sleep deadlines, race-free `WaitEvent`/channel blocking & wakeup, and
    deferred stack reclamation.
  - Single-CPU IRQ-safe `IrqGuard` and `IrqLock<T>` (`MM` forbids IRQ entry;
    `SCHED` and `MM` are never held simultaneously; switches fail closed if
    `NON_SLEEPABLE_LOCK_DEPTH != 0` or `IRQ_HANDLER_DEPTH != 0`).
  - Production `normal_boot` runs the live scheduler with the dedicated idle
    thread and permanent `kernel_heartbeat_thread` emitting structured
    `ARENAOS-KERNEL-IDLE` and `ARENAOS-KERNEL-HEARTBEAT` markers.

## 2. P04 Scope (`docs/ROADMAP.md`)

1. **Higher-half kernel image & lower-half user address space separation:**
   - Decide via ADR whether to relocate the kernel image into the canonical
     higher half (Boot ABI v2) or establish an explicit kernel/user virtual
     address boundary so user-mode virtual addresses never collide with kernel
     text/data/stack mappings.
   - Support per-process 4-level `PageTableRoot` instances sharing immutable
     higher-half kernel PML4 entries while isolating lower-half `U/S = 1`
     user mappings, preserving W^X, NX, and cross-alias HHDM enforcement.
2. **Ring 3 GDT/TSS/privilege transition:**
   - Extend GDT with DPL=3 user code and user data descriptors (matching
     `STAR`/`SYSRET` and `iretq` selector ordering requirements).
   - Update `TSS.RSP0` on every context switch to the target thread's kernel
     stack top so Ring 3 -> Ring 0 interrupts, exceptions, and syscalls always
     land on the thread's own guarded kernel stack.
   - Implement clean Ring 0 -> Ring 3 entry (`iretq` with `RPL = 3`, `IF = 1`,
     sanitized GPRs/RFLAGS) and safe Ring 3 exception containment (user `#PF`,
     `#GP`, `#UD` must terminate/fault the offending user task rather than
     panicking the kernel).
3. **Stable syscall ABI & entry/exit:**
   - Configure `IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK` (and
     `SWAPGS` / per-CPU scratch if used) with audited syscall entry/exit
     assembly preserving user registers, canonical `RCX`/`RIP` validation
     (preventing the Intel/AMD `sysret` non-canonical `#GP` vulnerability),
     explicit versioned syscall numbers, `ENOSYS` for unsupported calls, and
     safe user-pointer validation (`copy_from_user` / `copy_to_user` with
     `SMAP` if enabled or strict user-range + fault-table handling).
4. **Minimal userspace execution & isolation verification:**
   - Demonstrate multiple Ring 3 tasks executing in distinct address spaces,
     invoking real syscalls (yield, sleep, exit, monotonic time, structured log
     or test channel), preempting under PIT timer ticks from Ring 3, and
     failing closed on illegal kernel-address access, invalid syscall numbers,
     non-canonical pointers, and user-mode faults without crashing the kernel.

## 3. Critical invariants to preserve

- Preserve `handoff-image-identity` before mutable `.bss` changes in `qualify`.
- Preserve all P00, P01, P02, and P03 host and guest verification suites
  (including 256 MiB `q`, 512 MiB `q512`, production `n`, `h`, `p`, `x0`,
  `x1`, `x2`, `f0`..`f4`, and ELF purity + FPU/SIMD/red-zone audits).
- Preserve `CR0.TS = 1` and FPU/SIMD prohibition until P05 introduces explicit
  XSAVE/FXSAVE state management.
- Preserve lock ordering (`SCHED` and `MM` never simultaneously held; no heap
  or `MM` entry inside IRQ handlers; zero live borrows across switches).
- Keep `arenaos.img` free of all `test-exit` code, test markers, and test-only
  probes (`xtask::purity`).
- Do **not** prematurely implement FPU/SIMD context saving (`P05`),
  capabilities/IPC (`P06`), full ELF loader (`P07`), or SMP (`P22`).
