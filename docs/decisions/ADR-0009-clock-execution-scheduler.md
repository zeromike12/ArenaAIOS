# ADR-0009 — Monotonic Clock, Guarded Kernel Threads, Preemptive Context Switching, and Single-CPU Scheduler (P03)

- **Status:** proposed (P03)
- **Context:** P02 established kernel-owned physical and virtual memory (`CR3`, `CR0.WP`, `EFER.NXE`, filtered HHDM with cross-alias W^X enforcement, guarded boot stack, and bounded range-scoped kernel heap), leaving `arena-kernel` with a single execution context. P03 transforms ArenaOS into a deterministic, single-CPU preemptive multitasking kernel while preserving all P00–P02 contracts, production binary purity, and zero third-party runtime dependencies (ADR-0004).
- **Constraints:**
  - Single CPU (`-smp 1`), x86-64 4-level paging (`LA48`), QEMU TCG + OVMF (`-machine pc,accel=tcg`), legacy 8259A PIC + 8254 PIT Channel 0 (ADR-0007).
  - No Ring 3 user mode, syscalls, or per-process address spaces (deferred to P04).
  - No FPU/SSE/AVX context switching (deferred to P05); preemptible kernel code must be demonstrably free of unpreserved floating-point and vector state.
  - No capabilities/IPC (P06), native executable loader (P07), or SMP AP startup / spinlocks (P22).
  - Pure algorithms (`clock`, `stack`, `sync_model`, `sched_core`) remain `#![forbid(unsafe_code)]` in `arena-kernel/src/lib.rs` so host tests execute the exact production state machines.

## Alternatives considered

1. **SysV callee-saved-only switching for both cooperative and timer-preemptive switches:**
   - Rejected. Timer interrupts arrive asynchronously at arbitrary instruction boundaries where caller-saved GPRs (`rax`, `rcx`, `rdx`, `rsi`, `rdi`, `r8`–`r11`) and `RFLAGS` hold live values. Relying on callee-saved registers alone would silently corrupt preempted threads.
2. **Whole-scheduler `TrapFrame` construction for cooperative switches as well:**
   - Rejected for P03. Cooperative function boundaries (`yield`, `sleep`, `block`, `exit`) obey the SysV AMD64 ABI where only callee-saved registers (`rbx`, `rbp`, `r12`–`r15`), `RSP`, `RIP`, and `RFLAGS` must be preserved. Using a compact 64-byte `SwitchFrame` for cooperative switches while reusing the existing P01 22-qword `TrapFrame` + `iretq` return path for interrupt-driven preemption keeps both paths minimal, audited, and bug-free.
3. **Priority-based or multi-level feedback queue scheduler in P03:**
   - Rejected. A deterministic, bounded FIFO round-robin scheduler satisfies all P03 fairness, preemption, blocking, sleeping, and idle requirements with simpler invariants and stronger verification guarantees; scheduling classes and priorities wait for later phases.
4. **Separate `SwitchFrame` cooperative switching + `TrapFrame`-backed hardware timer preemption + FIFO round-robin scheduler + `IrqGuard`/`IrqLock` single-CPU synchronization** — **chosen**.

## Decision

### 1. Memory Integration Prerequisite (`arena-kernel/src/phys.rs`, `paging.rs`, `stack.rs`, `mm.rs`)

Before exposing dynamic mappings and guarded stacks to production thread creation, P03 strengthens P02's mapping ownership boundary without redesigning P02:

- **Infrastructure frame protection (`FrameMapState::Infrastructure = 0xFE`):**
  - Every active kernel page-table frame (`new_cr3` PML4 and every frame allocated by `ensure_child_table` / `alloc_zeroed_table`) remains `FrameState::Allocated` in the frame bitmap (preserving P02 `mm-cr3-activated`) while being tagged `FrameMapState::Infrastructure` (`MAX_PROTECTED_ALIASES` adjusted from `254` to `253`).
  - `FrameTracker::free_frame` rejects `Infrastructure` frames with `FrameError::FrameStillMapped`.
  - Ordinary dynamic `PageTableRoot::map_page` rejects `Infrastructure` frames with `MapError::InfrastructureFrame`.
- **Bootstrap vs. ordinary runtime mapping separation:**
  - Pre-`CR3` bootstrap code (`map_elf_segment`, identity/HHDM/framebuffer/ACPI setup) exclusively uses privileged `map_bootstrap_page` / `map_bootstrap_range`.
  - Ordinary runtime `PageTableRoot::map_page` / `map_range` enforces:
    1. Rejects any HHDM virtual address (`HHDM_BASE..HHDM_LIMIT`) immediately with `MapError::HhdmPolicyViolation` (prior to `AlreadyMapped`, matching `protect_page` and `unmap_page`).
    2. Requires `FrameState::Allocated`: rejects `FrameState::Free` with `MapError::FrameNotAllocated`, and rejects `FrameState::Reserved` (allocator metadata, kernel image, firmware, inherited PT frames, holes, MMIO) or unmanaged frames with `MapError::UnownedFrame`.
    3. Rejects `FrameMapState::Infrastructure` with `MapError::InfrastructureFrame`.
    4. Preserves all P02 HHDM W^X alias rules (`ExclusiveRw` / `Protected(1..=253)`), `invlpg`, and range-scoped `RawHeapMemory`.
- **Guarded thread stack allocator (`arena-kernel/src/stack.rs`, `mm.rs`):**
  - Reserves 64 virtual stack slots (`MAX_THREAD_STACK_SLOTS = 64`) starting at `THREAD_STACK_VMAP_BASE = KERNEL_VMAP_BASE + 0x0100_0000` (`0xFFFF_A000_0100_0000`) with a 32 KiB slot stride (`THREAD_STACK_SLOT_STRIDE = 8 * PAGE_SIZE`):
    - `[slot_base, slot_base + 4 KiB)`: **unmapped lower guard page** (writes/reads fault with `#PF` vector 14).
    - `[slot_base + 4 KiB, slot_base + 20 KiB)`: **16 KiB (`4` pages) `RW + NX` supervisor stack** backed by exclusively owned zeroed physical frames.
    - `[slot_base + 20 KiB, slot_base + 32 KiB)`: unmapped upper cushion (12 KiB).
  - **Atomic rollback:** if frame allocation or page mapping fails at any page `i`, `alloc_guarded_stack` unmaps pages `0..i`, frees their physical frames (plus any just-allocated unmapped frame), and releases the virtual slot before returning the error.
  - **Unmap-before-free and self-free guard:** `free_guarded_stack` unmaps every mapped stack page (with `invlpg`) **before** freeing its backing physical frame, then frees the virtual slot. `mm::free_kernel_stack` additionally checks the live `RSP` and fails closed (`sched-free-active-stack`) if a caller ever attempts to free the stack it is currently executing on.

### 2. Monotonic Clock (`arena-kernel/src/clock.rs`, `timer.rs`)

- **Hardware source & exact parameters:**
  - Driven by 8254 PIT Channel 0 Mode 2 (ADR-0007): oscillator frequency `PIT_INPUT_HZ = 1_193_182 Hz`, programmed divisor `PIT_DIVISOR_100HZ = 11_932` (`round(1_193_182 / 100)`).
  - Actual nominal tick period is `11_932 / 1_193_182 s ≈ 10.000150857 ms` (`~99.9985 Hz`), exact rational ratio `11_932 * 10^9 / 1_193_182 ns/tick`.
- **Tick-to-duration conversion:**
  - `ticks_to_ns(ticks)` computes `floor((ticks as u128 * 11_932 * 1_000_000_000) / 1_193_182)` in `u128` arithmetic, saturating to `u64::MAX` on overflow (`u64::MAX` ns ≈ 584.9 years; `u64::MAX` ticks at ~100 Hz ≈ 5.84 billion years).
  - `ns_to_ticks_ceil(ns)` computes `ceil((ns as u128 * 1_193_182) / (11_932 * 1_000_000_000))` in `u128`, saturating safely.
- **Resolution, quantization, and sleep semantics:**
  - Resolution is coarse (~10 ms per PIT tick). ArenaOS **does not claim** wall-clock accuracy or nanosecond precision merely because durations are represented in nanoseconds.
  - Because a sleep request may arrive arbitrarily close to the next PIT edge (up to ~10 ms after the previous tick), `sleep_deadline_ns(now, duration_ns)` computes `now.saturating_add(ns_to_ticks_ceil(duration_ns)).saturating_add(1)` — the `+1` quantization guard tick guarantees a sleeping thread **never wakes prematurely** before at least `duration_ns` of PIT time has elapsed.
  - `deadline_reached(now, deadline)` uses exact monotonic comparison (`now >= deadline`); `wrapping_deadline_reached(now, deadline)` provides signed-distance (`(now.wrapping_sub(deadline) as i64) >= 0`) wraparound semantics for callers reasoning over modular counters.
- **TCG limitations:**
  - Under QEMU TCG (`accel=tcg`), virtual timer delivery is subject to host OS scheduling jitter and binary translation pauses; guest tests assert monotonic ordering, non-premature tick/nanosecond bounds, and liveness rather than tight sub-millisecond wall-clock latency.

### 3. Kernel Thread Architecture (`arena-kernel/src/sched_core.rs`, `sched.rs`)

- **Identifiers and table capacity:**
  - Bounded `MAX_THREADS = 64` TCB table (`SchedulerCore`).
  - Stable 64-bit generation-checked `ThreadId = ((generation as u64) << 16) | (slot as u64)`. Reusing a slot increments `generation`, preventing stale `ThreadId` wakeups or queries from affecting a newly spawned thread.
- **Explicit bootstrap and idle contexts:**
  - Slot `0` (`BOOT_THREAD_SLOT`): represents the UEFI bootstrap execution context on the P02 guarded boot stack. It has `stack = None` (cannot be dynamically freed by the thread stack allocator).
  - Slot `1` (`IDLE_THREAD_SLOT`): dedicated kernel idle thread with its own dynamically allocated guarded stack. It is never enqueued in the ordinary FIFO ready queue, cannot be blocked, put to sleep, or exited (`SchedError::IdleCannotBlock` / `IdleCannotExit`), and runs whenever no other thread is runnable.
- **Lifecycle states (`ThreadState`):**
  - `Unused`: free TCB slot.
  - `Ready`: runnable and present in the FIFO ready queue (`in_ready_queue == true`).
  - `Running`: the unique currently executing thread (`current_slot`).
  - `Blocked`: waiting on a `WaitChannel` token (`u64`) or explicit wakeup (`wake_thread` / `wake_one` / `wake_all`).
  - `Sleeping { deadline_tick }`: waiting until `timer::ticks() >= deadline_tick`.
  - `Exited`: terminated (`exit_current` or return from entry function), queued in the FIFO `exited_queue` awaiting deferred reclamation (`in_exited_queue == true`).
  - `Reclaiming`: claimed by `reap_exited_threads` running on a **different** safe execution context while `SCHED` is released to call `mm::free_kernel_stack`, after which the TCB transitions back to `Unused`.
- **Safe deferred reclamation:**
  - An exiting thread NEVER frees its own stack or calls into `mm`. Instead, `exit_current()` marks its TCB `Exited`, enqueues it in `exited_queue`, and switches away to the next runnable thread (or idle).
  - `reap_exited_threads()` (called from the idle thread, production heartbeat thread, or callers) claims an exited slot (`Reclaiming`), drops `SCHED.lock()`, verifies the stack does not contain live `RSP`, calls `mm::free_kernel_stack`, and re-acquires `SCHED.lock()` to finish `Unused` transition.

### 4. Audited Context Switching ABI & FPU/SIMD Prohibition (`arena-kernel/src/context.rs`, `traps.rs`, `arch.rs`)

ArenaOS distinguishes two execution switch boundaries:

1. **Cooperative switch (`SwitchFrame` + `arena_switch_context`):**
   - `SwitchFrame` (`#[repr(C)]`, 64 bytes, compile-time offset assertions):
     `[0x00] rflags`, `[0x08] r15`, `[0x10] r14`, `[0x18] r13`, `[0x20] r12`, `[0x28] rbp`, `[0x30] rbx`, `[0x38] rip`.
   - `arena_switch_context(old_rsp_slot: *mut u64, new_rsp: u64)` (System V AMD64: `rdi`, `rsi`):
     - Called with `IF = 0`, `NON_SLEEPABLE_LOCK_DEPTH == 0`, `IRQ_HANDLER_DEPTH == 0`, and **zero live Rust references** to scheduler state (`SAVED_RSPS` is an independent `UnsafeCell<[u64; MAX_THREADS]>` accessed only under `IF = 0` inside `execute_switch`).
     - Pushes `rbx`, `rbp`, `r12`–`r15`, and `rflags` (the `call` instruction already pushed `rip` at `[rsp + 0x38]`), stores `rsp` into `*old_rsp_slot`, loads `rsp = new_rsp`, executes `cld` (enforcing SysV `DF = 0`), pops `rflags`, `r15`–`r12`, `rbp`, `rbx`, and executes `ret` to resume at the target's saved `rip`.
   - **New thread initial stack construction (`SwitchFrame::write_initial_frame`):**
     - `stack_top` is 4 KiB aligned (`% 16 == 0`). Writing the 64-byte `SwitchFrame` places `initial_rsp = stack_top - 64` (`% 16 == 0`), with `rip = arena_thread_trampoline`, `r12 = entry_fn`, `r13 = arg`, `rflags = 0x2` (`IF = 0, DF = 0`).
     - When `arena_switch_context` pops the 7 registers (56 bytes) and executes `ret` (popping `rip`, 8 bytes), `arena_thread_trampoline` begins with `RSP = stack_top` (`% 16 == 0`), clears `rbp = 0`, executes `cld`, loads `rdi = r12`, `rsi = r13`, and executes `call arena_thread_entry_rust`, pushing the 8-byte return address so `arena_thread_entry_rust` enters with exact SysV AMD64 alignment **`RSP % 16 == 8`**.
     - `arena_thread_entry_rust` verifies `IF == 0`, `DF == 0`, `NON_SLEEPABLE_LOCK_DEPTH == 0`, enables interrupts (`sti`), invokes `entry(arg)`, and on return calls `sched::exit_current()` (never returning to the trampoline).

2. **Asynchronous hardware timer preemption (`TrapFrame` + `arena_common_trap_entry` + `iretq`):**
   - When PIT IRQ 0 (`VEC_TIMER = 32`) fires, the CPU pushes the hardware interrupt frame (`SS`, `RSP`, `RFLAGS`, `CS`, `RIP`) onto the interrupted thread's stack with `IF = 0` (Interrupt Gate).
   - `arena_common_trap_entry` (P01) saves **all 15 integer GPRs** (`rax`–`r15`), clears `DF` (`cld`), aligns the stack, and calls `arena_trap_dispatch`.
   - `arena_trap_dispatch` calls `sync::irq_enter()`, `timer::handle_timer_irq()` (increments `TIMER_TICKS` and sends 8259A PIC **EOI before any context switch**), `sched::on_timer_tick(now)` (wakes due sleepers and checks the 2-tick time slice — **zero heap allocation, zero `mm` calls**), and `sync::irq_exit()`.
   - If `need_preempt` is true, while still on the interrupted thread's stack with `IF = 0`, `arena_trap_dispatch` calls `sched::preempt_current()`, which transitions the interrupted thread to `Ready`, selects the next runnable thread, drops `SCHED.lock()`, and calls `arena_switch_context`.
   - Because all 15 caller-saved and callee-saved GPRs plus `RIP`/`CS`/`RFLAGS`/`RSP`/`SS` live in `TrapFrame` on the preempted thread's stack, when the scheduler later switches back into that thread, `arena_switch_context` returns into `preempt_current` -> `arena_trap_dispatch` -> `arena_common_trap_entry`, which restores all 15 GPRs and executes `iretq` to restore the exact interrupted `RIP`, `RSP`, and `RFLAGS` (including `IF = 1` and user-visible arithmetic flags).

3. **FPU/SIMD and red-zone prohibition (until P05):**
   - **Compile-time:** `arena-kernel` targets `x86_64-unknown-none` (`soft-float`, `-mmx,-sse,-sse2`, `disable-redzone: true`).
   - **Artifact-level CI gate (`xtask/src/build.rs::check_kernel_elf`):** every built kernel ELF (`normal`, `qualify`, etc.) is disassembled via `objdump -d --no-show-raw-insn` and verified to contain **zero** FPU/MMX/SSE/AVX registers or control instructions and **zero** direct negative `(%rsp)` red-zone accesses.
   - **Hardware enforcement (`arch::enable_fpu_trap`):** `sched::init` sets `CR0.TS = 1` (Task Switched, bit 3) so any accidental execution of an x87/SSE/AVX instruction traps immediately with `#NM` (vector 7, fail-closed fatal exception) instead of silently corrupting unpreserved register state across threads.

### 5. Scheduler Policy & Synchronization (`arena-kernel/src/sched_core.rs`, `sync_model.rs`, `sync.rs`)

- **Policy:** Deterministic FIFO round-robin with `DEFAULT_TIME_SLICE_TICKS = 2` (~20 ms). Invariants (`SchedulerCore::check_invariants`) enforce: exactly one `Running` thread, `idle` never queued/blocked/exited, `in_ready_queue`/`in_exited_queue` flags match queue membership with zero duplicates, and `live_threads` matches non-`Unused` TCBs.
- **Lost-wakeup prevention (`block_on`, `WaitEvent`):** Callers hold `IrqGuard::enter()` (`IF = 0`) while checking the condition predicate and calling `block_on(channel, predicate)` (or `WaitEvent::wait`), so no timer IRQ or wake event can interleave between predicate inspection and transitioning to `Blocked`.
- **Single-CPU IRQ-safe synchronization (`IrqGuard`, `IrqLock<T>`):**
  - `IrqGuard` records `was_enabled = arch::interrupts_enabled()` on the caller's own stack frame before executing `cli`, and restores `sti` on `Drop` **only** if `was_enabled && !in_irq_context()`. Storing `was_enabled` per stack frame (rather than a global nesting counter) ensures switching away while holding an outer `IrqGuard` never leaks masked state into another thread.
  - `IrqLock<T>` wraps `IrqGuard` + an `AtomicBool` non-reentrancy latch + `NON_SLEEPABLE_LOCK_DEPTH` + optional `forbid_in_irq`:
    - `MM` (`mm.rs`) uses `IrqLock<MmState>` with `forbid_in_irq = true` — timer IRQs and exception handlers can never enter `MM` or allocate heap memory; recursive acquisition fails closed (`mm-reentrant`).
    - `SCHED` (`sched.rs`) uses `IrqLock<SchedulerCore>` with `forbid_in_irq = false` (callable from timer IRQ for `on_timer_tick` without ever touching `MM`).
    - **Lock ordering rule:** `SCHED` and `MM` are **never** held simultaneously (`spawn` allocates stack under `MM`, drops `MM`, then acquires `SCHED`; `reap_exited_threads` claims under `SCHED`, drops `SCHED`, then frees stack under `MM`). Calling any context switch while `NON_SLEEPABLE_LOCK_DEPTH != 0` or `IRQ_HANDLER_DEPTH != 0` fails closed via `sync::assert_can_switch()`.

### 6. Production Integration (`arena-kernel/src/runtime.rs`)

- `normal_boot` initializes `sched::init(info)` (bootstrap + idle thread + `CR0.TS = 1`), spawns the permanent `kernel_heartbeat_thread` on its own dynamically allocated guarded stack, enables interrupts (`sti`), sleeps 5 ticks through the real scheduler, emits `ARENAOS-KERNEL-IDLE` with live `cr3`, `heap_bytes`, `if=1`, `ticks`, `mono_ns`, `scheduler=rr-preemptive`, `threads`, and `switches`, and parks the bootstrap thread via `sched::park_forever()`.
- Between periodic 1-second monotonic-clock heartbeats (`ARENAOS-KERNEL-HEARTBEAT ticks=... mono_ns=... tid=... switches=... if=1`), the CPU resides in the dedicated idle thread executing atomic `sti; hlt` and reaping any exited threads.
- Production `arenaos.img` contains zero `test-exit` code, markers, or probes (`xtask::purity`).

## Consequences

- **Positive:** Genuine preemptive multitasking with verified 15-GPR preservation, guarded per-thread stacks, zero frame/heap/page-table leaks across 48-thread stress cycles, fail-closed ownership checks on dynamic mappings, hardware + static FPU/SIMD prohibition, and clean production integration.
- **Trade-offs / Deferred:**
  - Single-CPU only (`-smp 1`); `IrqLock<T>` does not spin across cores (SMP spinlocks + APIC/IPIs wait for P22).
  - Coarse ~10 ms PIT resolution subject to QEMU TCG jitter (APIC timer / TSC calibration deferred to later phases).
  - Fixed `MAX_THREADS = 64` and `MAX_THREAD_STACK_SLOTS = 64` (16 KiB per thread stack), bounded intentionally for P03.
  - FPU/SIMD prohibited in kernel until P05 implements explicit XSAVE/FXSAVE state management.

## Reconsideration triggers

- **P04 (Ring 3 & Process Address Spaces):** Extend TCBs with per-process address space (`CR3`) pointers, TSS `RSP0` kernel-stack updates on context switch, and user-mode `iretq`/`syscall` entry frames; move kernel image to higher half (Boot ABI v2).
- **P05 (FPU/SIMD Management):** Introduce lazy or eager XSAVE/FXSAVE per-thread state buffers, clear/manage `CR0.TS` safely, and allow user/kernel vector state only under explicit audited save/restore boundaries.
- **P22 (SMP):** Replace single-CPU `IrqLock` with ticket/MCS IRQ-safe spinlocks, migrate from 8259A PIC/PIT to Local APIC + I/O APIC + HPET/TSC, and introduce per-CPU runqueues and cross-CPU TLB shootdowns.
