# Project state — P03 Clock, Execution, and Scheduler

Date: 2026-12-14
Status: READY_FOR_REVIEW (P03 Clock, Execution, and Scheduler — C reviews independently, M accepts; P04 not started)
Accepted phase: P02 Physical and Virtual Memory (authoritative mainline `main` @ `318ea7b8508cd006a7be78d36a6f9ab6b01f0d20`, PR [#7](https://github.com/zeromike12/ArenaAIOS/pull/7) merged, CI run [49312835591](https://github.com/zeromike12/ArenaAIOS/actions/runs/49312835591))
Accepted source SHA: `318ea7b8508cd006a7be78d36a6f9ab6b01f0d20`
Current candidate branch: `arena/p03-clock-execution-scheduler`
Proposed next phase: P04 — User mode, per-process address spaces, and syscalls (only after C review and M acceptance; see `docs/P04-HANDOFF.md`)

## Summary of P03 implementation

1. **Memory integration prerequisite & guarded stack lifecycle (`arena-kernel/src/phys.rs`, `paging.rs`, `stack.rs`, `mm.rs`, ADR-0009):**
   - Added `FrameMapState::Infrastructure` (`0xFE`, `MAX_PROTECTED_ALIASES = 253`) tagging all active kernel page-table frames (`new_cr3` PML4 and every dynamically allocated child table) so they cannot be mapped as ordinary memory (`MapError::InfrastructureFrame`) or freed (`FrameError::FrameStillMapped`) while retaining `FrameState::Allocated`.
   - Split privileged pre-`CR3` `map_bootstrap_page`/`map_bootstrap_range` from ordinary runtime dynamic `map_page`/`map_range`, which fail-closed rejects direct HHDM addresses (`HhdmPolicyViolation`), `Free` frames (`FrameNotAllocated`), `Reserved`/metadata/firmware/unmanaged frames (`UnownedFrame`), and active page-table frames (`InfrastructureFrame`).
   - Added `#![forbid(unsafe_code)]` 64-slot guarded stack allocator (`arena-kernel/src/stack.rs`) in `THREAD_STACK_VMAP_BASE` (`0xFFFF_A000_0100_0000`, 32 KiB stride: 4 KiB unmapped lower guard page + 16 KiB `RW+NX` stack + 12 KiB cushion) with atomic rollback on partial frame/mapping failure, unmap-before-free ordering, and active-`RSP` self-free protection in `mm::free_kernel_stack`.

2. **Monotonic clock over 8254 PIT (`arena-kernel/src/clock.rs`, `timer.rs`, ADR-0009):**
   - Pure `#![forbid(unsafe_code)]` monotonic clock conversion using exact 8254 PIT parameters (`1_193_182 Hz`, divisor `11_932`, ~10.00015 ms/tick) in overflow-safe `u128` arithmetic (`ticks_to_ns`, `ns_to_ticks_ceil`, `ms_to_ticks_ceil`, `MonotonicInstant`).
   - Deterministic sleep deadlines (`sleep_deadline_ticks`, `sleep_deadline_ns`) add a `+1` quantization guard tick so threads never wake prematurely before the requested duration, alongside saturating monotonic (`deadline_reached`) and wrap-safe (`wrapping_deadline_reached`) comparisons. Explicitly documents coarse ~10 ms resolution and TCG jitter limits without claiming wall-clock or nanosecond precision.

3. **Kernel threads & audited x86-64 context switching (`arena-kernel/src/sched_core.rs`, `context.rs`, `sched.rs`, `traps.rs`, `arch.rs`, ADR-0009):**
   - Generation-checked 64-bit `ThreadId`, bounded `MAX_THREADS = 64` TCB table, explicit lifecycle (`Unused`, `Ready`, `Running`, `Blocked`, `Sleeping`, `Exited`, `Reclaiming`), explicit bootstrap thread (slot 0), and unkillable/unblockable dedicated idle thread (slot 1).
   - Audited x86-64 `global_asm!` context switching (`arena_switch_context` + `arena_thread_trampoline`) distinguishing SysV cooperative switches (`64`-byte `#[repr(C)]` `SwitchFrame`) from asynchronous hardware-timer preemption (reusing P01's 22-qword `TrapFrame` saving all 15 GPRs + `RIP`/`CS`/`RFLAGS`/`RSP`/`SS` and returning via `iretq`).
   - Enforces exact SysV stack alignment (`RSP % 16 == 8`), `DF = 0` (`cld`), per-context `IF` preservation, zero live Rust borrows or locks across switches (`SAVED_RSPS` table independent of `IrqLock<SchedulerCore>`), deferred stack reclamation from a different safe stack, and three-layer FPU/SIMD + red-zone prohibition (`x86_64-unknown-none` soft-float + `xtask::build` ELF disassembly audit + hardware `CR0.TS = 1` `#NM` trap until P05).

4. **Deterministic single-CPU preemptive scheduler & IRQ-safe synchronization (`arena-kernel/src/sched_core.rs`, `sched.rs`, `sync_model.rs`, `sync.rs`, ADR-0009):**
   - Bounded FIFO round-robin scheduler (`DEFAULT_TIME_SLICE_TICKS = 2` ≈ 20 ms) supporting timer-driven preemption, cooperative `yield_now`, deadline sleep (`sleep_ticks`, `sleep_ns`, `sleep_ms`), race-free blocking and explicit wakeup (`block_on`, `WaitEvent`, `wake_one`, `wake_all`, `wake_thread`) preventing lost wakeups, idle fallback (`sti; hlt`), thread exit, and deferred reaping.
   - 8259A PIC EOI is sent once **before** any preemptive switch; timer IRQ never allocates heap memory or enters `MM`.
   - `IrqGuard` preserves nested `RFLAGS.IF` per stack frame across arbitrary nesting and cooperative switches; `IrqLock<T>` enforces non-reentrancy, `forbid_in_irq` (on `MM`), and `NON_SLEEPABLE_LOCK_DEPTH` (failing closed if a switch is attempted while any lock is held).

5. **Production execution & full verification (`arena-kernel/src/runtime.rs`, `guest.rs`, `test_probes.rs`, `arena-abi/src/marker.rs`, `xtask/src/*`, `.github/workflows/product.yml`):**
   - Production `normal_boot` (`arenaos.img`) initializes the scheduler and dedicated idle thread, spawns permanent `kernel_heartbeat_thread` on its own guarded stack, sleeps via monotonic deadlines, emits `ARENAOS-KERNEL-IDLE` (`scheduler=rr-preemptive`, `mono_ns`, `threads`, `switches`) and periodic `ARENAOS-KERNEL-HEARTBEAT` lines (`ticks`, `mono_ns`, `tid`, `switches`, `if=1`), and preserves complete `xtask::purity` separation.
   - Expanded workspace host tests to 146 tests (covering dynamic ownership, stack rollback, clock math/wraparound, sync model, scheduler fairness/exhaustion/reclaim, ELF disassembly audit, and P03 normal-boot classifier negatives).
   - Expanded guest qualification suite from 25 to **34/34** guest assertions across both 256 MiB (`q`) and 512 MiB (`q512`), including true zero-yield CPU-bound hardware preemption with 15-GPR verification, thread-stack guard `#PF`, nested IRQ sync + concurrent heap allocations, and 48-thread stress/reclamation with exact 0-frame/0-PT/0-heap leak accounting, while preserving all 13 boot cases (`q`, `q512`, `n`, `h`, `p`, `x0`, `x1`, `x2`, `f0`..`f4`).

## Open decisions

- License selection (pending M).
- Reference physical hardware and KVM/hardware qualification cadence for later phases (current evidence is TCG-only).
- Higher-half kernel image relocation (Boot ABI v2) design for P04 user-mode lower-half address spaces.
- Access/merge policy for `main` (M retains merge authority; C retains independent review authority; PR opened from `arena/p03-clock-execution-scheduler`, not self-merged).
