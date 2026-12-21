# Project state — P04 User-Mode Isolation, Higher-Half Kernel, and Multi-Personality Syscall Foundation

Date: 2026-12-21
Status: IN_PROGRESS (P04 — User-Mode Isolation, Higher-Half Kernel, and Multi-Personality Syscall Foundation)
Accepted phase: P03 Clock, Execution, and Scheduler — **ACCEPTED** by M (authoritative mainline `main` @ `d6d34c6828da37da9c2b5c69b916ffb0ebb87b9e`, PR [#8](https://github.com/zeromike12/ArenaAIOS/pull/8) merged, tested source SHA `679ca7212f6ff56f92b10cd38f24110e3b3dff73`)
Accepted mainline SHA: `d6d34c6828da37da9c2b5c69b916ffb0ebb87b9e`
Active branch: `arena/p04-user-mode-isolation` (based on accepted `main` `d6d34c6828da37da9c2b5c69b916ffb0ebb87b9e`)

## Active P04 Slice 0 Authorization (Architecture & Roadmap Alignment)

Authorized by M (2026-12-21) via `docs/decisions/ADR-0010-multi-personality-and-ai-extensibility.md`:

- **Multi-personality core foundation (starting P04):** Boot ABI v2 higher-half kernel image relocation keeping the full canonical lower half free for user address spaces (`0x400000` Linux, `0x140000000` Windows PE32+), per-process `Personality` enum (`Native`, `Linux`, `WindowsNt`), and per-thread `FS_BASE`/`GS_BASE` hooks. Native capabilities remain authoritative across every personality.
- **Workspace-native compositor (from P11):** First-class `WorkspaceId` virtual desktops and instant human Tab-switching built into the initial user-mode compositor rather than retrofitted later.
- **OS-level AI extensibility ("Arena Caplets", P30):** Ring 3 capability-isolated services built against Arena IDL v1 and discovered via the live Service Broker, with sandboxed build, automated positive/negative verification, attestation, human/policy grant, live hot-registration, and atomic rollback — explicitly forbidding Ring 0 AI patching.
- **Prioritized P00–P36 roadmap:** Updated `docs/ROADMAP.md`, `docs/ARCHITECTURE.md`, `docs/AI-WORKSPACES.md`, `docs/WINDOWS-PERSONALITY.md`, and `docs/AI-EXTENSIBILITY.md` to establish the unified engineering baseline before P04 kernel code slices begin.

## Summary of accepted P03 implementation (`main` @ `d6d34c6`, tested source `679ca72`)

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
   - Expanded workspace host tests to 146 tests and guest qualification suite to **34/34** guest assertions across both 256 MiB (`q`) and 512 MiB (`q512`), while preserving all 13 boot cases (`q`, `q512`, `n`, `h`, `p`, `x0`, `x1`, `x2`, `f0`..`f4`).

## Open decisions

- License selection for original ArenaOS kernel/native code (pending M).
- Physical hardware reference platform selection for P32–P36.
- KVM and physical-hardware qualification cadence for later phases (current qualification evidence is TCG-only).
- Access/merge policy for `main` (M retains merge authority; C retains independent review authority; short-lived phase branches opened via PR, not self-merged).
