# ADR-0012 — x87/SSE2 Baseline Policy, Eager `FXSAVE`/`FXRSTOR` Per-Thread Context Isolation, and Scoped Ring 0 Soft-Float Enforcement (P05)

- **Status:** proposed (P05)
- **Context:** P04 (`main` @ `4decfe9`) established Boot ABI v2 higher-half execution, Ring 3 user mode, per-process address spaces, `SYSCALL`/`SYSRETQ` + `SWAPGS`, `SMEP`/`SMAP`, and Ring 3 fault containment, while deliberately keeping `CR0.TS = 1` so any x87/MMX/SSE/AVX instruction faulted with `#NM` (vector 7). Every real x86-64 Rust, C, Linux, and Windows userspace binary depends on the SysV AMD64 / Windows x64 `x87 + SSE2` ABI (`XMM0–XMM15`, `MXCSR`, `FCW`). P05 enables full, leak-free Ring 3 `x87 + SSE2` execution while preserving Ring 0 soft-float purity and zero third-party runtime dependencies (ADR-0004).
- **Constraints:**
  - Single CPU (`-smp 1`), x86-64 4-level paging (`LA48`), QEMU TCG + OVMF (TCG-only evidence explicitly labeled; hardware/KVM evidence tracked separately per `docs/TESTING.md`).
  - Zero third-party runtime dependencies (ADR-0004).
  - Ring 0 kernel Rust code MUST remain soft-float (`x86_64-unknown-none`, `-mmx,-sse,-sse2`, zero red zone) so interrupts, traps, and non-blocking syscalls never clobber user vector registers.
  - Pure FPU/SIMD feature validation and `FxSaveArea` layout logic MUST remain `#![forbid(unsafe_code)]` in `arena-kernel/src/lib.rs` (`fpu_model.rs`) for host testing.
  - AVX/AVX-512 and `XSAVE`/`XCR0` extended state are **discovered and reported**, but remain gated off by policy until later phases (Mesa/3D/Linux/Windows workloads) require them (`docs/ROADMAP.md`).

## Alternatives Considered

1. **Lazy FPU/SIMD switching via `CR0.TS = 1` and `#NM` (vector 7) trap handler:**
   - Rejected. Lazy switching introduces complex `#NM` exception reentrancy and ownership tracking (and future SMP IPI shootdown requirements for remote FPU owners), adds trap overhead on every thread using SSE2 (virtually every x86-64 userspace thread), and is historically vulnerable to speculative-execution FPU state leakage (CVE-2018-3665 / "LazyFP").
2. **Enable full `XSAVE` + AVX/AVX-512 immediately in P05:**
   - Rejected for P05. Variable CPUID-sized save areas and dynamic `XCR0` state policies add complexity not yet required by P06–P15 native workloads; `docs/ROADMAP.md` explicitly specifies `x87/SSE2 minimum and feature policy; AVX/XSAVE extensions gated separately by demand`.
3. **Eager per-thread 512-byte `FXSAVE64`/`FXRSTOR64` isolation (`x87 + SSE2` baseline) + explicit `XSAVE`/AVX discovery gated off + scoped Ring 0 disassembly audit** — **chosen**.

## Decision

### 1. CPU Feature Discovery & Hardware Configuration (`fpu_model.rs`, `fpu.rs`)

- **CPUID policy (fail closed):**
  - Query `CPUID.(EAX=1)`: require `EDX[0]` (`FPU`), `EDX[24]` (`FXSR`), `EDX[25]` (`SSE`), and `EDX[26]` (`SSE2`). Fail closed if any baseline bit is absent.
  - Probe `ECX[26]` (`XSAVE`) and `ECX[28]` (`AVX`) plus `CPUID.(EAX=0xD, ECX=0)` (when `XSAVE` is present) to record hardware capabilities honestly, while keeping `CR4.OSXSAVE = 0` (`FpuPolicy::FxsaveSse2Only`). Any Ring 3 AVX/VEX/EVEX instruction traps deterministically with `#UD` (vector 6), cleanly contained as `ThreadExitStatus::Faulted(6)`.
- **Control register configuration (`fpu::init()`):**
  - `CR0`: clear `CR0.EM` (bit 2) and `CR0.TS` (bit 3); set `CR0.MP` (bit 1) and `CR0.NE` (bit 5, native x87 `#MF` vector 16 exceptions).
  - `CR4`: set `CR4.OSFXSR` (bit 9, enabling `FXSAVE`/`FXRSTOR` and SSE/SSE2) and `CR4.OSXMMEXCPT` (bit 10, enabling unmasked SIMD `#XM` vector 19 exceptions); keep `CR4.OSXSAVE` (bit 18) cleared.
  - Execute audited `arena_fpu_init_hw` (`fninit` + `ldmxcsr(0x1F80)`) and probe the hardware `MXCSR_MASK` via a scratch `fxsave64` (falling back to Intel SDM default `0x0000_FFBF` if zero).

### 2. Per-Thread `FxSaveArea` & Zero-Leak Lifecycle (`fpu_model.rs`, `fpu.rs`, `sched.rs`)

- **Architectural 512-byte 64-bit `FXSAVE` area (`#[repr(C, align(16))]`):**
  - `FXSAVE_SIZE = 512`, 16-byte aligned (pinned with compile-time `size_of`/`align_of` assertions).
  - Clean architectural default (`FxSaveArea::clean_default()`):
    - `FCW` (`+0x00`, `u16`): `0x037F` (64-bit precision, round-to-nearest, all x87 exceptions masked).
    - `FSW` (`+0x02`, `u16`): `0x0000`; `FTW` (`+0x04`, `u8`): `0x00` (all x87 stack slots empty).
    - `MXCSR` (`+0x18`, `u32`): `0x1F80` (all 6 SSE exceptions masked, round-to-nearest, DAZ=0, FTZ=0).
    - `ST0..ST7` (`+0x20..+0xA0`) and `XMM0..XMM15` (`+0xA0..+0x1A0`): all zeroed (`0x00`).
- **Static per-slot storage (`FPU_STATES: [FxSaveArea; MAX_THREADS]` = 32 KiB in `.bss`):**
  - Lives outside `IrqLock<SchedulerCore>` (identical discipline to `SAVED_RSPS`) and is accessed strictly with `IF = 0` — zero heap allocations during spawns, switches, or timer IRQs.
  - **Eager context-switch contract (`sched::execute_switch`, `IF = 0`):**
    1. If the outgoing thread is `ThreadMode::User`, execute `arena_fpu_fxsave(&mut FPU_STATES[prev_slot])` to snapshot its complete `x87 + SSE2 + MXCSR` state.
    2. If the incoming thread is `ThreadMode::User`, execute `arena_fpu_fxrstor(&FPU_STATES[next_slot])` to restore its exact state before resuming.
    3. When entering Ring 3 for the first time (`arena_user_thread_entry_rust`), execute `arena_fpu_fxrstor(&FPU_STATES[current_slot])` right before `arena_enter_usermode` so the thread begins with guaranteed clean architectural state (`FCW=0x037F`, `MXCSR=0x1F80`, `XMM0..15=0`, `ST0..7=0`).
    4. On thread spawn (`spawn_user`) AND thread exit/reclaim (`exit_current_with_status` / `reap_exited_threads`), scrub `FPU_STATES[slot] = FxSaveArea::clean_default()` and restore hardware to clean default when exiting a user thread so zero stale FPU/SIMD secrets ever survive across thread reuse (`AGENTS.md` #8).

### 3. Scoped Ring 0 Soft-Float Audit (`xtask/src/build.rs`)

- Ring 0 Rust code stays strictly soft-float (`x86_64-unknown-none`).
- `xtask::build::check_kernel_disassembly` tracks the enclosing function symbol `<name>:` from `objdump -d --no-show-raw-insn` and permits ONLY the exact audited save/restore/init mnemonics (`fxsave64`, `fxrstor64`, `fninit`, `ldmxcsr`, `stmxcsr`) inside the exact dedicated assembly symbols (`arena_fpu_fxsave`, `arena_fpu_fxrstor`, `arena_fpu_init_hw`).
- Any FPU/MMX/SSE/AVX register (`%xmm`, `%ymm`, `%zmm`, `%mm`, `%st`, `%k`) or any FPU/SIMD instruction anywhere else in kernel `.text` (and any direct negative `(%rsp)` red-zone access everywhere) remains a build-failing audit error.

### 4. Fault Containment (`#MF`, `#XM`, SSE2 `#GP`, `#UD`)

- Ring 3 unmasked x87 exceptions (`#MF`, vector 16), SSE2 alignment faults (`MOVDQA` `#GP(0)`, vector 13), unmasked SIMD exceptions (`#XM`, vector 19 on KVM/bare metal), and gated-off AVX instructions (`#UD`, vector 6) all trap through `arena_common_trap_entry` with `(frame.cs & 3) == 3`, are contained cleanly as `ThreadExitStatus::Faulted(UserFaultInfo)`, and leave Ring 0 and all sibling threads' FPU/SIMD state intact.
- **TCG emulation note:** QEMU 8.2.2 TCG does not emulate unmasked SSE `#XM` (vector 19) delivery on SSE arithmetic or reserved-bit `#GP` on `LDMXCSR` (upstream QEMU GitLab `#215`). P05 TCG qualification therefore proves live Ring 3 `#MF` (vector 16), live Ring 3 SSE2 misaligned `MOVDQA` `#GP(0)` (vector 13), live `CR4.OSXMMEXCPT = 1`, live IDT gate 19 (`#XM`) wiring, and clean survivor state; live `#XM` vector-19 delivery remains tracked as a KVM/hardware evidence gap in `docs/LIMITATIONS.md`.

## Consequences

- **Positive:** Complete, deterministic `x87 + SSE2` isolation for Ring 3 processes with zero `#NM` trap races, zero LazyFP speculative leakage, zero heap allocation during switches, clean thread reuse, and mechanical CI verification of Ring 0 soft-float purity.
- **Trade-offs / Deferred:** 32 KiB static `.bss` for 64 × 512-byte save areas; AVX/AVX-512/`XSAVE` remain disabled by policy (`#UD` if attempted in Ring 3) until later phases require wider vectors; current qualification evidence is QEMU TCG-only (KVM/hardware FPU evidence remains an explicitly logged environment gap).

## Affected Interfaces and Tests

- `arena-kernel/src/fpu_model.rs` (pure `#![forbid(unsafe_code)]` CPUID policy, `FxSaveArea`, host tests).
- `arena-kernel/src/fpu.rs` (hardware init, `arena_fpu_fxsave`/`arena_fpu_fxrstor`/`arena_fpu_init_hw` `global_asm!`).
- `arena-kernel/src/{arch,sched_core,sched,runtime,guest,test_probes,lib,main}.rs`.
- `arena-abi/src/marker.rs` (new P05 Ring 3 FPU/SIMD qualification assertions).
- `xtask/src/{build,purity,pipeline,env,verify}.rs` (scoped FPU disassembly allowlist, P05 purity/phase updates).

## Reconsideration Triggers

- **P18–P26 (Linux Dynamic / Mesa 3D / Blender / Windows DX11-12):** Enable `CR4.OSXSAVE` + `XCR0` (`SSE | AVX`) with dynamically sized `XSAVE`/`XRSTOR` buffers when target userspace binaries demand AVX/AVX2.
- **P21 (SMP):** Eager `FXSAVE`/`FXRSTOR` naturally extends to per-CPU scheduling without cross-CPU FPU owner IPIs.
