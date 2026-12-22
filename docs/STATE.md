# Project state — P05 FPU/SIMD and Full Execution Context

Date: 2026-12-22
Status: READY_FOR_REVIEW (P05 — FPU/SIMD and Full Execution Context + Rule 22 Mandatory QEMU Display & Terminal Screenshots)
Accepted phase: P04 User-Mode Isolation, Higher-Half Kernel, and Multi-Personality Syscall Foundation — **ACCEPTED** by M (authoritative mainline `main` @ `4decfe99a742b0827a57802916ff320a7380f2ef`, PR [#9](https://github.com/zeromike12/ArenaAIOS/pull/9) merged)
Accepted mainline SHA: `4decfe99a742b0827a57802916ff320a7380f2ef`
Active branch: `arena/p05-fpu-simd-context` (tested source SHA `9b573a4ce551eaa56387610024bb2c8c2f3806f8`, `dirty: false`)
Proposed next phase: P06 — Native Object Model, Capabilities, and IPC (only after P05 C review and M acceptance)

## Summary of P05 implementation (branch `arena/p05-fpu-simd-context`, tested source `9b573a4`)

1. **Rule 22 — Mandatory QMP QEMU Display & Serial Terminal Screenshots (`AGENTS.md`, `docs/TESTING.md`, `xtask/src/{screenshot,vm,main,report,pipeline,verify}.rs`):**
   - Adopted **Rule 22** requiring every QEMU guest run (`run`, `guest`, `phase`, `accept`) to capture a genuine QEMU framebuffer screenshot via QMP `screendump` (`screenshots/<case>-qemu-display.png`, mandatory for `run`, `n`, `q`, `q512` and captured across all 13 cases) AND a rendered dark-theme serial terminal screenshot (`screenshots/<case>-terminal.png` for every case), hashed into `artifact-hashes.sha256` and recorded in `summary.json` and per-case receipts.
   - Built zero-dependency `#![forbid(unsafe_code)]` `xtask/src/screenshot.rs` (QMP Unix-socket `screendump` PPM P6 -> pure-Rust PNG encoder + 2×-scaled 5×7 font terminal PNG renderer with ANSI CSI stripping + 3 host unit tests).
   - Gated QMP capture on `ARENAOS-BOOT stage=framebuffer` / `ARENAOS-KERNEL-ENTRY` / `ARENAOS-KERNEL-HEARTBEAT` so initialized `1280×800` OVMF GOP screens are captured cleanly rather than pre-init placeholder screens; added fail-closed screenshot presence & SHA-256 verification to `xtask/src/verify.rs` (verified by `cargo xtask selftest`).

2. **FPU/SIMD Architecture, `ADR-0012`, and Pure Policy Model (`docs/decisions/ADR-0012-fpu-simd-context.md`, `arena-kernel/src/fpu_model.rs`, `arena-kernel/src/fpu.rs`):**
   - Authored `ADR-0012` specifying the `x87 + SSE2` baseline policy (`FpuPolicy::FxsaveSse2Only`), eager per-thread 512-byte `FXSAVE64`/`FXRSTOR64` context switching, clean zeroed thread reuse (`FCW = 0x037F`, `FSW = 0`, `FTW = 0`, `MXCSR = 0x1F80`, zeroed `ST0..7` and `XMM0..15`), and explicit AVX/`XSAVE` discovery gated off (`CR4.OSXSAVE = 0`) until later workloads demand wider vectors.
   - Implemented pure `#![forbid(unsafe_code)]` `arena-kernel/src/fpu_model.rs` (`FpuCpuidFeatures`, `select_fpu_policy`, `compute_fpu_control_regs`, `verify_fpu_control_regs`, `FxSaveArea`, `effective_mxcsr_mask`, `sanitize_mxcsr`, 3 host unit tests).
   - Implemented `arena-kernel/src/fpu.rs` with three dedicated audited `global_asm!` stubs in `.text.fpu` (`arena_fpu_init_hw`, `arena_fpu_fxsave`, `arena_fpu_fxrstor`), `fpu::init()` (verifying `FPU`/`FXSR`/`SSE`/`SSE2`, configuring `CR0.MP=1, NE=1, EM=0, TS=0` and `CR4.OSFXSR=1, OSXMMEXCPT=1, OSXSAVE=0`, probing live `MXCSR_MASK`), and `fpu::{save, restore, load_clean_default}`.
   - Fixed a latent P00 SysV AMD64 stack-alignment bug in `arena-kernel/src/entry.rs` (removed erroneous `sub rsp, 8` before `call kernel_main` that delivered `RSP % 16 == 0` instead of `8` into `kernel_main`, breaking 16-byte-aligned stack locals such as `FxSaveArea`) and updated `docs/BOOT-ABI.md`.

3. **Eager Per-Thread `FXSAVE64`/`FXRSTOR64` Context Switching & Scoped Soft-Float Audit (`sched_core.rs`, `sched.rs`, `xtask/src/build.rs`):**
   - Extended `SwitchPlan` with `prev_is_user`, `next_is_user`, and `prev_exiting` flags and added static 32 KiB `FPU_STATES: [FxSaveArea; MAX_THREADS]` in `sched.rs` (zero heap allocations during spawns, switches, or timer IRQs).
   - Eagerly saves outgoing user threads (`fxsave64`), restores incoming user threads (`fxrstor64`), initializes new Ring 3 threads to `FxSaveArea::clean_default()`, and scrubs both the static slot and live hardware registers on user-thread exit/reclaim so zero FPU/SIMD state leaks across reuse.
   - Extended `xtask::build::check_kernel_disassembly` to track enclosing function symbols and allow ONLY the exact audited mnemonics (`fxsave`/`fxsave64`/`fxrstor`/`fxrstor64`/`fninit`/`ldmxcsr`/`stmxcsr`) inside `arena_fpu_init_hw`, `arena_fpu_fxsave`, and `arena_fpu_fxrstor`, while still forbidding all `%xmm`/`%ymm`/`%zmm`/`%mm`/`%st`/`%k` registers everywhere and all negative `%rsp` red-zone accesses everywhere (+ unit test).

4. **Full Verification & Visual Evidence (`arena-abi/src/marker.rs`, `idt.rs`, `test_probes.rs`, `guest.rs`, `xtask`):**
   - `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and **170/170** host tests PASS (`arena-abi`: 50, `arena-boot`: 6, `arena-kernel` lib: 66 + `heap_aliasing`: 1, `xtask`: 47).
   - Expanded guest qualification suite from 42 to **47/47** guest assertions PASS across both 256 MiB (`q`, 3349 ms) and 512 MiB (`q512`, 3368 ms):
     1. `fpu-policy-and-ctrl`: live `CR0 = 0x80010033`, `CR4 = 0x300668`, `MXCSR_MASK = 0xFFFF`, `xsave=1`, `avx=1`, `policy=eager-fxsave-sse2`.
     2. `fpu-ring3-preempt-xmm-isolation`: two concurrent Ring 3 threads in separate `CR3`s continuously verifying all 16 `XMM0..XMM15` registers, distinct `MXCSR` rounding modes (`0x3F80` vs `0x5F80`), and distinct x87 `ST(0)` doubles across **557k+ / 585k+** iterations, **14** preemptive context switches, and `SYS_YIELD` (`corr1=0, corr2=0, zero_leak=1`).
     3. `fpu-ring3-reuse-clean-state`: dirty exit followed by slot reuse against a `0xCC`-poisoned user buffer proves clean `FCW = 0x037F`, `FSW = 0x0`, `MXCSR = 0x1F80`, and all 256 `XMM` bytes == `0` (`zero_leak=1`).
     4. `fpu-ring3-fp-fault-containment`: live Ring 3 x87 `#MF` (vector 16), live Ring 3 SSE2 misaligned `MOVDQA` `#GP(0)` (vector 13), live `CR4.OSXMMEXCPT = 1` + IDT vector 19 (`#XM`) gate verification, and clean default-state survivor (`zero_leak=1`).
     5. `fpu-ring3-avx-gated-ud`: Ring 3 VEX `vxorps` traps `#UD` (vector 6) cleanly under `CR4.OSXSAVE = 0` (`zero_leak=1`).
   - Clean `cargo xtask accept --mode full` on `9b573a4ce551eaa56387610024bb2c8c2f3806f8` (`dirty: false`): **13/13** boot cases PASS/EXPECTED (`126462 ms`, 0 budget violations), **26/26** Rule 22 screenshots captured (13 QMP display + 13 terminal) and visually inspected, **723/723** manifest entries verified by `./out/phase/verify.sh` and `cargo xtask verify out/phase`, `cargo xtask selftest` PASS, and complete `arenaos.img` purity (`xtask::purity`).

## Open decisions

- License selection for original ArenaOS kernel/native code (pending M).
- Physical hardware reference platform selection for P32–P36.
- KVM and physical-hardware qualification cadence for later phases (current P05 evidence is TCG-only; live `#XM` vector-19 delivery requires KVM/hardware due to upstream QEMU 8.2.2 TCG bug `#215`).
- Access/merge policy for `main` (M retains merge authority; C retains independent review authority; PR opened from `arena/p05-fpu-simd-context`, not self-merged).
