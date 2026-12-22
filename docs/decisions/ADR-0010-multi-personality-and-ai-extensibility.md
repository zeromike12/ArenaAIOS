# ADR-0010 — Multi-Personality Core (`Native`/`Linux`/`WindowsNt`), Workspace-Native Compositor, and Ring 3 AI Extensibility ("Arena Caplets")

- **ID:** ADR-0010
- **Status:** accepted (approved by M, 2026-12-21)

## Context

With P03 (`Clock, Execution, and Scheduler`) accepted on `main` (`d6d34c6828da37da9c2b5c69b916ffb0ebb87b9e`, tested source `679ca72`), P04 introduces Ring 3 user-mode isolation, per-process address spaces, and syscall entry/exit. Decisions made in P04 directly determine the virtual address space layout, per-thread CPU state (`FS_BASE`/`GS_BASE`), syscall dispatch structure, and user-mode architecture for every subsequent phase.

Three strategic product requirements need to be baked cleanly into the foundation from P04 onward rather than retrofitted through breaking rewrites later:

1. **Multi-personality execution (`Native`, `Linux`, `WindowsNt`):** ArenaOS must natively run ArenaOS Native binaries, unmodified Linux x86-64 binaries (e.g., Blender), and unmodified Windows PE32+ x86-64 binaries (e.g., Win32/Direct3D creative and Unreal workflows) directly on x86-64 Ring 3 under one authoritative ArenaOS capability model.
2. **Workspace-native multi-desktop compositor:** Concurrent isolated desktops for both human work and autonomous agents (e.g., Desktop 0 Human alongside isolated Blender, Texturing, and Unreal Agent desktops with instant Tab-switching and takeover) should be built into the compositor from its initial P11 bring-up rather than bolted onto a single-desktop compositor in P27+.
3. **Safe OS-level AI extensibility:** Users and autonomous agents should be able to synthesize, verify, hot-load, upgrade, and roll back new OS-level capabilities without rebooting — without compromising kernel integrity, security boundaries, or auditability.

## Constraints

- **Constitutional boundaries (`AGENTS.md`):**
  - Original production-oriented Rust `no_std` kernel; no importing prior ArenaOS source, forking a foreign kernel, or making Linux/Windows the native ABI (`AGENTS.md` #1).
  - No agent-specific kernel hacks (`AGENTS.md` #4), no ambient authority, W^X/NX enforcement, zero memory before reassignment, fail closed (`AGENTS.md` #8).
  - Third-party components must have explicit license, origin, version, and patch tracking, with copyleft components isolated in separately tracked boundaries (`AGENTS.md` #10).
  - No hidden magic, weakened tests, or fabricated pass markers (`AGENTS.md` #9, #11, #12).
- **Hardware & ABI constraints (x86-64):**
  - Standard Linux ELF binaries expect lower-half addresses starting around `0x0000_0000_0040_0000` and per-thread TLS via `FS_BASE`.
  - Standard Windows PE32+ binaries expect lower-half default image bases starting at `0x0000_0001_4000_0000` (and DLLs throughout the lower canonical half), per-thread TEB access via `GS_BASE` (`gs:[0x30]`, `gs:[0x60]`), table-based SEH/VEH user-mode exceptions, two-stage `MEM_RESERVE`/`MEM_COMMIT` VMAs, and multi-object wait (`WaitForMultipleObjects`).
  - Kernel entry via `SYSCALL`/`SWAPGS` relies on `IA32_KERNEL_GS_BASE` vs active `IA32_GS_BASE`, requiring exact coordination so user `GS_BASE` never corrupts Ring 0 per-CPU scratch state.
- **Scope discipline:** P04 must remain tightly scoped to higher-half relocation, Ring 3 address spaces, syscall entry/exit, and structural hooks (`Personality` enum, `FS_BASE`/`GS_BASE` fields) — NOT premature implementation of Linux/Windows loaders, FPU/SIMD (`P05`), capabilities/IPC (`P06`), or AI orchestration (`P29`).

## Alternatives considered

### A. Kernel address space & Windows support

1. **Simplest: Keep the kernel identity-mapped in the lower half and defer Windows support indefinitely (or run Windows only inside a separate hypervisor VM):**
   - Rejected as the primary architecture. Leaving the kernel image in the lower canonical half causes unavoidable address collisions with standard Linux (`0x400000`) and Windows (`0x140000000`) binaries and forces an expensive Boot ABI rewrite later. Treating a nested hypervisor VM as the only Windows path sacrifices shared kernel capability enforcement, cross-workspace artifact handoff, unified compositor integration, and low-overhead concurrency (while an optional VM fallback remains non-evidence for native personality claims).
2. **Pure clean-room reimplementation of the entire Win32 GUI and Direct3D 11/12 stack from scratch in Rust:**
   - Rejected. Reimplementing decades of Win32 userland DLLs, COM/GDI/Direct3D 11/12 shader compilers, and Vulkan translators from scratch is multi-decade scope that violates `AGENTS.md` #3 ("Prefer existing tested components where their license, footprint and interface fit") and would stall ArenaOS before reaching working creative workflows.
3. **Hybrid Windows personality — clean-room original Rust kernel NT/PE64 personality + vetted open-source userland runtime/DXVK/vkd3d-proton in separately tracked `compat/windows/` boundary (chosen):**
   - Keeps Ring 0 100% original, small, and capability-enforced while leveraging mature, tested userland Win32/D3D translation layers in an explicit, audited license boundary.

### B. Multi-desktop compositor timing

1. **Simplest: Build a single-desktop compositor in P11 and refactor it for multi-session agent virtual desktops in P27:**
   - Rejected. Retrofitting focus isolation, per-workspace surface trees, clipboard boundaries, and input routing onto a global single-desktop compositor invites security bugs and throws away early integration testing. Designing `WorkspaceId` and Tab-switching into P11 costs minimal code upfront and proves desktop isolation continuously from Milestone 2 onward.
2. **Workspace-native `WorkspaceId` compositor with Tab-switching from P11 (chosen):**
   - Every window, input queue, clipboard, and display target is workspace-scoped from day one.

### C. OS-level AI extensibility

1. **Ring 0 AI hot-patching / dynamically loaded kernel modules synthesized by agents:**
   - Rejected unconditionally. Allowing AI-generated code (or prompt-influenced pipelines) to execute in Ring 0 destroys memory safety, bypasses hardware isolation, enables catastrophic kernel panics or silent privilege escalation, violates `AGENTS.md` #4 and #8, and makes security auditing impossible.
2. **Static-only OS with no runtime service extensibility (require full OS image rebuild and reboot for every new capability):**
   - Rejected. Prevents live agent-driven capability extension and slows iteration on workflow tooling, adapters, and policy services.
3. **Ring 3 Arena Caplets via Arena IDL v1 + live Service Broker + sandboxed build/verify/attest/approve/hot-load/rollback pipeline (chosen):**
   - Provides safe, reboot-free OS-level extensibility while keeping Ring 0 immutable and every AI-synthesized component strictly inside hardware-enforced Ring 3 capability and budget boundaries.

## Decision

M approves the following architectural baseline and prioritized P00–P36 roadmap:

1. **Higher-half kernel & multi-personality foundation starting in P04:**
   - **Boot ABI v2:** Relocate the kernel image into the canonical higher half so the entire canonical lower half (`0x0000_0000_0000_0000..0x0000_7FFF_FFFF_FFFF`) is reserved for per-process user address spaces (`0x400000` Linux, `0x140000000` Windows PE32+, native ELF64).
   - **Process `Personality` enum:** Carry an explicit `Personality` (`Native`, `Linux`, `WindowsNt`) per process from P04 so syscall dispatch, exception delivery, and VFS/handle translation route cleanly without ad-hoc global flags. P04 implements `Personality::Native` syscalls and fails closed (`ENOSYS`) on unimplemented personalities until their respective phases (`P17` Linux, `P24` Windows).
   - **Per-thread `FS_BASE` and `GS_BASE` hooks:** Include canonical-validated user `FS_BASE` and `GS_BASE` state in per-thread context structures and coordinate `SWAPGS` / `IA32_KERNEL_GS_BASE` cleanly on privilege transitions.
   - **Unified capability mediation:** Native handles (`P06`), Linux fds (`P17`), and Windows NT handles (`P24`) all map onto kernel capabilities (`Vmo`, `Channel`, `WaitSet`, `Job`/`Workspace` roots).
2. **Hybrid Windows NT personality (`P24–P26`, detailed in `docs/WINDOWS-PERSONALITY.md`):**
   - Original Rust Ring 0 `Personality::WindowsNt` (PE32+ validation/mapping, `GS_BASE`/TEB & PEB invariants, SEH/VEH user-mode exception delivery, `MEM_RESERVE`/`MEM_COMMIT` VMAs, `WaitForMultipleObjects` -> `WaitSet`, workspace-scoped case-insensitive VFS view).
   - Vetted userland Win32 runtime and DX11/DX12 translation layers (DXVK / vkd3d-proton over Vulkan/VirtIO-GPU Venus) isolated in a separately tracked `compat/windows/` license boundary (`AGENTS.md` #10).
3. **Workspace-native compositor from P11:**
   - First-class `WorkspaceId` virtual desktops, per-workspace surface/input/clipboard isolation, and instant human Tab-switching built into the initial P11 compositor and directly leveraged by P27–P31 multi-agent desktops.
4. **Ring 3 OS-level AI extensibility ("Arena Caplets", `P30`, detailed in `docs/AI-EXTENSIBILITY.md`):**
   - Typed **Arena IDL v1** (`P13`) + live **Service Broker** (`P08` core, `P15` live introspection, `P30` Caplet lifecycle).
   - Sandboxed synthesis/build -> automated positive/negative contract & isolation tests -> manifest attestation -> deterministic policy / human approval -> live hot-registration without reboot -> atomic rollback on fault or revocation.
   - **Zero Ring 0 AI patching.**
5. **Prioritized P00–P36 roadmap (`docs/ROADMAP.md`):**
   - Consolidates milestones into 6 sequential stages: Foundation (`P00–P08`), Multi-Desktop OS (`P09–P16`), Linux Native Support & 3D (`P17–P23`), Windows Native Support (`P24–P26`), AI-Native Multi-Agent Desktops & OS-Level AI Extensibility (`P27–P31`), and Physical Hardware, Install & 1.0 (`P32–P36`), followed by Post-1.0 growth.

## Consequences

- **Positive:**
  - Eliminates future breaking address-space or compositor rewrites by placing the higher-half kernel, `Personality` dispatch, `FS_BASE`/`GS_BASE` state, and `WorkspaceId` compositor boundaries at their natural phases (`P04`, `P06`, `P11`).
  - Native `WaitSet` (`P06`) cleanly serves Native async IPC, Linux `epoll`/`poll`, and Windows `WaitForMultipleObjects` through one verified kernel mechanism.
  - Preserves a small, audited, 100% original Ring 0 kernel while supporting real Linux and Windows creative workloads (Blender, texturing tools, Unreal/Windows workflows) inside isolated multi-agent desktops.
  - Enables genuine OS-level AI extensibility (Caplets) without ever trusting AI-generated code in Ring 0.
- **Trade-offs & Risks:**
  - P04 requires a clean Boot ABI v2 upgrade across `arena-abi`, `arena-boot`, `arena-kernel`, and `xtask` fixtures before Ring 3 tasks run.
  - Maintaining `compat/windows/` requires disciplined license compliance tracking (LGPL/MIT/zlib source, version, patch, and redistribution obligations per `AGENTS.md` #10).
  - Supporting both Wayland (`P19`) and Win32 (`P25`) display bridges increases compositor integration test surface; mitigating this requires keeping the native compositor protocol small, typed, and workspace-scoped from P11.

## Affected interfaces and tests

- **Boot & Memory (`P04`):** `docs/BOOT-ABI.md` (Boot ABI v2 higher-half kernel relocation), `arena-abi`, `arena-boot`, `arena-kernel` page-table/address-space setup, negative tests for lower-half kernel collision and non-canonical user addresses.
- **Process/Thread & Syscall ABI (`P04`–`P06`):** `Personality` enum, per-thread `FS_BASE`/`GS_BASE` save/restore and canonical validation tests, `SWAPGS` invariant audits, `ENOSYS` negative tests for unimplemented personalities, `WaitSet`/`Job`/`Workspace` capability tests (`P06`).
- **Compositor & Service Broker (`P08`, `P11`, `P13`, `P15`):** `WorkspaceId` isolation and Tab-switching tests (`P11`), Arena IDL v1 schema/codegen conformance (`P13`), live Service Broker introspection and least-privilege visibility tests (`P15`).
- **Windows Personality (`P24`–`P26`):** PE32+, TEB/PEB, SEH/VEH, VMA reserve/commit, `WaitForMultipleObjects` -> `WaitSet`, scoped case-insensitive VFS, Win32 GUI bridge, and D3D11/12 conformance + negative security tests (`docs/WINDOWS-PERSONALITY.md`).
- **Arena Caplets (`P30`):** Sandboxed build, automated positive/negative contract & isolation suite, attestation verification, approval-bypass negatives, hot-load, crash/revocation atomic rollback, and Ring 0 immutability verification (`docs/AI-EXTENSIBILITY.md`).

## Reconsideration triggers

- **Address-space / hardware changes:** If 5-level paging (`LA57`) or ARM64 brings different canonical address splits or TLS register conventions (e.g., `TPIDR_EL0`).
- **Graphics protocol shifts:** If upstream Mesa/Venus or DXVK/vkd3d-proton requirements change significantly before P22/P26, requiring an updated protocol or library selection ADR.
- **Licensing constraints:** If M's final license decision for ArenaOS original code requires adjusting the packaging or distribution boundary of `compat/windows/` components.
- **Security review findings:** If P35 threat modeling or fuzzing identifies any isolation weakness in cross-personality translation or Caplet sandboxing requiring stricter hardware enforcement (e.g., IOMMU, CET, or separate proxy processes).
