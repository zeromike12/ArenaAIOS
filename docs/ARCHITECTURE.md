# Architecture baseline

Updated 2026-12-21 to incorporate `docs/decisions/ADR-0010-multi-personality-and-ai-extensibility.md` (approved by M).

## Design principles

- Original non-Unix native model. POSIX/Linux and Windows NT/Win32 APIs are personality adapters for software, not the core identity/permission/process model. Standards like ELF, PE32+, UTF-8, USB, TCP/IP, UEFI and PCIe are not Unix dependencies.
- x86-64 first, UEFI first, QEMU Q35 first. Use pinned OVMF/firmware and a fixed VM specification; a physical reference PC comes later. No BIOS, ARM64 or broad hardware support until mainline gates warrant it.
- Rust `no_std` privileged core, native Rust services and tooling where practical, C/C++ ports through explicit C ABI, small assembly entry glue. Use stock Rust targets initially (`x86_64-unknown-none`, `x86_64-unknown-uefi` as applicable) and a pinned toolchain. Avoid custom compiler or language until necessary. Host tooling: Cargo xtask Rust, minimal shell scripts/CI.
- Modular privileged core: memory/address spaces, traps and interrupts, scheduling/thread lifecycle, IPC and capability enforcement, low-level hardware control. Choose in-kernel vs isolated services deliberately (latency, failure containment and driver bring-up). Native ABI is not dictated by a microkernel ideology. Stable internal interfaces allow moving a service later. Device access and DMA ownership explicit; design for IOMMU but do not claim isolation without hardware/tests.
- User-mode services: init/launch, Service Broker, namespaces/files, package/update, workspace-aware compositor/session/input routing, network, agent manager, and Ring 3 Arena Caplets as they mature. No agent model and no AI-generated hot-patching in ring 0. Early in-kernel bring-up components may exist only if labeled and migration planned; milestone gates require the appropriate isolation.

## Native object model

Define a compact versioned ABI with fixed-width scalar types, explicit handle ownership, documented error codes and bounds. Kernel-managed per-process capability tables grant typed object rights; no ambient authority by default, no raw pointers as handles. Objects include address spaces, threads/processes, virtual memory objects (`Vmo`), IPC endpoints (`Channel`), multi-object wait queues (`WaitSet`), events/timers, `Job`/`Workspace` roots, and resource/service handles. Generation/lifetime management prevents stale handles; transfer/duplication checks rights and revocation semantics. Mapped buffers must not create unintended authority. Model parent/child job and workspace resource ownership; process identifiers are not permissions.

Native application loader accepts ELF64 with validated program headers, relocation policy, nonoverlap, entry point, W^X and user mappings. Start static executable fixtures; PIE and dynamic loader follow. Separate native ABI version from Linux and Windows syscall personalities. `repr(C)` only where needed; explicit byte-order/layout/alignment in specs. Initial calling convention selected by P06/P07 ADR, not arbitrarily frozen in P00.

## Multi-personality process model (`Native`, `Linux`, `WindowsNt`)

ArenaOS executes Native, Linux, and Windows x86-64 binaries directly as same-ISA Ring 3 processes on a single ArenaOS kernel core, distinguished by an explicit per-process `Personality` enum (`Native`, `Linux`, `WindowsNt`) introduced in P04 (see `docs/decisions/ADR-0010-multi-personality-and-ai-extensibility.md`):

- **Higher-half kernel & full lower-half user space (Boot ABI v2, P04):** Relocating the kernel image into the canonical higher half keeps the entire canonical lower half (`0x0000_0000_0000_0000..0x0000_7FFF_FFFF_FFFF`) free for per-process user address spaces. This accommodates standard Linux ELF defaults (`0x400000`), native ELF64 layouts, and standard Windows PE32+ image bases (`0x140000000`) without virtual address collisions against kernel text, data, HHDM, heap, or kernel stacks.
- **Per-thread segment bases (`FS_BASE` and `GS_BASE`):** Each thread's architectural state carries user `FS_BASE` (Linux TLS) and user `GS_BASE` (Windows TEB), saved and restored across context switches with canonical lower-half validation and strict `SWAPGS` / `IA32_KERNEL_GS_BASE` coordination on Ring 3 <-> Ring 0 transitions.
- **Authoritative capability mediation across every personality:** Native handles, Linux file descriptors, and Windows NT handles all translate to scoped kernel capabilities under the process's `Job`/`Workspace` policy. No personality receives ambient filesystem access, raw kernel pointers, or weakened W^X/NX invariants.

### Linux binary personality (`Personality::Linux`, P17–P23)

Same-ISA application instructions execute directly in user mode; kernel dispatches Linux-ABI syscalls according to process personality. An ELF interpreter/loader, Linux userspace runtime, `FS_BASE` TLS, signals, futex, mmap, fd semantics, clocks, process lifecycle, `/proc`/`/dev` compatibility and socket/event semantics grow with application requirements. Preserve Linux-visible error/flag/struct semantics with differential tests against pinned Linux. Native capabilities remain authoritative; compatibility handles are translated to scoped native objects. Do not import a Linux kernel or pretend unsupported syscalls succeeded. Pin distro/runtime and binary fixtures. Static tests first, then dynamic glibc/musl userspace, then real GUI software through Wayland-compatible display service or narrowly scoped X compatibility as selected later. A virtualized Linux guest is a separate optional fallback, not evidence of Linux ABI support.

### Windows binary personality (`Personality::WindowsNt`, P24–P26)

Same-ISA PE32+ x86-64 binaries execute directly in Ring 3 under `Personality::WindowsNt` using a hybrid architecture: an original clean-room kernel personality (PE32+ validation/mapping, `GS_BASE`/TEB & PEB invariants, SEH/VEH user-mode exception delivery, two-stage `MEM_RESERVE`/`MEM_COMMIT` VMAs, `WaitForMultipleObjects` mapped directly onto native `WaitSet`, and workspace-scoped case-insensitive VFS views) paired with vetted userland Win32 and Direct3D translation libraries (e.g., Win32 userland runtime, DXVK, vkd3d-proton over Vulkan/VirtIO-GPU Venus) isolated inside a separately tracked `compat/windows/` license boundary (`AGENTS.md` #10). Full architectural contract, positive/negative verification gates, and explicit non-claims are specified in `docs/WINDOWS-PERSONALITY.md`.

## Graphics, workspace-native compositor, and drivers

1. UEFI GOP framebuffer info saved before ExitBootServices; kernel owns mappings after exit. No ongoing UEFI boot-service calls. Serial is primary early evidence; framebuffer visual smoke is supplemental.
2. PCI enumeration/IRQ/DMA interfaces, VirtIO modern PCI transport, block/input/net/GPU as needed. Start a single explicit VM device config, use deterministic simulated device fixtures for host tests. Avoid writing every physical driver at once.
3. **Workspace-native compositor (from P11):** The user-mode compositor treats `WorkspaceId` virtual desktops and instant human Tab-switching as first-class primitives from its initial P11 bring-up rather than retrofitting multi-desktop isolation later. Each workspace owns a scoped surface registry, focus/z-order state, damage tracking, input queue, and clipboard boundary, allowing Native (P11+), Linux Wayland (P19+), Windows Win32 (P25+), and concurrent agent virtual displays (P27+) to share one verified isolation model. Software rendering first; virtual GPU accelerated path later.
4. Reuse established graphics stack (Mesa software renderer, then a virtual accelerated backend via VirtIO-GPU Venus/VirGL). Porting Mesa requires substantial OS-facing memory/thread/display/driver work; VirGL/Venus is not automatic for a non-Linux guest. Choose one virtual protocol; prove API and rendering conformance. Physical GPU support is a distinct, vendor-sensitive project; no assumption that Linux or Windows binary kernel drivers work.

## OS-level AI extensibility (Arena Caplets, P30)

ArenaOS supports OS-level extensibility by AI agents and human operators **exclusively in Ring 3** via capability-isolated services called **Arena Caplets** (see `docs/AI-EXTENSIBILITY.md` and `docs/decisions/ADR-0010-multi-personality-and-ai-extensibility.md`):

- **Typed introspection:** Services expose versioned **Arena IDL v1** contracts (P13) discoverable through the live **Service Broker** (core in P08, live introspection in P15) subject to least-privilege workspace visibility.
- **Verified lifecycle:** Candidate Caplets are built inside a sandboxed workspace, subjected to automated positive and negative contract/isolation verification, bound to an attested manifest (exact binary digest, declared capabilities, resource budgets), gated by deterministic policy and human approval for elevated grants, hot-registered without OS reboot, and atomically rolled back on fault, budget violation, or revocation.
- **Hard privilege boundary:** **Ring 0 AI hot-patching is strictly forbidden.** No agent or Caplet may modify kernel code, load dynamic Ring 0 modules, or obtain ambient authority.

## Files and hardware

Initial read-only boot volume (initramfs) and a simple documented file namespace, then VirtIO block and a narrow writable volume implementation with workspace-scoped namespaces. Evaluate an established format/library or new on-disk design before committing; no improvised corruption-prone production FS. Separate test media from physical host disks. Recovery, durability, updates and install are first-class gates. Standard USB/xHCI/HID, NVMe, ACPI, PCIe, timers/interrupt controllers and a reference network adapter before expanding compatibility.

## Performance

Choose simple structures and correct algorithms, then profile. Avoid blanket zero-copy, lock-free or per-core optimizations until measured. Use batched IPC/shared memory for large buffers with permission checking. Per-core scheduling/memory where beneficial; preserve responsiveness and fairness. Compare memory footprint, idle CPU, syscall/IPC, allocation, scheduling, file/network throughput, frame latency and concurrent agent loads to pinned Linux baseline on comparable hardware. No guaranteed across-the-board win.

## Non-goals for bootstrap

New language/compiler, custom boot firmware, full POSIX, clean-room reimplementation of all Win32/Direct3D from scratch, kernel-mode Linux or Windows third-party drivers, Ring 0 AI code patching, broad GPU drivers, Wi-Fi, hypervisor, model inference in kernel, browser engine from scratch, custom filesystems without rationale, general ARM port, entire Unix tool suite. No desktop running on a host OS counted as an ArenaOS desktop. No source reuse from the former project.

## Architecture decision record policy

Each ADR: ID, status, context, constraints, alternatives (incl. simplest), decision, consequences, affected interfaces/tests and reconsideration trigger. Early choices requiring M review: license; native syscall and capability semantics; filesystem; driver privilege split; graphics protocol; Linux/Windows runtime targets and license boundaries; physical reference hardware; model/provider integration. Prioritize reversible decisions; do not write speculative implementation.

## Related architectural specifications

- `docs/decisions/ADR-0010-multi-personality-and-ai-extensibility.md` — Multi-personality core, workspace-native compositor, and Ring 3 Arena Caplets decision record.
- `docs/WINDOWS-PERSONALITY.md` — Architectural contract for `Personality::WindowsNt` and `compat/windows/` boundary.
- `docs/AI-WORKSPACES.md` — AI-native multi-session workspace and multi-agent orchestration specification.
- `docs/AI-EXTENSIBILITY.md` — Architectural contract for Ring 3 Arena Caplets, Arena IDL introspection, and verification/rollback pipeline.
