# Architecture baseline (proposed)

## Design principles

- Original non-Unix native model. POSIX/Linux APIs are adapters for software, not the core identity/permission/process model. Standards like ELF, UTF-8, USB, TCP/IP, UEFI and PCIe are not Unix dependencies.
- x86-64 first, UEFI first, QEMU Q35 first. Use pinned OVMF/firmware and a fixed VM specification; a physical reference PC comes later. No BIOS, ARM64 or broad hardware support until mainline gates warrant it.
- Rust `no_std` privileged core, native Rust services and tooling where practical, C/C++ ports through explicit C ABI, small assembly entry glue. Use stock Rust targets initially (`x86_64-unknown-none`, `x86_64-unknown-uefi` as applicable) and a pinned toolchain. Avoid custom compiler or language until necessary. Host tooling: Cargo xtask Rust, minimal shell scripts/CI.
- Modular privileged core: memory/address spaces, traps and interrupts, scheduling/thread lifecycle, IPC and capability enforcement, low-level hardware control. Choose in-kernel vs isolated services deliberately (latency, failure containment and driver bring-up). Native ABI is not dictated by a microkernel ideology. Stable internal interfaces allow moving a service later. Device access and DMA ownership explicit; design for IOMMU but do not claim isolation without hardware/tests.
- User-mode services: init/launch, namespaces/files, package/update, compositor/session/input routing, network and agent manager as they mature. No agent model in ring 0. Early in-kernel bring-up components may exist only if labeled and migration planned; milestone gates require the appropriate isolation.

## Native object model

Define a compact versioned ABI with fixed-width scalar types, explicit handle ownership, documented error codes and bounds. Kernel-managed per-process capability tables grant typed object rights; no ambient authority by default, no raw pointers as handles. Objects include address spaces, threads/processes, memory regions, IPC endpoints, events/timers and resource/service handles. Generation/lifetime management prevents stale handles; transfer/duplication checks rights and revocation semantics. Mapped buffers must not create unintended authority. Model parent/child job and workspace resource ownership; process identifiers are not permissions.

Native application loader accepts ELF64 with validated program headers, relocation policy, nonoverlap, entry point, W^X and user mappings. Start static executable fixtures; PIE and dynamic loader follow. Separate native ABI version from Linux syscall personality. `repr(C)` only where needed; explicit byte-order/layout/alignment in specs. Initial calling convention selected by P06/P07 ADR, not arbitrarily frozen in P00.

## Linux binary personality

Same-ISA application instructions execute directly in user mode; kernel dispatches Linux-ABI syscalls according to process personality. An ELF interpreter/loader, Linux userspace runtime, TLS, signals, futex, mmap, fd semantics, clocks, process lifecycle, `/proc`/`/dev` compatibility and socket/event semantics grow with application requirements. Preserve Linux-visible error/flag/struct semantics with differential tests against pinned Linux. Native capabilities remain authoritative; compatibility handles are translated to scoped native objects. Do not import a Linux kernel or pretend unsupported syscalls succeeded. Pin distro/runtime and binary fixtures. Static tests first, then dynamic glibc/musl userspace, then real GUI software through Wayland-compatible display service or narrowly scoped X compatibility as selected later. A virtualized Linux guest is a separate optional fallback, not evidence of Linux ABI support.

## Graphics and drivers

1. UEFI GOP framebuffer info saved before ExitBootServices; kernel owns mappings after exit. No ongoing UEFI boot-service calls. Serial is primary early evidence; framebuffer visual smoke is supplemental.
2. PCI enumeration/IRQ/DMA interfaces, VirtIO modern PCI transport, block/input/net/GPU as needed. Start a single explicit VM device config, use deterministic simulated device fixtures for host tests. Avoid writing every physical driver at once.
3. User-mode compositor, shared surfaces, clipping, focus, z-order, damage tracking and input queues. Separate per-session display authority, later virtual display/capture/injection for agents. Software rendering first; virtual GPU accelerated path later.
4. Reuse established graphics stack (Mesa software renderer, then a virtual accelerated backend). Porting Mesa requires substantial OS-facing memory/thread/display/driver work; VirGL/Venus is not automatic for a non-Linux guest. Choose one virtual protocol; prove API and rendering conformance. Physical GPU support is a distinct, vendor-sensitive project; no assumption that Linux binary kernel drivers work.

## Files and hardware

Initial read-only boot volume (initramfs) and a simple documented file namespace, then VirtIO block and a narrow writable volume implementation. Evaluate an established format/library or new on-disk design before committing; no improvised corruption-prone production FS. Separate test media from physical host disks. Recovery, durability, updates and install are first-class gates. Standard USB/xHCI/HID, NVMe, ACPI, PCIe, timers/interrupt controllers and a reference network adapter before expanding compatibility.

## Performance

Choose simple structures and correct algorithms, then profile. Avoid blanket zero-copy, lock-free or per-core optimizations until measured. Use batched IPC/shared memory for large buffers with permission checking. Per-core scheduling/memory where beneficial; preserve responsiveness and fairness. Compare memory footprint, idle CPU, syscall/IPC, allocation, scheduling, file/network throughput, frame latency and concurrent agent loads to pinned Linux baseline on comparable hardware. No guaranteed across-the-board win.

## Non-goals for bootstrap

New language/compiler, custom boot firmware, full POSIX, broad GPU drivers, Wi-Fi, gaming, hypervisor, model inference, browser, package ecosystem, custom filesystems without rationale, general ARM port, entire Unix tool suite. No desktop running on a host OS counted as an ArenaOS desktop. No source reuse from the former project.

## P00 implementation contract

The current P00 candidate defines the concrete UEFI-to-kernel interface in `docs/P00-FOUNDATION.md` and records the reversible choices in `docs/decisions/ADR-0002-p00-boot-contract.md`. It is limited to x86-64 UEFI, separate ELF64 kernel, versioned handoff, memory-map/GOP capture, EBS and serial test evidence. These concrete P00 assumptions do not change the later roadmap gates: no allocator, scheduler, IDT/TSS, user mode, driver framework, desktop or Linux personality is implemented here. Review the ELF physical address and identity-map assumption before P02; the handoff v1 remains stable unless an approved ABI revision is recorded.

## Architecture decision record policy

Each ADR: ID, status, context, constraints, alternatives (incl. simplest), decision, consequences, affected interfaces/tests and reconsideration trigger. Early choices requiring M review: license; native syscall and capability semantics; filesystem; driver privilege split; graphics protocol; Linux runtime target; physical reference hardware; model/provider integration. Prioritize reversible decisions; do not write speculative implementation.
