# ArenaOS long-run roadmap

Proposed baseline. Sequential **acceptance** of phases, no parallel divergent implementation. A phase may be split into small reviewed slices by C without changing its gate. Each row defines an observable exit, in addition to universal gates in AGENTS.md/TESTING.md. Never advance with a missing required result. Software/hardware/backend distinctions must be explicit. No calendar guesses. Each next phase prompt identifies concrete tests, current SHA and excluded scope.

| Phase | Deliverable | Exit evidence |
|---|---|---|
| P00 | Repository, boot and fast runner | Clean pinned build; original UEFI loader enters original Rust kernel after boot-services exit; serial protocol and guest assertions, panic/timeout negatives, manifest; documented runner and measured timings. |
| P01 | CPU tables, traps, interrupts | GDT/IDT/TSS, exception reports and timer interrupt; controlled faults and correct return; backend coverage explicit. |
| P02 | Physical and virtual memory | Firmware map reservations, frame allocator, page tables, kernel heap; overlap, exhaustion, invalid mappings and guard-page tests. |
| P03 | Clock, execution and scheduler | Monotonic time, kernel threads, preemption, blocking/yield, sleep/wakeup and cleanup; timing and stress. |
| P04 | User-mode isolation | Ring 3, address spaces, safe syscall entry/exit, checked user memory, fault containment; malicious pointer and privilege tests. |
| P05 | FPU/SIMD and context correctness | x87/SSE2 minimum and feature policy; context isolation across preemption, faults and thread reuse; real/hardware-accelerated evidence where emulation insufficient. AVX/XSAVE extensions gated separately by demand. |
| P06 | Native objects and IPC | Typed capabilities, rights reduction/transfer, events, IPC and resource ownership; stale handle, denied access, cancellation and peer-exit tests. |
| P07 | Native executable lifecycle | Validated static ELF64, startup ABI, init service, processes, exit/wait, file-backed loading from initramfs; malformed images and independent user programs. |
| P08 | Test speed and concurrency checkpoint | Incremental/cached builds, host/guest batching, timed test lanes, runner fault handling; SMP bring-up as a separate slice if not needed until P22, no premature lock-free design; requalify P00–07. |
| P09 | Device framework and display | PCI enumeration and basic device/IRQ contracts, GOP framebuffer mapping, pixel tests; no boot-service reliance after exit. |
| P10 | Mouse and keyboard | VirtIO input or explicit VM keyboard/mouse baseline; queued events, mouse coordinates, modifiers, focus-ready API, injection replay and overflow behavior. |
| P11 | First real desktop | User-mode compositor and shell, cursor, movable windows, two isolated native apps, focus, close/restart, scripted image and input checks. No host rendering substituted. |
| P12 | Persistent storage | VirtIO block, read/write volume, file and directory API, durable writes/reboot persistence, corrupt image/error behavior; file-format ADR. |
| P13 | Native SDK and C runtime | C ABI, libc subset, allocator, startup/exit, time, files, threading primitives; compile independent apps using documented toolchain. |
| P14 | Doom native | Port upstream Doom engine or small source port to native APIs, load verified lawfully sourced shareware WAD, play E1M1, input/frame/timing and exit tests. Audio in P16 if not ready. |
| P15 | Desktop alpha | File manager, terminal/log viewer, app launcher, fonts, clipboard and basic settings; input isolation, session restarts and usable native apps. |
| P16 | Networking and audio | VirtIO net, TCP/IP, DNS, sockets, audio playback/mixing (choose supported virtual audio device); bounded network errors and underrun tests; TLS via vetted user-space library. |
| P17 | Linux ABI static | Unmodified pinned static Linux x86-64 binaries, syscall dispatch, mappings, fd, time, exit; compare observable results against Linux. |
| P18 | Linux runtime dynamic | ELF interpreter, relocations, TLS, futex, signal delivery, threading/process semantics, auxv, `/proc`/`/dev` subsets; pinned dynamic runtime and conformance suite. |
| P19 | Linux desktop bridge | Wayland-compatible protocol or documented bridge; shared buffers, input, font and clipboard semantics; Linux GUI app alongside native one in actual ArenaOS. X support only as required. |
| P20 | Linux Doom and application suite | Unmodified supported Linux Doom binary (with permitted data and runtime); several real CLI/GUI apps, files/audio/input and negative permission tests; native and Linux package identities explicit. |
| P21 | Libraries and software ecosystem | Native/compat builds of required SDL, compression, image/font, libc/C++/threading and TLS libraries; package manifests, versioned SDK, reproducible build recipes and dependency tests. |
| P22 | Multi-core and performance | SMP/AP startup, concurrent correctness, synchronization and scheduling; demand paging/memory pressure as needed; repeatable Linux comparison on matching supported CPU/backend and workloads. |
| P23 | Software 3D | Mesa software renderer or vetted equivalent, EGL/OpenGL or other API selected for pinned Blender target; tested shaders, buffers, rendered scenes and image comparisons. |
| P24 | Accelerated virtual 3D | VirtIO-GPU plus selected VirGL/Venus or equivalent stack; prove real accelerated device path, command/memory validation, recovery and host/guest comparison. Software fallback labeled. |
| P25 | Blender milestone | Pinned supported unmodified Linux Blender build, launch UI, navigate 3D viewport, create/edit object, save/reopen `.blend`, render scene and export; backend and missing features reported. Native port optional later, not substitute for this gate. |
| P26 | Physical reference hardware | ACPI, APIC/timers, NVMe, USB xHCI/HID, display path and reference Ethernet; safe dedicated disk boot on specified x86-64 hardware; device failures and reboot. No writes to developer host disk. |
| P27 | Physical graphics | One viable physical GPU or approved reference platform, display modes, validated driver/DMA strategy, acceleration and compositor recovery; benchmark actual backend. No promise of all vendor GPUs. |
| P28 | Install, recovery and updates | Installer to dedicated target, boot/reboot, versioned signed updates, rollback, backup/recovery, crash-consistent file handling; interrupted update/power-loss tests. |
| P29 | Multi-session native workspace foundation | Distinct user and service identities, multiple concurrent virtual displays, workspace storage and process/resource scoping; isolation from human session and across workspaces. |
| P30 | Agent system API | Create/start/stop workspaces, launch apps, scoped file grants, screenshot/semantic UI access, input injection and event streams; auth, denial, revoke/kill and audit tests. No model necessary. |
| P31 | Arena.ai integration | Provider-neutral agent service, external/API and optional local model adapters, credential broker, budgets, context limits, prompt-injection boundary; actual agent executes permitted task end to end. |
| P32 | Multi-agent collaboration | Human approval UI, bounded file sharing/artifact handoff, independent desktops, quotas, concurrent workloads, visible events and emergency stop; adversarial cross-agent tests. |
| P33 | Persistence and workflow product | Restart/recover durable tasks and workspace data, checkpoint semantics, application crash recovery, task status, resource/network policy, artifact exports and audit retention; no unsupported exact process snapshot claims. |
| P34 | Daily-driver beta | Browser strategy and office/media/editor tooling, connectivity, accessibility basics, localization, diagnostics, compatibility catalog; defined reference-hardware workflows run end to end. Browser reuse favored over writing engine. |
| P35 | Reliability/security qualification | Fuzz syscall/ELF/IPC/device boundaries, stress memory/multicore, package signing, vulnerability process, update and recovery regressions, external review, tested threat model; close release-blocking findings. |
| P36 | ArenaOS 1.0 candidate | Installable documented release for supported hardware; native/Linux applications, usable desktop, concurrent isolated agent workflows, recovery, accessibility baseline and independent acceptance; known limitations published. |
| P37 | Post-1.0 growth | Additional GPUs, Wi-Fi/Bluetooth, suspend/resume, broader USB, Vulkan/compute, model acceleration, games (e.g. SuperTuxKart), Wine exploration, more architectures/hardware and app coverage by measured demand. Separate gates for each. |

## Product milestone grouping

- Foundation: P00–08. Original safe bootable execution system and disciplined test infrastructure.
- Desktop: P09–16. Actual mouse/keyboard desktop, persistent apps, native Doom, networking/audio.
- Compatibility: P17–21. Native + Linux binaries sharing desktop under native security model.
- Workstation: P22–28. Multi-core performance, Blender, real hardware, install/recovery.
- AI-native: P29–33. Workspace/session/agent authority built on secure primitives designed from day one.
- Release: P34–36. Defined supported hardware and practical daily tasks; broader coverage after 1.0.

## Cross-cutting gates

Security, recovery, docs, measurable performance and regression tests occur throughout; P35 is additional release qualification, not a license to postpone correctness. A phase cannot pass on mocks or screenshot-only evidence. Hardware-specific gaps are blocked where the feature promises hardware behavior. Reorder only via explicit M/C decision and updated dependencies. A simple early desktop is prioritized over general-purpose ABI breadth; never use a ring-0-only demo to claim a real desktop. P11 applications may be launched from initramfs; durable storage follows. P14 Doom source port and P20 Linux binary are distinct. P25 Blender version and graphics API are selected against actual upstream requirements; no guarantee of arbitrary latest versions. P26–28 are hardware scope choices, not blanket device support.
