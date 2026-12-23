# Limitations and unverified behaviour (P06)

Everything here is a deliberate P06 boundary or a known gap. Nothing in this
list is a surprise found later; if something is missing, that is a bug in this
document.

## 1. Environment truth

| Claim | Status |
|---|---|
| Builds and runs under QEMU/OVMF on x86-64 TCG (256 MiB & 512 MiB) | **Verified** (local Antigravity + CI, real guest boots + Rule 22 QMP display & terminal screenshots) |
| Runs on physical hardware | **Not claimed, not tested.** No bare-metal boot has been attempted. |
| KVM / hardware acceleration | **Not used.** The VM spec pins `accel=tcg` explicitly (ADR-0003). |
| Other hypervisors, other firmware | **Not tested.** Only `-machine pc` with OVMF code+vars pflash. |
| Physical memory layout | Physical addresses for image, stack, handoff, arena, and bootstrap page tables are chosen dynamically via UEFI `AllocatePages(AllocateAnyPages, EfiLoaderData)`; allocator metadata is placed dynamically in verified `EfiConventionalMemory`. |

## 2. Kernel capabilities implemented vs. deferred

Implemented as of P06:
- **Boot ABI v2 higher-half kernel relocation:** Static-PIE (`R_X86_64_RELATIVE`
  only) kernel relocated to `KERNEL_VIRT_BASE = 0xFFFF_FFFF_8000_0000`
  (PML4[511]) with higher-half boot stack at `0xFFFF_FFFF_8200_0000`,
  higher-half kernel boot/MMIO data mappings at `0xFFFF_B000_0000_0000`
  (PML4[352]), SysV-aligned `_start -> kernel_main` (`RSP % 16 == 8`), and
  **`PML4[0..256]` 100% empty** post-`CR3` activation.
- **Ring 3 CPU tables, `PerCpuData`, and `SWAPGS`:** 7-qword GDT
  (`GDT_LIMIT = 0x37`: `KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`,
  `USER_DS = 0x1B`, `USER_CS = 0x23`, 16-byte `TSS64 = 0x28`), `TSS.IST1` bound
  to 16 KiB `DOUBLE_FAULT_STACK`, per-switch `TSS.RSP0` & `PER_CPU.kernel_rsp0`
  updates, `IA32_GS_BASE = &PER_CPU` in Ring 0, conditional `swapgs` on Ring 3
  traps (`(saved_cs & 3) == 3`), 256-entry IDT, and dual 8259A PIC + 8254 PIT
  monotonic clock (~99.9985 Hz).
- **Physical/virtual memory, per-process `AddressSpace`, and shared `Vmo` W^X:**
  Region-indexed frame allocator with zeroing before reuse/free, `Infrastructure`
  page-table protection + internal `free_infrastructure_frame` teardown, filtered
  HHDM with cross-alias global W^X enforcement (`ExclusiveRw` / `SharedRw(1..=126)`
  / `Protected(1..=126)` / `Infrastructure`), bounded higher-half kernel heap,
  64-slot guarded kernel thread stacks, and bounded per-process `AddressSpace`
  (`MAX_ADDRESS_SPACES = 32`) sharing supervisor-only `PML4[256..512]` while
  isolating `U/S = 1` lower-half user mappings (`0x1000..0x0000_7FFF_FFFF_F000`)
  with exact 0-frame/0-PT/0-heap leak reclamation.
- **Multi-personality `SYSCALL`/`SYSRETQ` (ABI v2), `usermem`, and Ring 3 fault
  containment:** `IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK`,
  pre-`swapgs` canonical lower-half `RCX` guard (CVE-2014-4699), `R11` RFLAGS
  sanitization, `CR4.SMEP`/`CR4.SMAP` enforcement where advertised, fixup-table
  `copy_from_user`/`copy_to_user`, `ProcessPersonality::{Native, Linux,
  WindowsNt}` dispatch (Native syscalls `0..=23`; non-Native and unknown calls
  fail closed with `ERR_ENOSYS`), per-thread `FS_BASE`/`GS_BASE` context
  switching, and production Ring 3 exception containment (`Faulted` without
  crashing Ring 0 or sibling threads).
- **Native capability object model & IPC (P06, ADR-0013):** Generation-tagged
  opaque 64-bit `Handle`s (`MAX_HANDLES_PER_PROCESS = 64`) with monotonic
  `Rights` attenuation, typed kernel objects (`Vmo`, `Channel`, `Event`,
  `WaitSet`, `Job`/`WorkspaceId`, `Process`) in `#![forbid(unsafe_code)]`
  `cap_model.rs` and `objects.rs`, zero-copy cross-process shared `Vmo` mapping
  with global W^X, bounded bidirectional `Channel` IPC (`16` msgs, `1024 B`,
  up to `4` atomically moved handles per message, immediate `SIG_PEER_CLOSED` /
  `ERR_EPIPE` on peer exit), `WaitSet` timed and multiplexed blocking with
  `OBJECT_WAIT_EPOCH` lost-wakeup prevention, and hard `Job` quotas +
  deterministic `SYS_JOB_KILL` subtree reclamation.
- **FPU/SIMD (`x87 + SSE2`) eager context isolation & scoped Ring 0 soft-float
  enforcement (P05, ADR-0012):** Fail-closed CPUID baseline validation
  (`FPU`/`FXSR`/`SSE`/`SSE2`), `CR0.MP=1, NE=1, EM=0, TS=0` and
  `CR4.OSFXSR=1, OSXMMEXCPT=1, OSXSAVE=0`, hardware `MXCSR_MASK` probing, eager
  512-byte 16-byte-aligned `FXSAVE64`/`FXRSTOR64` per-thread switching across
  cooperative yields and PIT preemption, clean architectural default scrubbing
  on spawn and exit/reclaim, deterministic Ring 3 `#MF` / SSE2 `#GP` / AVX
  `#UD` containment, and scoped `xtask::build` ELF disassembly audit permitting
  ONLY the 3 audited `arena_fpu_*` assembly stubs.
- **Preemptive single-CPU scheduler & Rule 22 visual evidence:** 64-slot FIFO
  round-robin scheduler preempting both Ring 0 and Ring 3 threads with timed
  wait deadlines, deterministic `kill_thread`, `IrqGuard`/`IrqLock<T>`, and
  mandatory QMP QEMU framebuffer + rendered serial terminal PNG screenshots
  hashed into every qualification archive.

Still deliberately absent (deferred to later roadmap phases):
- Native ELF64 user executable loader, initramfs, startup handle-grant ABI, and
  Ring 3 `init` service (P07).
- User-space process/job creation syscalls (`SYS_PROCESS_SPAWN`, `SYS_JOB_CREATE`)
  and `FS_BASE`/`GS_BASE` update syscalls (P07 / P17 / P24).
- PCI/VirtIO drivers, GOP compositor / multi-desktop workspaces, storage,
  networking, audio (P09–P16).
- Linux ABI syscall implementation & dynamic runtime (P17–P20).
- Local APIC, I/O APIC, HPET, TSC calibration, ACPI MADT, SMP AP startup,
  cross-CPU TLB shootdowns, and SMP-safe spinlocks (P21).
- 3D Mesa/VirtIO-GPU/Venus and Blender milestone (P22–P23).
- Windows PE32+/NT/Win32/DX11-12 personality implementation (P24–P26).
- Multi-session AI workspaces, Arena.ai runtime, and Ring 3 Arena Caplets
  (P27–P31).
- Demand paging, swapping, copy-on-write, automatic user stack growth, and
  huge-page (2 MiB / 1 GiB) mapping or splitting.

## 3. P06 capability/IPC, FPU/SIMD, and TCG limitations (ADR-0011..0013)

* **Bounded P06 object registry capacities:** Single-CPU fixed-size kernel object
  tables (`MAX_JOBS = 16`, `MAX_PROCESSES = 32`, `MAX_VMOS = 64`,
  `MAX_CHANNELS = 64`, `MAX_EVENTS = 64`, `MAX_WAITSETS = 32`,
  `MAX_HANDLES_PER_PROCESS = 64`, `VMO_MAX_PAGES = 64` = 256 KiB per VMO,
  `CHANNEL_MAX_MESSAGES = 16`, `CHANNEL_MAX_BYTES = 1024`,
  `CHANNEL_MAX_HANDLES = 4`, `WAITSET_MAX_ENTRIES = 32`). Sufficient for P06–P11
  foundation; larger dynamic registries and bulk VMO limits expand in P08+.
* **No Ring 3 ELF loader or user `init` yet (P07):** Production `normal_boot`
  (`arenaos.img`) initializes FPU/SIMD, `SYSCALL`, `SMEP`/`SMAP`, and runs the
  kernel scheduler + heartbeat + idle threads; Ring 3 processes in P06 are
  launched by qualification tests strictly gated behind `feature = "test-exit"`
  and verified absent from `arenaos.img` by `xtask::purity`.
* **No Ring 3 `SYS_PROCESS_SPAWN` / `SYS_JOB_CREATE` syscalls yet (P07):**
  `Job` and `Process` creation currently occur through kernel management APIs
  (`objects::create_job`, `objects::create_process`, `objects::grant_handle_to_process`,
  `objects::create_channel_between`); Ring 3 `init` spawns children via the
  P07 ELF loader and process-spawn syscalls.
* **No user-writable `FS_BASE`/`GS_BASE` syscalls yet:** `fs_base` and
  `gs_base` are set at user-thread creation and preserved across context
  switches; native TLS-update and `arch_prctl` syscalls arrive in P07/P17/P24.
* **AVX / AVX2 / AVX-512 and `XSAVE`/`XCR0` intentionally gated off (ADR-0012):**
  `CPUID` discovers `XSAVE` and `AVX` while keeping `CR4.OSXSAVE = 0`
  (`FpuPolicy::FxsaveSse2Only`). Any Ring 3 VEX/EVEX instruction traps `#UD`
  until later workloads (Mesa/3D/Linux/Windows) justify dynamic `XSAVE`/`XCR0`.
* **QEMU 8.2.2 TCG `#XM` (vector 19) & `LDMXCSR` reserved-bit emulation gap:**
  Upstream QEMU 8.2.2 TCG does not raise SSE `#XM` (vector 19) on unmasked SSE
  arithmetic exceptions (upstream QEMU GitLab `#215`). Live hardware delivery of
  `#XM` requires KVM or bare-metal x86-64 execution.
* **No graphical GOP rendering yet (P10–P11):** The UEFI GOP framebuffer
  (`1280×800`) is mapped into higher-half kernel memory (`fb_va`), so QMP
  `screendump` captures remain on the initialized `1280×800` TianoCore OVMF GOP
  surface until the native compositor and framebuffer renderer land in P10–P11.
* **Non-Native personalities fail closed:** `ProcessPersonality::Linux` and
  `ProcessPersonality::WindowsNt` intentionally return `ERR_ENOSYS (-38)` for
  every syscall until P17 and P24 respectively.
* **Single-CPU `PerCpuData` and `IrqLock<T>`:** `PER_CPU` is a single static
  slot (`-smp 1`); per-CPU arrays and SMP spinlocks wait for P21.
* **Coarse PIT timer resolution and TCG jitter (carried from P03):** Monotonic
  time is quantized to 8254 PIT Channel 0 ticks (~10.00015 ms/tick) and TCG
  evidence does not prove KVM or bare-metal timing/hardware behavior.
* **No reclamation of firmware/loader memory (carried from P02):**
  `EfiBootServices*`, `EfiLoader*` (including `boot_pt_base`), and inherited
  UEFI page-table frames remain permanently reserved.
* **Miri execution environment (carried from P02):** Pinned `rustc 1.100.1` does
  not ship nightly `miri`; heap aliasing soundness is enforced structurally by
  `RawHeapMemory` and tested by `arena-kernel/tests/heap_aliasing.rs`.
* **No bit-for-bit PE/ESP reproducibility claim:** per-run artifact identities
  are pinned in receipts and `artifact-hashes.sha256`.
