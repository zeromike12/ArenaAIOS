# Limitations and unverified behaviour (P04)

Everything here is a deliberate P04 boundary or a known gap. Nothing in this
list is a surprise found later; if something is missing, that is a bug in this
document.

## 1. Environment truth

| Claim | Status |
|---|---|
| Builds and runs under QEMU/OVMF on x86-64 TCG (256 MiB & 512 MiB) | **Verified** (local Antigravity + CI, real guest boots) |
| Runs on physical hardware | **Not claimed, not tested.** No bare-metal boot has been attempted. |
| KVM / hardware acceleration | **Not used.** The VM spec pins `accel=tcg` explicitly (ADR-0003). |
| Other hypervisors, other firmware | **Not tested.** Only `-machine pc` with OVMF code+vars pflash. |
| Physical memory layout | Physical addresses for image, stack, handoff, arena, and bootstrap page tables are chosen dynamically via UEFI `AllocatePages(AllocateAnyPages, EfiLoaderData)`; allocator metadata is placed dynamically in verified `EfiConventionalMemory`. |

## 2. Kernel capabilities implemented vs. deferred

Implemented as of P04:
- **Boot ABI v2 higher-half kernel relocation:** Static-PIE (`R_X86_64_RELATIVE`
  only) kernel relocated to `KERNEL_VIRT_BASE = 0xFFFF_FFFF_8000_0000`
  (PML4[511]) with higher-half boot stack at `0xFFFF_FFFF_8200_0000`,
  higher-half kernel boot/MMIO data mappings at `0xFFFF_B000_0000_0000`
  (PML4[352]), and **`PML4[0..256]` 100% empty** post-`CR3` activation.
- **Ring 3 CPU tables, `PerCpuData`, and `SWAPGS`:** 7-qword GDT
  (`GDT_LIMIT = 0x37`: `KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`,
  `USER_DS = 0x1B`, `USER_CS = 0x23`, 16-byte `TSS64 = 0x28`), `TSS.IST1` bound
  to 16 KiB `DOUBLE_FAULT_STACK`, per-switch `TSS.RSP0` & `PER_CPU.kernel_rsp0`
  updates, `IA32_GS_BASE = &PER_CPU` in Ring 0, conditional `swapgs` on Ring 3
  traps (`(saved_cs & 3) == 3`), 256-entry IDT, and dual 8259A PIC + 8254 PIT
  monotonic clock (~99.9985 Hz).
- **Physical/virtual memory and per-process `AddressSpace`:** Region-indexed
  frame allocator with zeroing, `Infrastructure` page-table protection +
  internal `free_infrastructure_frame` teardown, filtered HHDM with cross-alias
  W^X enforcement (`ExclusiveRw` / `Protected(1..=253)` / `Infrastructure`),
  bounded higher-half kernel heap, 64-slot guarded kernel thread stacks, and
  bounded per-process `AddressSpace` (`MAX_ADDRESS_SPACES = 32`) sharing
  supervisor-only `PML4[256..512]` while isolating `U/S = 1` lower-half user
  mappings (`0x1000..0x0000_7FFF_FFFF_F000`) with exact 0-frame/0-PT leak
  reclamation.
- **Multi-personality `SYSCALL`/`SYSRETQ`, `usermem`, and Ring 3 fault
  containment:** `IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK`,
  pre-`swapgs` canonical lower-half `RCX` guard (CVE-2014-4699), `R11` RFLAGS
  sanitization, `CR4.SMEP`/`CR4.SMAP` enforcement where advertised, fixup-table
  `copy_from_user`/`copy_to_user`, `ProcessPersonality::{Native, Linux,
  WindowsNt}` dispatch (Native syscalls `0..=5`; non-Native and unknown calls
  fail closed with `ERR_ENOSYS`), per-thread `FS_BASE`/`GS_BASE` context
  switching, and production Ring 3 exception containment (`Faulted` without
  crashing Ring 0 or sibling threads).
- **Preemptive single-CPU scheduler & three-layer FPU/SIMD prohibition:**
  64-slot FIFO round-robin scheduler preempting both Ring 0 and Ring 3 threads
  with full 15-GPR preservation, `IrqGuard`/`IrqLock<T>`, soft-float kernel +
  ELF disassembly audit + hardware `CR0.TS = 1` `#NM` trap until P05.

Still deliberately absent (deferred to later roadmap phases):
- FPU/SSE/AVX state management and `FXSAVE`/`XSAVE` policy (P05).
- Typed capability tables, handles, `Vmo`, `Channel`, `WaitSet`, and IPC (P06).
- Native ELF64 user executable loader, initramfs, and Ring 3 `init` (P07).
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

## 3. P04 user-mode, address-space, and syscall limitations (ADR-0011)

* **No user-mode FPU/SIMD until P05:** `CR0.TS = 1` remains active across both
  Ring 0 and Ring 3. Any x87/MMX/SSE/AVX instruction executed in Ring 3 raises
  `#NM` (vector 7), which Ring 3 fault containment cleanly terminates as
  `ThreadExitStatus::Faulted(7)` without crashing the kernel.
* **No Ring 3 ELF loader or user init yet (P07):** Production `normal_boot`
  (`arenaos.img`) initializes `SYSCALL`/`SMEP`/`SMAP` and executes the kernel
  scheduler + heartbeat + idle threads; Ring 3 execution in P04 is exercised by
  qualification test payloads strictly gated behind `feature = "test-exit"` and
  verified absent from `arenaos.img` by `xtask::purity`.
* **Bounded address-space and thread capacities:** `MAX_ADDRESS_SPACES = 32`,
  `MAX_THREADS = 64` (2 reserved for bootstrap and idle), and
  `MAX_THREAD_STACK_SLOTS = 64` (16 KiB guarded kernel stack per thread).
* **Non-Native personalities fail closed:** `ProcessPersonality::Linux` and
  `ProcessPersonality::WindowsNt` are wired into the TCB and syscall dispatcher
  and intentionally return `ERR_ENOSYS (-38)` for every syscall until P17 and
  P24 respectively.
* **Single-CPU `PerCpuData` and `IrqLock<T>`:** `PER_CPU` is a single static
  slot (`-smp 1`); per-CPU arrays and SMP spinlocks wait for P21.
* **No user-writable `FS_BASE`/`GS_BASE` syscalls yet:** `fs_base` and
  `gs_base` are set at user-thread creation and preserved across context
  switches; `arch_prctl` / `wrfsbase` / native TLS-update syscalls arrive in
  P06/P17/P24.
* **Coarse PIT timer resolution and TCG jitter (carried from P03):** Monotonic
  time is quantized to 8254 PIT Channel 0 ticks (~10.00015 ms/tick) and TCG
  evidence does not prove KVM or bare-metal timing/hardware behavior.
* **No reclamation of firmware/loader memory (carried from P02):**
  `EfiBootServices*`, `EfiLoader*` (including `boot_pt_base`), and inherited
  UEFI page-table frames remain permanently reserved.
* **Miri execution environment (carried from P02):** The pinned stable
  toolchain (`rustc 1.100.1`) does not ship nightly `miri`; heap aliasing
  soundness is enforced structurally by `RawHeapMemory` and tested by
  `arena-kernel/tests/heap_aliasing.rs`.
* **No bit-for-bit PE/ESP reproducibility claim:** per-run artifact identities
  are pinned in receipts and `artifact-hashes.sha256`.
