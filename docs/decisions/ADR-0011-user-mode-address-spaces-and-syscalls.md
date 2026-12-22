# ADR-0011 — Higher-Half Kernel (Boot ABI v2), Ring 3 User Mode, Per-Process Address Spaces, and Multi-Personality Syscall ABI (P04)

- **ID:** ADR-0011
- **Status:** proposed (P04)
- **Context:** Accepted P03 (`d6d34c6`, tested source `679ca72`, ADR-0009) established a deterministic, single-CPU preemptive multitasking kernel with monotonic PIT time, guarded kernel thread stacks, IRQ-safe synchronization, and strict W^X/NX physical and virtual memory ownership (ADR-0008). However, the kernel image remained identity-mapped in the canonical lower half (`Boot ABI v1`) and all execution remained in Ring 0 (`CPL = 0`). To implement Ring 3 user-mode isolation in P04 and establish the multi-personality foundation approved in ADR-0010 (`Native`, `Linux`, `WindowsNt`) without future breaking rewrites, ArenaOS must relocate the kernel into the canonical higher half, isolate user processes in dedicated lower-half 4-level page tables, enforce safe `SYSCALL`/`SYSRET` + `SWAPGS` privilege transitions, mediate all user-memory accesses through an audited exception-fixup layer, and contain Ring 3 faults cleanly without crashing Ring 0 or sibling tasks.
- **Constraints:**
  - Single CPU (`-smp 1`), x86-64 4-level paging (`LA48`, `CR4.LA57 = 0`), QEMU TCG + OVMF (`-machine pc,accel=tcg`), legacy 8259A PIC + 8254 PIT Channel 0 (ADR-0007).
  - Zero third-party runtime dependencies in `arena-abi`, `arena-boot`, and `arena-kernel` (ADR-0004).
  - `CR0.TS = 1` remains enforced until P05; zero Ring 0 FPU/MMX/SSE/AVX instructions and zero negative `(%rsp)` red-zone accesses (verified by `x86_64-unknown-none` target flags, `xtask::build::check_kernel_elf` disassembly audit, and hardware `#NM` trap).
  - Zero test code, test markers, or test-only probes in production `arenaos.img` (ADR-0005, `xtask::purity`).
  - Pure encoding, validation, and policy state machines (`arena-abi/src/syscall.rs`, `arena-abi/src/handoff.rs`, `arena-abi/src/validate.rs`, `arena-kernel/src/cpu.rs`, `paging.rs`, `sched_core.rs`) remain `#![forbid(unsafe_code)]` and host-testable.
  - Lock ordering invariant preserved from P03: `SCHED` and `MM` are never held simultaneously; `MM` forbids IRQ entry; no context switch may occur while `NON_SLEEPABLE_LOCK_DEPTH != 0` or `IRQ_HANDLER_DEPTH != 0`.
  - Scope discipline: P04 establishes Ring 3 execution, per-process address spaces, multi-personality syscall dispatch hooks, and per-thread `FS_BASE`/`GS_BASE` state — it does **not** prematurely implement FPU/XSAVE switching (`P05`), capabilities/IPC/VMO (`P06`), full ELF64 user loading (`P07`), Linux syscall emulation (`P17`), SMP (`P21`), or Windows NT/PE64 (`P24`).

## Alternatives considered

1. **Keep the lower-half identity-mapped kernel (`Boot ABI v1`) and reserve a high offset inside the lower half for user tasks:**
   - **Rejected.** Standard Linux x86-64 ELF binaries expect lower-half addresses starting around `0x0000_0000_0040_0000`, and standard Windows PE32+ binaries expect default image bases at `0x0000_0001_4000_0000` with DLLs mapped across the canonical lower half. Leaving the kernel image, boot stack, or firmware handoff structures in `PML4[0..256]` causes unavoidable address collisions, leaks kernel virtual addresses into user space, complicates `U/S` boundary auditing, and guarantees a disruptive Boot ABI rewrite before P07/P17/P24 (ADR-0010).
2. **`int 0x80` software-interrupt syscalls only:**
   - **Rejected.** Software interrupts incur full IDT/gate privilege-switch overhead on every syscall, require exposing a `DPL = 3` IDT gate, and fail to establish the architectural x86-64 `SYSCALL`/`SYSRET` (`IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK`) and `SWAPGS` register discipline required by native ArenaOS x86-64, Linux x86-64, and Windows x86-64 ABIs.
3. **Higher-half static-PIE kernel relocation (`Boot ABI v2`) + per-process lower-half `AddressSpace` + `SYSCALL`/`SYSRET` with `SWAPGS` + `usermem` exception-fixup table + Ring 3 fault containment — chosen.**
   - Keeps the entire canonical lower half (`PML4[0..256]`) free for isolated user address spaces from day one, establishes the exact hardware privilege-transition and `GS_BASE`/`FS_BASE` discipline needed by all three personalities (`Native`, `Linux`, `WindowsNt`), isolates every user pointer dereference behind audited range checks and `#PF` fixup recovery, and contains all Ring 3 faults cleanly.

## Decision

### 1. Higher-Half Kernel Relocation (`Boot ABI v2`)

`docs/BOOT-ABI.md`, `arena-abi/src/handoff.rs`, `arena-abi/src/validate.rs`, `arena-boot`, and `arena-kernel/src/mm.rs` implement Boot ABI v2:

- **Version gate:** `ABI_VERSION = 2`, `MIN_ACCEPTED_VERSION = 2`. Legacy Boot ABI v1 identity handoffs are rejected fail-closed with `ARENAOS-KERNEL-REJECT reason=bad-version`.
- **Canonical higher-half virtual layout:**

  | Region | Virtual Range | PML4 Slot(s) | Permissions / Notes |
  |---|---|---|---|
  | Filtered HHDM direct map | `0xFFFF_8000_0000_0000 .. 0xFFFF_9000_0000_0000` | `256..288` | Managed RAM + metadata + PT frames; W^X cross-alias enforced (`U/S = 0`) |
  | Bounded kernel heap | `0xFFFF_9000_0000_1000` (+ lower/upper unmapped guard pages) | `288` | `RW + NX`, `U/S = 0` |
  | Dynamic `vmap` & thread stacks | `0xFFFF_A000_0000_0000 .. 0xFFFF_A080_0000_0000` (`THREAD_STACK_VMAP_BASE = 0xFFFF_A000_0100_0000`) | `320` | Guarded 16 KiB `RW + NX` kernel stacks, `U/S = 0` |
  | Permanent boot data | `KERNEL_BOOT_DATA_BASE = 0xFFFF_B000_0000_0000` | `352` | `BootInfo`, memory map, segment records, ACPI RSDP (`RO + NX`), GOP framebuffer (`DEVICE_RW`), `U/S = 0` |
  | Kernel image & boot stack | `KERNEL_VIRT_BASE = 0xFFFF_FFFF_8000_0000`, `KERNEL_BOOT_STACK_VIRT_TOP = 0xFFFF_FFFF_8200_0000` | `511` | Relocated `PT_LOAD` segments (`RX`/`RO`/`RW+NX`), 96 KiB boot stack with bottom guard page unmapped in `mm::init_memory`, `U/S = 0` |

- **Static-PIE relocation by `arena-boot`:**
  - `arena-kernel` is linked at `0x0` as a static position-independent executable (`-pie --no-dynamic-linker`) with page-disjoint `PT_LOAD` segments and `PT_DYNAMIC`.
  - `arena-boot` rejects any dynamic linkage (`DT_NEEDED`, `DT_REL`, `DT_JMPREL`, symbol relocations) and applies only `R_X86_64_RELATIVE` relocations directly against `KERNEL_VIRT_BASE`:
    `*(load_address + r_offset - link_base) = KERNEL_VIRT_BASE + r_addend - link_base`, verifying read-back fidelity and recording SHA-256 over the relocated image window in `BootInfo::kernel.image_sha256`.
  - `arena-boot` builds a 64 KiB (16-page, `EfiLoaderData`) bootstrap page-table hierarchy mapping the kernel segments at `KERNEL_VIRT_BASE` and the boot stack at `[KERNEL_BOOT_STACK_VIRT_TOP - KERNEL_STACK_SIZE, KERNEL_BOOT_STACK_VIRT_TOP)`, temporarily mirrors OVMF's lower-half `old_cr3[0..256]` so the jump instruction and physical `BootInfo` pointer (`rdi`) remain readable across `mov cr3, boot_pml4_phys`, and jumps directly to higher-half `kernel.entry`.
- **`BootInfo` layout preservation (`0x100` bytes):**
  - `BootInfo` remains `#[repr(C)]`, `BOOT_INFO_SIZE = 0x100`, `align_of == 8`, with compile-time offset assertions.
  - `kernel.virtual_base` occupies offset `0x0e0` (`== KERNEL_VIRT_BASE`), `stack_phys_base` occupies offset `0x0e8` (page-aligned `EfiLoaderData` physical base of the boot stack), and `reserved` occupies `0x0f0..0x100` (must be zero).
  - Every populated `SegmentRecord` satisfies `virtual_start == kernel.virtual_base + (physical_start - kernel.load_address)`.
- **Pure higher-half `new_cr3` activation:**
  - `mm::init_memory` validates `CR4.LA57 == 0`, enables and verifies `IA32_EFER.NXE = 1` and `CR0.WP = 1`, remaps all boot data under `KERNEL_BOOT_DATA_BASE`, enforces strict W^X on all kernel segments, unmaps the lower boot-stack guard page, and activates kernel-owned `new_cr3` with **`PML4[0..256]` 100% zeroed** (`MemorySummary::lower_half_empty == true`). All post-`init_memory` references to `BootInfo`, ACPI, and GOP framebuffer use the permanent higher-half addresses under `KERNEL_BOOT_DATA_BASE`.

### 2. Ring 3 GDT, TSS `RSP0`, and `PerCpuData` / `SWAPGS`

`arena-kernel/src/cpu.rs`, `cpu_tables.rs`, `arch.rs`, `traps.rs`, and `syscall.rs` establish hardware Ring 3 segmentation and kernel/user GS separation:

- **7-qword GDT (`GDT_QWORDS = 7`, 56 bytes, `GDT_LIMIT = 0x37`):**

  | Selector | GDT Index | Entry | DPL / Attributes |
  |---|---|---|---|
  | `0x00` | 0 | Null descriptor | — |
  | `0x08` (`KERNEL_CS`) | 1 | 64-bit Kernel Code | `DPL = 0`, `L = 1`, `D = 0`, Present |
  | `0x10` (`KERNEL_DS`) | 2 | Kernel Data / Stack | `DPL = 0`, Writable, Present |
  | `0x1B` (`USER_DS`, idx `0x18 \| 3`) | 3 | User Data / Stack | `DPL = 3`, Writable, Present |
  | `0x23` (`USER_CS`, idx `0x20 \| 3`) | 4 | 64-bit User Code | `DPL = 3`, `L = 1`, `D = 0`, Present |
  | `0x28` (`KERNEL_TSS_SELECTOR`) | 5–6 | 16-byte 64-bit TSS | `DPL = 0`, System Available/Busy TSS64 |

  - `USER_DS` (`0x18 | 3 = 0x1B`) is placed immediately before `USER_CS` (`0x20 | 3 = 0x23`) to satisfy x86-64 `SYSRET` hardware selector derivation.
- **SYSCALL/SYSRET MSR configuration (Intel SDM Vol. 2B / AMD64 APM Vol. 2):**
  - `IA32_EFER` (`0xC000_0080`): set `EFER_SCE = 1 << 0` alongside `LME | LMA | NXE`.
  - `IA32_STAR` (`0xC000_0081`): **`0x0010_0008_0000_0000`**:
    - `STAR[47:32] = 0x0008` -> `SYSCALL` loads `CS = 0x0008` (`KERNEL_CS`), `SS = 0x0008 + 8 = 0x0010` (`KERNEL_DS`).
    - `STAR[63:48] = 0x0010` -> 64-bit `SYSRETQ` loads `SS = (0x0010 + 8) | 3 = 0x1B` (`USER_DS`), `CS = (0x0010 + 16) | 3 = 0x23` (`USER_CS`).
  - `IA32_LSTAR` (`0xC000_0082`): virtual address of the audited Ring 0 `SYSCALL` entry stub.
  - `IA32_FMASK` (`0xC000_0084`): clears `IF` (`0x200`), `TF` (`0x100`), `DF` (`0x400`), `IOPL` (`0x3000`), `NT` (`0x4000`), and `AC` (`0x4_0000`, keeping SMAP active) atomically on `SYSCALL` entry.
- **TSS `RSP0` updates:**
  - `TSS.IST1` remains bound to the dedicated 16 KiB `#DF` double-fault stack (P01).
  - On every context switch into a thread (and prior to initial Ring 0 -> Ring 3 entry), `TSS.RSP0` and `PER_CPU.kernel_rsp0` are updated to the target thread's guarded Ring 0 kernel stack top (`stack_top`, 16-byte aligned). Any interrupt, exception, or `SYSCALL` arriving from Ring 3 therefore executes strictly on that thread's own guarded kernel stack.
- **`PerCpuData` and strict `SWAPGS` invariant:**
  - Static single-CPU `PER_CPU` (`#[repr(C)]`, compile-time offset assertions) stores `kernel_rsp0` (offset `0x00`), `user_rsp_scratch` (offset `0x08`), and per-CPU kernel metadata.
  - **Ring 0 invariant:** `IA32_GS_BASE` (`0xC000_0101`) **always** equals `&PER_CPU`, and `IA32_KERNEL_GS_BASE` (`0xC000_0102`) holds the active thread's user-mode `gs_base` (0 when unset or for kernel threads).
  - **Ring 3 invariant:** `IA32_GS_BASE` holds the thread's user-mode `gs_base` (enabling Windows PE64 TEB access at `gs:[0x30]`/`gs:[0x60]` and user TLS), and `IA32_KERNEL_GS_BASE` equals `&PER_CPU`.
  - **Conditional `swapgs` on traps/IRQs/exceptions (`arena_common_trap_entry`):** tests `(saved_cs & 3) == 3` in the hardware interrupt frame. Executes `swapgs` on entry **if and only if** the trap originated from Ring 3, and executes matching `swapgs` immediately prior to `iretq` **if and only if** returning to Ring 3 (`(saved_cs & 3) == 3`). Ring 0 traps and nested exceptions never alter `GS_BASE`.
  - **Unconditional `swapgs` on `SYSCALL` / `SYSRETQ`:** `SYSCALL` is entered solely from Ring 3 with `IF = 0` (`FMASK`). Entry executes unconditional `swapgs`, saves user `RSP` into `gs:[USER_RSP_SCRATCH]`, switches to `RSP = gs:[KERNEL_RSP0]`, saves the full user register frame, and dispatches in Rust. Exit verifies canonical lower-half `RCX` and sanitized `R11` while still on the kernel stack with `IF = 0`, restores user registers and user `RSP`, executes unconditional `swapgs`, and executes `sysretq`.
  - **Initial Ring 0 -> Ring 3 entry:** loads the thread's user `CR3`, `TSS.RSP0`/`PER_CPU.kernel_rsp0`, `IA32_FS_BASE`, and `IA32_KERNEL_GS_BASE` with `IF = 0`, zeroes all user-visible GPRs (no kernel register leakage), pushes an `iretq` frame (`SS = USER_DS`, `RSP = user_rsp`, `RFLAGS = 0x202` [`IF = 1, IOPL = 0`], `CS = USER_CS`, `RIP = user_rip`), executes `swapgs`, and executes `iretq`.

### 3. Per-Process `AddressSpace` and Reclamation

`arena-kernel/src/paging.rs`, `phys.rs`, and `mm.rs` introduce per-process user address spaces with strict isolation and leak-free reclamation:

- **Dedicated `PML4` per user process:**
  - Each `AddressSpace` allocates a zeroed 4 KiB physical frame for its `PML4` root and tags it `FrameMapState::Infrastructure` (`0xFE`) alongside all user intermediate page-table frames (`PDPT`, `PD`, `PT`), keeping `FrameState::Allocated` and blocking ordinary dynamic mapping (`MapError::InfrastructureFrame`) or accidental freeing (`FrameError::FrameStillMapped`).
- **Shared immutable supervisor-only higher half (`PML4[256..512]`):**
  - During `mm::init_memory`, the kernel pre-populates all active higher-half `PML4` slots (`HHDM` `256..288`, kernel heap `288`, dynamic `vmap`/thread stacks `320`, boot data `352`, kernel image/boot stack `511`) with `U/S = 0` (`PTE_USER = 0`).
  - Creating a user `AddressSpace` copies `PML4[256..512]` verbatim from the authoritative kernel `PML4` (`new_cr3`). Because these top-level kernel `PML4` entries are pre-populated and immutable, subsequent dynamic kernel heap, `vmap`, or guarded-stack allocations under those `PML4` slots remain transparently visible across every process without cross-process `PML4` synchronization, while hardware `U/S = 0` denies Ring 3 read, write, and execute access to the entire higher half.
- **Isolated lower-half user region (`PML4[0..256]`):**
  - Valid user virtual range is strictly **`[USER_VA_MIN, USER_VA_MAX)` = `[0x0000_0000_0000_1000, 0x0000_7FFF_FFFF_F000)`**.
  - Page `0x0000_0000_0000_0000..0x0000_0000_0000_1000` is permanently unmapped (null-pointer guard).
  - Page `0x0000_7FFF_FFFF_F000..0x0000_8000_0000_0000` is permanently unmapped (top canonical lower-half guard, eliminating boundary straddling on `usermem` and `SYSRET`).
  - Intermediate lower-half entries (`PML4[0..256]`, `PDPT`, `PD`) set `PTE_PRESENT | PTE_WRITABLE | PTE_USER`; leaf `PT` entries enforce exact page permissions:
    - `USER_RO`: `P | U | NX` (`W = 0`)
    - `USER_RW`: `P | W | U | NX` (`X = 0`)
    - `USER_RX`: `P | U` (`W = 0, NX = 0`)
    - Strict W^X: writable + executable (`W + X`) user pages are rejected unconditionally.
  - **Cross-alias HHDM RO-demotion:** mapping any allocated physical frame with `USER_RX` or `USER_RO` increments its `FrameMapState::Protected(count)` counter and demotes its HHDM alias to read-only (`W = 0`), preventing Ring 0 direct-map writes from silently modifying read-only or executable user pages; unmapping restores HHDM writability (`ExclusiveRw`) only when the protected alias count returns to `0`.
  - **CR3 switching:** context switches reload `CR3` when switching between distinct address spaces (kernel threads run on `kernel_cr3`; user threads run on their `AddressSpace`'s `pml4_phys`). `PTE_GLOBAL` remains `0` so `mov cr3` flushes TLB entries cleanly.
- **Safe teardown and zero-leak accounting (`free_infrastructure_frame`):**
  - An `AddressSpace` is **never** destroyed while its `pml4_phys` is loaded in live `CR3`; teardown executes only from deferred reclamation (after switching away to another thread / `kernel_cr3`, respecting the `SCHED` / `MM` lock-separation rule).
  - Teardown walks **only** `PML4[0..256]` (never touching shared supervisor `PML4[256..512]`):
    1. Unmaps every present user leaf page (restoring HHDM alias state and freeing user data frames via `FrameTracker::free_frame`).
    2. Frees every user-owned `PT`, `PD`, and `PDPT` frame bottom-up and finally the user `PML4` frame itself via a dedicated, audited `FrameTracker::free_infrastructure_frame` method that verifies `FrameState::Allocated` and `FrameMapState::Infrastructure`, zeroes the 4 KiB frame, and returns it to `FrameState::Free` — while keeping `FrameTracker::free_frame`'s unconditional rejection of `Infrastructure` frames intact for all ordinary callers.
  - Qualification tests assert exact **0 leaked data frames and 0 leaked page-table frames** across repeated user address-space creation, execution, fault, and teardown cycles.

### 4. Multi-Personality Syscall ABI and Per-Thread `FS_BASE` / `GS_BASE`

`arena-abi/src/syscall.rs` (pure `no_std`, `#![forbid(unsafe_code)]`, explicit fixed-size ABI types) and `arena-kernel/src/syscall.rs` define the stable Ring 3 -> Ring 0 contract:

- **ABI versioning and `ProcessPersonality`:**
  - `SYSCALL_ABI_VERSION: u64 = 1`.
  - `#[repr(u32)] pub enum ProcessPersonality { Native = 0, Linux = 1, WindowsNt = 2 }`.
  - Every user process/thread carries an explicit `ProcessPersonality`. Syscall dispatch branches on personality first; `Linux` and `WindowsNt` are structural hooks for P17 and P24 and **fail closed unconditionally with `ERR_ENOSYS` (`-38`)** in P04.
- **x86-64 `SYSCALL` register contract:**
  - Inputs: `rax` = syscall number; `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` = arguments 0..5.
  - Hardware-clobbered: `rcx` = saved user `RIP`, `r11` = saved user `RFLAGS`.
  - Output: signed `i64` in `rax` (`>= 0` success value, `< 0` negated error code). Callee-saved user GPRs (`rbx`, `rbp`, `r12`–`r15`) and user `rsp` are preserved across non-exiting syscalls; unused scratch registers are sanitized on exit so no kernel addresses or stack contents leak to Ring 3.
- **P04 Native syscalls (`0..=5`) and fail-closed errors:**

  | Number | Name | Contract |
  |---:|---|---|
  | `0` | `SYS_ABI_VERSION` | Returns `SYSCALL_ABI_VERSION` (`1`). |
  | `1` | `SYS_EXIT(code)` | Cleanly terminates calling user thread with `ThreadExitStatus::Exited(code)`, wakes waiters, and schedules away (never returns to Ring 3). |
  | `2` | `SYS_YIELD()` | Cooperatively yields CPU through the scheduler; returns `0`. |
  | `3` | `SYS_CLOCK_MONOTONIC(out_ns_ptr)` | Reads `timer::now_ns()`; writes `u64` nanoseconds to `out_ns_ptr` via `usermem::copy_to_user` (or returns monotonic `u64` / `ERR_EFAULT` on invalid pointer per `arena-abi/src/syscall.rs`). |
  | `4` | `SYS_SLEEP_NS(duration_ns)` | Sleeps via `sched::sleep_ns` (preserving P03 `+1` PIT quantization guard tick so threads never wake prematurely); returns `0`. |
  | `5` | `SYS_DEBUG_LOG(buf_ptr, len)` | Validates `len` against bounded max, copies user bytes via `usermem::copy_from_user`, emits sanitized log output; returns bytes logged or `ERR_EINVAL` / `ERR_EFAULT`. |

  - Unknown Native syscall numbers (`> 5`) and all non-Native personality syscalls return **`ERR_ENOSYS = -38`**.
  - Invalid/unmapped/non-canonical/kernel-range user pointers return **`ERR_EFAULT = -14`**.
  - Invalid scalar arguments (e.g., oversized buffer length) return **`ERR_EINVAL = -22`**.
- **Per-thread `fs_base` and `gs_base` preservation:**
  - Each TCB stores canonical-validated `fs_base: u64` and `gs_base: u64` (default `0`).
  - Context switches update `IA32_FS_BASE` (`0xC000_0100`) and `IA32_KERNEL_GS_BASE` (`0xC000_0102`) for the incoming thread so `IA32_GS_BASE` remains `&PER_CPU` in Ring 0 while the incoming thread's user `gs_base` automatically activates upon `swapgs` returning to Ring 3.
  - Non-canonical or higher-half (`>= 0x0000_8000_0000_0000`) user `fs_base`/`gs_base` values are rejected fail-closed before any `wrmsr`.
- **CVE-2014-4699 (`SYSRET` non-canonical `RCX`) elimination:**
  - Intel x86-64 CPUs raise `#GP` **in Ring 0** if `sysretq` executes with a non-canonical `RCX`. If `swapgs` and user `RSP` restoration occur before validating `RCX`, that `#GP` executes in Ring 0 with user `GS_BASE` and user `RSP` — a classic privilege-escalation vector.
  - Before executing `swapgs` or restoring user `RSP`, ArenaOS verifies that saved `RCX` lies strictly in the canonical lower half (`rcx < USER_VA_MAX`, guaranteeing canonical bits `63:47 == 0`) and masks `R11` (`RFLAGS`) to safe Ring 3 bits (`IF = 1`, `IOPL = 0`, `NT = 0`, `RF = 0`, `VM = 0`, `AC = 0`, reserved bit `1` set). If `RCX` fails canonical lower-half validation, the kernel **never** executes `sysretq`; it falls back to `iretq` (or terminates the offending user thread with `ThreadExitStatus::Faulted`) while safely on its Ring 0 kernel stack and kernel `GS_BASE`.

### 5. Safe User Memory Access (`usermem`) and `SMEP`/`SMAP`

`arena-kernel/src/usermem.rs` enforces a single audited boundary for all kernel reads and writes of Ring 3 virtual memory:

- **Canonical range and overflow validation:**
  - Every `copy_from_user` and `copy_to_user` call validates `len`, checks `addr.checked_add(len)` for `u64` wraparound, and requires `addr >= USER_VA_MIN` (`0x1000`) and `end <= USER_VA_MAX` (`0x0000_7FFF_FFFF_F000`) before touching memory. Null-page pointers, wraparound ranges, non-canonical addresses, and higher-half kernel addresses are rejected immediately with `ERR_EFAULT` (`-14`).
- **Hardware `SMEP` and `SMAP` enforcement:**
  - During CPU/MM initialization, the kernel inspects `CPUID.(EAX=7, ECX=0):EBX`:
    - When bit 7 (`SMEP`) is advertised, sets `CR4.SMEP` (bit 20) to block Ring 0 instruction fetches from any `U/S = 1` page.
    - When bit 20 (`SMAP`) is advertised, sets `CR4.SMAP` (bit 21) to block accidental Ring 0 reads/writes to `U/S = 1` pages whenever `RFLAGS.AC == 0`.
  - Feature detection and active `CR4.SMEP`/`CR4.SMAP` status are explicitly reported in diagnostics (acknowledging that QEMU TCG `-cpu qemu64` vs host/extended CPU models advertise different feature subsets). When `SMAP` is active, only the minimal assembly copy instructions in `usermem` bracket user accesses with `stac` / `clac`, and `AC` is guaranteed `0` on normal return, fixup return, exception entry, and `SYSCALL` entry (`FMASK`).
- **Audited exception-fixup assembly (`__arena_copy_from_user`, `__arena_copy_to_user`):**
  - Raw Rust code never dereferences a Ring 3 pointer directly. All copies execute through audited `global_asm!` helpers (`__arena_copy_from_user`, `__arena_copy_to_user`) whose exact faulting memory-access instruction addresses and recovery landing pads are recorded in a static read-only fixup table (`.rodata`).
  - When a `#PF` (vector 14) occurs in Ring 0 (`(CS & 3) == 0`), `arena_trap_dispatch` checks whether `TrapFrame.rip` matches an exact registered faulting instruction in the `usermem` fixup table.
    - **On match:** clears `RFLAGS.AC` in the saved `TrapFrame`, rewrites `TrapFrame.rip` to the matching recovery label, and returns via `iretq`. The recovery path returns a non-zero fault status, which `usermem` translates into `ERR_EFAULT` (`-14`) without panicking the kernel.
    - **On non-match:** the `#PF` remains an unhandled fatal Ring 0 exception (`ARENAOS-KERNEL-EXCEPTION` -> fail-closed halt).

### 6. Ring 3 Fault Containment

`arena-kernel/src/traps.rs`, `sched_core.rs`, and `sched.rs` enforce fail-closed containment of all user-mode faults:

- Whenever an architectural CPU exception (including `#PF` vector 14, `#GP` vector 13, `#UD` vector 6, `#DE` vector 0, `#NM` vector 7, `#BP` vector 3, `#SS` vector 12, `#AC` vector 17) is delivered with **`(TrapFrame.cs & 3) == 3`**:
  1. `arena_common_trap_entry` performs conditional `swapgs`, switches onto the faulting thread's `TSS.RSP0` kernel stack, and saves the full `TrapFrame`.
  2. `arena_trap_dispatch` detects `CPL = 3` (`(frame.cs & 3) == 3`), captures `UserFaultInfo { vector: u8, error_code: u64, cr2: u64, rip: u64 }` (reading `CR2` on `#PF`, `0` otherwise), and does **not** panic or halt the kernel.
  3. The scheduler transitions the offending user thread cleanly to terminated status **`ThreadExitStatus::Faulted(UserFaultInfo)`**, wakes any threads waiting on that thread's completion, enqueues the thread for deferred kernel-stack and `AddressSpace` reclamation, and switches to the next runnable thread (or idle).
  4. The kernel and all sibling kernel/user threads remain completely alive and responsive.
- Ring 0 exceptions (`(TrapFrame.cs & 3) == 0`) outside the `usermem` fixup table — as well as `#DF` (vector 8 on `IST1`) — remain strictly fatal fail-closed kernel exceptions.

## Consequences

- **Positive:**
  - The entire canonical lower half (`0x1000 .. 0x0000_7FFF_FFFF_F000`) is permanently available for per-process user address spaces (`Native`, `Linux` `0x400000`, `WindowsNt` `0x140000000`) with zero kernel address collisions.
  - Real hardware Ring 3 privilege isolation, per-process page tables, `SYSCALL`/`SYSRET` + `SWAPGS`, `usermem` `#PF` fixup recovery, CVE-2014-4699 elimination, and Ring 3 fault containment work end-to-end on genuine x86-64 execution.
  - Exact frame and page-table leak accounting (`0` leaked frames across create/run/fault/reap stress cycles) guarantees sustainable process lifecycle cleanup.
  - Production `arenaos.img` purity and three-layer Ring 0 FPU/SIMD/red-zone prohibition remain completely intact.
- **Trade-offs / Deferred:**
  - Boot ABI v2 intentionally breaks compatibility with v1 loaders (`MIN_ACCEPTED_VERSION = 2`); `arena-boot`, `arena-kernel`, and `xtask` fixtures upgrade atomically.
  - Single-CPU `PER_CPU` static struct (`-smp 1`); multi-core per-CPU arrays and cross-CPU TLB shootdowns wait for P21.
  - No FPU/SSE/AVX state save/restore yet (`CR0.TS = 1` causes any user or kernel FPU/SIMD instruction to fault with `#NM` — contained as `ThreadExitStatus::Faulted` for Ring 3, fatal for Ring 0 — until P05).
  - User payloads in P04 are embedded/mapped directly by qualification tests (no filesystem/ELF64 user loader until P07, no capability handles/IPC until P06).
  - Under QEMU TCG (`-cpu qemu64`), `SMEP`/`SMAP` availability depends on CPU model feature advertisement; hardware `SMEP`/`SMAP` fault proof requires a CPU model advertising those bits (or KVM/physical hardware in later phases) alongside unconditional software range + fixup tests.

## Affected interfaces and tests

- **Boot ABI v2 & Memory (`arena-abi`, `arena-boot`, `arena-kernel/src/mm.rs`, `paging.rs`, `phys.rs`, `docs/BOOT-ABI.md`):**
  - Host tests: `BootInfo` v2 size/offset assertions, v1 rejection (`bad-version`), `virtual_base`/`stack_phys_base`/`SegmentRecord` validation, `AddressSpace` lower-half mapping/W^X/HHDM RO-demotion, `free_infrastructure_frame` state-machine transitions and ordinary `free_frame` rejection of `Infrastructure` frames.
  - Guest tests: higher-half kernel `RIP`/`RSP`, `lower_half_empty == true` (`PML4[0..256]` all zero), permanent higher-half boot-data access, `handoff-image-identity` SHA-256 verification before `.bss` mutation, and all P00–P03 regression cases (`q`, `q512`, `n`, `h`, `p`, `x0`, `x1`, `x2`, `f0`..`f4`).
- **Ring 3, GDT/TSS, `SWAPGS`, and Syscalls (`arena-abi/src/syscall.rs`, `arena-kernel/src/cpu.rs`, `cpu_tables.rs`, `traps.rs`, `syscall.rs`, `usermem.rs`, `sched_core.rs`, `sched.rs`):**
  - Host tests: 7-qword GDT + `STAR` selector derivation invariants, `ProcessPersonality` and syscall number/error encoding, canonical lower-half `RCX`/`FS_BASE`/`GS_BASE` validation, `usermem` range/overflow/null/higher-half boundary rejections, and `ThreadExitStatus::Faulted(UserFaultInfo)` scheduler transitions.
  - Guest positive tests: multiple isolated Ring 3 tasks executing in distinct `AddressSpace`s, exercising `SYS_ABI_VERSION`, `SYS_YIELD`, `SYS_CLOCK_MONOTONIC`, `SYS_SLEEP_NS`, `SYS_DEBUG_LOG`, `SYS_EXIT`, PIT timer preemption from Ring 3 with full register preservation, per-thread `FS_BASE`/`GS_BASE` isolation across switches, and exact 0-frame / 0-page-table leak accounting after process teardown.
  - Guest negative tests: unknown Native syscall and `Linux`/`WindowsNt` personality syscalls returning `ERR_ENOSYS` (`-38`), malicious user pointers (null, unmapped, read-only target, wraparound, non-canonical, kernel higher-half) returning `ERR_EFAULT` (`-14`) via `usermem` fixup without kernel panic, Ring 3 direct read/write/execute of kernel memory / privileged instructions (`cli`/`hlt`) / `#UD` / `#GP` / `#PF` contained cleanly as `ThreadExitStatus::Faulted` while sibling tasks and kernel continue unaffected.
- **Artifact & Purity Gates (`xtask`):**
  - `check_kernel_elf` confirms zero Ring 0 FPU/SIMD instructions and zero red-zone accesses across all higher-half ELF builds; `xtask::purity` confirms zero `test-exit` code or probes in production `arenaos.img`.

## Reconsideration triggers

- **P05 (FPU/SIMD & XSAVE/FXSAVE):** Introduce per-thread XSAVE/FXSAVE state buffers, transition `CR0.TS` management safely so Ring 3 tasks can execute x87/SSE2/AVX without `#NM` faults, and extend context-switch and user-fault tests to cover vector register isolation.
- **P06 (Native Object Model, Capabilities, IPC & VMO):** Replace direct P04 page-frame user mapping helpers with capability-mediated `Vmo`, `Channel`, `WaitSet`, and `Job`/`Workspace` handle tables; expand `ProcessPersonality::Native` syscalls while keeping `SYSCALL_ABI_VERSION` forward-compatible or bumping version explicitly.
- **P07 (Native Executable Lifecycle & ELF64 User Loader):** Load user programs from validated ELF64 images in initramfs with dynamic user stack/guard layout and `init` process startup ABI instead of P04's direct test-mapped user code pages.
- **P17 (Linux Static/Dynamic Personality):** Wire `ProcessPersonality::Linux` into the Linux x86-64 syscall table, ELF auxv/TLS (`arch_prctl(ARCH_SET_FS)` -> per-thread `fs_base`), and signal delivery frames on top of P04's `AddressSpace` and `SYSCALL` entry/exit.
- **P21 (SMP Multi-Core):** Replace the single static `PER_CPU` instance with a per-core `PerCpuData` array indexed via each AP's `IA32_GS_BASE`, introduce SMP-safe spinlocks replacing single-CPU `IrqLock`, and add cross-CPU IPI TLB shootdowns when unmapping or tearing down shared `AddressSpace`s.
- **P24 (Windows NT / PE64 Personality):** Wire `ProcessPersonality::WindowsNt` into NT syscall dispatch, PE32+ lower-half image mapping (`0x140000000`), `GS_BASE` TEB/PEB initialization, `MEM_RESERVE`/`MEM_COMMIT` VMAs, and SEH/VEH user-mode exception dispatch on top of P04's `AddressSpace`, `SWAPGS`, and `UserFaultInfo` hooks.
