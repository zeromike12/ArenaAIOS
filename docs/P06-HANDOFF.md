# P06 Engineering Handoff — Native Object Model, Capabilities, and IPC

Status: Prerequisite gate (`P05 FPU/SIMD and Full Execution Context` + Rule 22
mandatory screenshots) is `READY_FOR_REVIEW` on branch
`arena/p05-fpu-simd-context` (tested source SHA
`9b573a4ce551eaa56387610024bb2c8c2f3806f8`, `dirty: false`); begin P06 only
after C independent review and M acceptance.

## 1. Entry machine state handed off by P05

After `arena-boot` (Boot ABI v2) relocates `arena-kernel` into the higher half
and `arena-kernel` executes `runtime::init_cpu_and_interrupts()`,
`mm::init_memory(info)`, `syscall::init()`, and `sched::init(info)`:

- **Execution mode & address space (Boot ABI v2, ADR-0008, ADR-0011, ADR-0012):**
  - 64-bit long mode, single CPU (`-smp 1`), SysV-aligned kernel entry
    (`RSP % 16 == 8`), kernel-owned 4-level x86-64 page tables (`CR0.PG = 1`,
    `CR0.WP = 1`, `CR0.MP = 1`, `CR0.NE = 1`, `CR0.EM = 0`, `CR0.TS = 0`,
    `CR4.PAE = 1`, `CR4.OSFXSR = 1`, `CR4.OSXMMEXCPT = 1`, `CR4.OSXSAVE = 0`,
    `CR4.SMEP = 1` & `CR4.SMAP = 1` where advertised, `EFER.LMA = 1`,
    `EFER.NXE = 1`, `EFER.SCE = 1`).
  - Kernel ELF mapped with strict W^X at `KERNEL_VIRT_BASE =
    0xFFFF_FFFF_8000_0000` (PML4[511]); boot stack at
    `0xFFFF_FFFF_81FE_9000..0xFFFF_FFFF_8200_0000` (unmapped guard at
    `0xFFFF_FFFF_81FE_8000`); boot metadata & GOP framebuffer at
    `KERNEL_BOOT_DATA_BASE = 0xFFFF_B000_0000_0000` (PML4[352]); filtered HHDM
    at `0xFFFF_8000_0000_0000`; bounded heap at `0xFFFF_9000_0000_1000`; dynamic
    kernel vmap + 64 guarded thread stacks at `0xFFFF_A000_0000_0000+`.
  - **`PML4[0..256]` is 100% empty** in the master kernel `CR3`; per-process
    `AddressSpace` (`MAX_ADDRESS_SPACES = 32`) clones supervisor-only
    `PML4[256..512]` and isolates lower-half `U/S = 1` mappings
    (`0x1000..0x0000_7FFF_FFFF_F000`) with exact 0-frame/0-PT teardown.
- **Full Ring 3 execution context (P04 + P05):**
  - 7-qword GDT (`GDT_LIMIT = 0x37`), `TSS.IST1` double-fault stack, per-switch
    `TSS.RSP0` & `PER_CPU.kernel_rsp0`, `SWAPGS`, CVE-2014-4699 pre-`swapgs`
    canonical `RCX` guard, `usermem` fixup-table user copies under `SMAP`,
    per-thread `FS_BASE`/`GS_BASE`, eager 512-byte `FXSAVE64`/`FXRSTOR64`
    (`x87 + SSE2 + MXCSR`) switching with clean zeroed reuse, and production
    Ring 3 fault containment (`#PF`, `#GP`, `#UD`, `#MF`, `#XM` gate wired).
  - Verified baseline: **170/170** host tests, **47/47** guest assertions on
    both 256 MiB (`q`) and 512 MiB (`q512`), **13/13** boot cases, **26/26**
    Rule 22 screenshots hashed & visually inspected, and clean production
    `arenaos.img` purity + scoped Ring 0 soft-float disassembly audit.

## 2. P06 Scope (`docs/ROADMAP.md`, `docs/ARCHITECTURE.md`, `docs/AI-WORKSPACES.md`)

1. **Native Object Model & Typed Capability Handle Table (ADR-0013):**
   - Introduce a first-class kernel `Process` object (owning an `AddressSpaceId`,
     a `ProcessPersonality`, a `JobId`/`WorkspaceId` root, and a per-process
     bounded `HandleTable` with generation-tagged opaque `Handle` IDs so stale
     or forged handles can never alias a newly allocated slot).
   - Define explicit bitmask `Rights` (`READ`, `WRITE`, `MAP`, `EXECUTE`,
     `TRANSFER`, `DUPLICATE`, `WAIT`, `SIGNAL`, `MANAGE`) with strictly
     monotonic rights attenuation (`duplicate_with_rights` can only narrow, never
     broaden — fail closed on escalation).
   - Pure `#![forbid(unsafe_code)]` capability table, rights attenuation,
     channel ring-buffer, and waitset state-machine models testable on the host.
2. **Core Kernel Objects (`Vmo`, `Channel`, `Event`/`WaitSet`, `Job`/`Workspace`):**
   - **`Vmo` (Virtual Memory Object):** Ref-counted kernel-owned physical pages
     backing zero-copy shared memory, immutable code segments, and IPC bulk
     buffers; supports `vmo_create`, `vmo_read`/`vmo_write`, `vmo_map` into a
     process `AddressSpace` (respecting W^X and handle `Rights::READ | WRITE |
     EXECUTE | MAP`), and exact 0-frame leak reclamation when the last handle
     and mapping drop.
   - **`Channel`:** Bidirectional bounded message + capability-handle passing
     endpoint pair (`channel_create` -> `(h0, h1)`), with bounded message byte
     and handle quotas, peer-closed detection (`ERR_PEER_CLOSED`), blocking or
     non-blocking send/recv, and atomic handle transfer (moving or duplicating
     capabilities only when `Rights::TRANSFER` is held; rollback on partial
     failure).
   - **`WaitSet` / `Event`:** Multiplexed kernel wait object (`waitset_create`,
     `waitset_add`, `waitset_wait` with deadline) backed by `sched::block_on`
     and `sched::wake_one` with zero lost wakeups.
   - **`Job` & `Workspace` roots (AI-native isolation foundation per
     `AGENTS.md` #4 & `docs/AI-WORKSPACES.md`):** Hierarchical `Job` carrying
     resource limits (max frames, max handles, max processes) and a `WorkspaceId`
     identity tag; `job_kill` deterministically terminates all member processes
     and reclaims every frame, handle, VMO, and channel cleanly (0 leaks).
3. **Native Capability Syscall ABI Expansion (`arena-abi/src/syscall.rs`):**
   - Extend Native syscalls cleanly with versioned structs/flags, explicit error
     codes (`ERR_BAD_HANDLE`, `ERR_ACCESS_DENIED`, `ERR_WOULD_BLOCK`,
     `ERR_PEER_CLOSED`, `ERR_NO_MEMORY`, `ERR_INVALID_ARGS`), and strict
     `usermem` boundary checks. Non-Native personalities (`Linux`, `WindowsNt`)
     continue returning `ERR_ENOSYS` cleanly until P17/P24.
4. **Qualification & Security Negative Cases (Guest + Host):**
   - Cross-process Ring 3 `Channel` message + `Vmo` handle transfer and zero-copy
     shared memory round-trip between two isolated Ring 3 processes.
   - Negative security tests: forged/stale/closed handle rejection
     (`ERR_BAD_HANDLE`), rights escalation rejection (`ERR_ACCESS_DENIED`),
     missing `TRANSFER` / `MAP` / `WRITE` right rejection, W^X rejection on
     `vmo_map`, bounded channel queue overflow (`ERR_WOULD_BLOCK`), peer-closed
     handling, and `Job` teardown proving **0-frame / 0-PT / 0-heap / 0-handle**
     leaks across the entire cycle.
   - All runs must satisfy **Rule 22** (QMP QEMU display + rendered terminal
     screenshots captured, hashed, visually inspected, and displayed to M).

## 3. Critical invariants to preserve

- Preserve Boot ABI v2 higher-half layout, SysV `_start` stack alignment, and
  `handoff-image-identity` ordering before mutable `.bss` writes.
- Preserve all 47 P00–P05 guest assertions, all 13 boot cases (`q`, `q512`,
  `n`, `h`, `p`, `x0`..`x2`, `f0`..`f4`), and 170+ host unit tests.
- Preserve eager `FXSAVE64`/`FXRSTOR64` isolation, Ring 0 soft-float purity
  (scoped disassembly audit allowing only `arena_fpu_*`), zero red-zone usage,
  `SWAPGS`/CVE-2014-4699 guard, `SMEP`/`SMAP` + `AC` hygiene, and `SCHED`/`MM`
  lock ordering (never acquire `MM` or heap locks inside `IRQ_HANDLER_DEPTH`).
- Keep zero third-party runtime dependencies in product crates (ADR-0004) and
  keep `arenaos.img` 100% pure (`xtask::purity`).
- Do **not** prematurely implement ELF64 user loading (`P07`), VirtIO drivers
  (`P09`), compositor (`P11`), Linux syscall translation (`P17`), or SMP (`P21`).
