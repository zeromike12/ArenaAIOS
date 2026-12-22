# P05 Engineering Handoff — FPU/SIMD and Full Execution Context

Status: Prerequisite gate (`P04 User-Mode Isolation, Higher-Half Kernel, and
Multi-Personality Syscall Foundation`) is `READY_FOR_REVIEW` on branch
`arena/p04-user-mode-isolation` (tested source SHA
`ceb8aae759ea544c764af299cef2647f4a744275`); begin P05 only after C independent
review and M acceptance.

## 1. Entry machine state handed off by P04

After `arena-boot` (Boot ABI v2) relocates `arena-kernel` into the higher half
and `arena-kernel` executes `runtime::init_cpu_and_interrupts()`,
`mm::init_memory(info)`, `syscall::init()`, and `sched::init(info)`:

- **Execution mode & address space (Boot ABI v2, ADR-0008, ADR-0011):**
  - 64-bit long mode, single CPU (`-smp 1`), running on kernel-owned 4-level
    x86-64 page tables (`CR0.PG = 1`, `CR0.WP = 1`, `CR0.TS = 1`, `CR4.PAE = 1`,
    `CR4.LA57 = 0`, `CR4.SMEP = 1` & `CR4.SMAP = 1` where advertised,
    `EFER.LMA = 1`, `EFER.NXE = 1`, `EFER.SCE = 1`).
  - Kernel ELF mapped with strict W^X at `KERNEL_VIRT_BASE =
    0xFFFF_FFFF_8000_0000` (PML4[511]); boot stack at
    `0xFFFF_FFFF_81FE_9000..0xFFFF_FFFF_8200_0000` (unmapped lower guard at
    `0xFFFF_FFFF_81FE_8000`); boot metadata & GOP framebuffer at
    `KERNEL_BOOT_DATA_BASE = 0xFFFF_B000_0000_0000` (PML4[352]); filtered HHDM
    at `0xFFFF_8000_0000_0000`; bounded heap at `0xFFFF_9000_0000_1000`; dynamic
    kernel vmap + 64 guarded thread stacks at `0xFFFF_A000_0000_0000+`.
  - **`PML4[0..256]` is 100% empty** in the master kernel `CR3`; per-process
    `AddressSpace` (`MAX_ADDRESS_SPACES = 32`) clones supervisor-only
    `PML4[256..512]` and isolates lower-half `U/S = 1` mappings
    (`0x1000..0x0000_7FFF_FFFF_F000`) with exact 0-frame/0-PT teardown.
- **CPU tables, `SWAPGS`, `SYSCALL`/`SYSRETQ`, and `usermem` (P01/P04):**
  - 7-qword GDT (`GDT_LIMIT = 0x37`: `0x08` `KERNEL_CS`, `0x10` `KERNEL_DS`,
    `0x1B` `USER_DS`, `0x23` `USER_CS`, `0x28` 16-byte `TSS64`), `IST1` bound
    to 16 KiB `DOUBLE_FAULT_STACK`, `IA32_GS_BASE = &PER_CPU` in Ring 0,
    `IA32_STAR = 0x0010_0008_0000_0000`, `IA32_LSTAR = arena_syscall_entry`,
    `IA32_FMASK = 0x0004_0700`.
  - Audited pre-`swapgs` CVE-2014-4699 canonical `RCX` guard, conditional
    `swapgs` in `arena_common_trap_entry`, `stac`/`clac`-bracketed fixup-table
    `copy_from_user`/`copy_to_user`, and production Ring 3 exception containment.
- **Preemptive Ring 0 / Ring 3 scheduler (P03/P04, ADR-0009, ADR-0011):**
  - 64-slot FIFO round-robin scheduler switching `TSS.RSP0`, `PER_CPU`, `CR3`,
    `IA32_FS_BASE`, and `IA32_KERNEL_GS_BASE` cleanly across cooperative and
    PIT-preemptive switches, with `ProcessPersonality::{Native, Linux,
    WindowsNt}` wired into TCBs and syscall dispatch.
  - Verified baseline: **163/163** host tests, **42/42** guest assertions on
    both 256 MiB (`q`) and 512 MiB (`q512`), **13/13** boot cases, and clean
    production `arenaos.img` purity.

## 2. P05 Scope (`docs/ROADMAP.md`)

1. **CPU feature discovery & FPU/SIMD baseline policy (ADR-0012):**
   - Probe CPUID (`0x1` ECX/EDX: `FPU`, `FXSR`, `SSE`, `SSE2`, `XSAVE`,
     `OSXSAVE`; leaf `0xD`: supported `XCR0` feature bitmap and save-area size)
     and require x87 + SSE2 (`FXSR` + `SSE` + `SSE2`) as the x86-64 baseline
     (fail closed if absent).
   - Enable `CR0.MP = 1`, `CR0.EM = 0`, `CR0.NE = 1`, `CR4.OSFXSR = 1`,
     `CR4.OSXMMEXCPT = 1` (plus `CR4.OSXSAVE` and conservative `XCR0` policy if
     XSAVE is chosen; gate AVX/AVX-512 explicitly by demand rather than blindly
     enabling unverified extensions).
   - Decide via ADR-0012 between **eager** vs. **lazy** FPU/SIMD context
     save/restore (note: eager save/restore on context switch eliminates `#NM`
     lazy-switch races and Spectre/FPU side-channel pitfalls while keeping
     single-CPU and future SMP logic clean and deterministic!).
2. **Per-thread FPU/SIMD state buffers & zero-leak lifecycle:**
   - Allocate or embed 16/64-byte-aligned per-thread FPU save areas (`512` bytes
     for `FXSAVE`, or CPUID-sized `XSAVE` buffer) initialized to a clean,
     sanitized architectural default state (`FCW = 0x037F`, `MXCSR = 0x1F80`, all
     `XMM0..XMM15` and x87 ST/MM registers zeroed) so **zero** register values
     ever leak from a previous thread on reuse (`AGENTS.md` #8).
   - Save outgoing user thread's FPU/SIMD state and restore incoming user
     thread's FPU/SIMD state cleanly across cooperative switches, syscalls (as
     needed), and asynchronous PIT timer preemption — while keeping Ring 0
     kernel code **100% soft-float**!
   - Preserve `xtask::build` ELF disassembly audit verifying that kernel `.text`
     contains ONLY explicitly whitelisted/audited `fxsave`/`fxrstor`/`xsave`/
     `xrstor`/`fninit`/`ldmxcsr` instructions in the dedicated FPU state module
     and zero compiler-emitted SSE/AVX register spills anywhere else in Ring 0!
3. **Exception handling (`#MF` / `#XM` / `#NM`) & verification:**
   - Verify Ring 3 unmasked floating-point (`#MF` vector 16) and SIMD (`#XM`
     vector 19) exceptions are cleanly contained as `ThreadExitStatus::Faulted`
     without crashing Ring 0 or corrupting sibling threads' `MXCSR`/XMM state.
   - Add Ring 3 guest tests running two concurrent CPU-bound Ring 3 threads
     continuously mutating/verifying all 16 `XMM0..XMM15` registers + `MXCSR` +
     x87 state across PIT timer preemption and syscalls (proving zero cross-
     thread corruption), plus thread-reuse cleanliness tests proving a newly
     spawned Ring 3 thread sees clean zeroed XMM registers and default `MXCSR`
     (never stale values from an exited thread), plus 0-frame/0-heap leak
     accounting.
   - Explicitly report TCG vs. KVM/hardware backend coverage gaps in receipts
     and `docs/LIMITATIONS.md`.

## 3. Critical invariants to preserve

- Preserve Boot ABI v2 higher-half layout and `handoff-image-identity` ordering
  before mutable `.bss` writes.
- Preserve all 42 P00–P04 guest assertions, all 13 boot cases (`q`, `q512`,
  `n`, `h`, `p`, `x0`..`x2`, `f0`..`f4`), and 163+ host unit tests.
- Preserve `SWAPGS` pairing, CVE-2014-4699 pre-`swapgs` canonical `RCX` guard,
  `SMEP`/`SMAP` + `AC` hygiene, and `SCHED`/`MM` lock ordering.
- Keep kernel Rust code compiled soft-float (`x86_64-unknown-none`) with zero
  accidental compiler SIMD usage and zero negative `%rsp` red-zone accesses.
- Keep `arenaos.img` completely free of all `test-exit` code, payloads, and
  markers (`xtask::purity`).
- Do **not** prematurely implement capabilities/IPC (`P06`), ELF user loader
  (`P07`), or SMP (`P21`).
