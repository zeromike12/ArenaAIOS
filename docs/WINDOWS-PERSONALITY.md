# ArenaOS Windows Binary Personality Specification (`Personality::WindowsNt`)

Status: Architectural contract (approved baseline per `docs/decisions/ADR-0010-multi-personality-and-ai-extensibility.md`; structural kernel hooks in P04, core personality in P24, Win32 GUI bridge in P25, Direct3D/creative workflows in P26).

## 1. Purpose and architectural boundary

`Personality::WindowsNt` allows unmodified 64-bit Windows (`PE32+`, `x86-64`) applications to execute directly in Ring 3 on the ArenaOS kernel under the **same capability, memory-isolation, and workspace security model** as Native and Linux applications.

ArenaOS uses a **hybrid implementation strategy**:

1. **Clean-room original Rust kernel personality (`arena-kernel`):** Implements PE32+ validation/mapping support, `Personality::WindowsNt` syscall dispatch, per-thread `GS_BASE` management, user-mode SEH/VEH exception delivery, two-stage `MEM_RESERVE`/`MEM_COMMIT` VMA semantics, NT handle translation onto ArenaOS capabilities (`Vmo`, `Channel`, `WaitSet`, `Job`/`Workspace`), and workspace-scoped case-insensitive VFS views. Zero foreign kernel code enters Ring 0.
2. **Vetted userland runtime & Direct3D translation (`compat/windows/`):** Reuses established, audited open-source user-space Win32 libraries and Direct3D-over-Vulkan translation layers (e.g., Win32 userland DLLs, DXVK for D3D9/10/11, vkd3d-proton for D3D12 targeting Vulkan over VirtIO-GPU Venus / physical GPU) isolated inside a separately tracked `compat/windows/` boundary per `AGENTS.md` #10.

## 2. Address space and PE32+ image loading

### 2.1 Higher-half kernel prerequisite (Boot ABI v2, P04)

Because Boot ABI v2 relocates `arena-kernel` into the canonical higher half, the entire canonical lower half (`0x0000_0000_0000_0000..0x0000_7FFF_FFFF_FFFF`) is available for per-process user mappings. Standard 64-bit Windows executables (default image base `0x0000_0001_4000_0000`) and userland DLLs map at their expected virtual addresses without colliding with kernel text, data, HHDM, heap, or kernel stacks.

### 2.2 PE32+ validation invariants

Before mapping any PE32+ executable or DLL, the loader validates fail-closed:

- Valid `IMAGE_DOS_HEADER` (`MZ`), bounded `e_lfanew`, valid `PE\0\0` signature, `IMAGE_FILE_MACHINE_AMD64` (`0x8664`), and `PE32+` optional header magic (`0x020B`).
- Checked section count, file-offset/size bounds, page-aligned `SectionAlignment`, strictly non-overlapping virtual address ranges, and all target virtual addresses strictly inside the lower canonical user range (`< 0x0000_8000_0000_0000`, excluding the unmapped null-guard region).
- Entry point (`AddressOfEntryPoint`) falls inside an executable section.
- **W^X / NX enforcement:** Sections marked writable are mapped `RW + NX`; sections marked executable are mapped `RX`. Any section requesting simultaneous `WRITE | EXECUTE` is rejected by default unless explicitly permitted by a narrowly scoped JIT capability policy (and still never grants kernel or cross-process authority).
- Base relocations (`.reloc`, `IMAGE_REL_BASED_DIR64`) are bounds-checked against mapped sections; import resolution and delay-load binding run in Ring 3 userland (`ntdll`-equivalent loader), never in Ring 0.

## 3. `GS_BASE` / TEB and PEB invariants

Windows x64 user-mode code relies on `GS`-relative addressing to reach its Thread Environment Block (TEB) and Process Environment Block (PEB):

- **Hardware register coordination (`SWAPGS`):**
  - While executing in Ring 3, `IA32_GS_BASE` holds the thread's user-mode TEB virtual address, and `IA32_KERNEL_GS_BASE` holds the CPU's kernel scratch pointer.
  - On Ring 3 -> Ring 0 entry (`SYSCALL`, interrupts, or exceptions from CPL=3), the kernel executes `SWAPGS` once to load the kernel per-CPU pointer into `GS_BASE` and save user `GS_BASE` into `IA32_KERNEL_GS_BASE`. On Ring 0 -> Ring 3 return (`SYSRET`/`IRETQ` to CPL=3), the kernel executes `SWAPGS` once to restore user `GS_BASE`.
  - Ring 0 -> Ring 0 traps/interrupts MUST NOT execute `SWAPGS`.
- **Canonical validation & context switching:**
  - Every TCB stores user `fs_base` and `gs_base` (hooked in P04, exercised by Linux TLS in P18 and Windows TEB in P24).
  - Any user-requested update to `GS_BASE` (or TEB binding) MUST reject non-canonical or higher-half addresses (`addr >= 0x0000_8000_0000_0000`) fail-closed before writing MSRs, preventing `#GP` during kernel restore or kernel-pointer leaks.
  - Context switches save and restore both `FS_BASE` and `GS_BASE` atomically under `IF = 0` so threads of different personalities (`Native`, `Linux`, `WindowsNt`) can be preempted and interleaved safely on the same CPU.
- **Minimum documented TEB / PEB layout contract (x64):**
  - `gs:[0x00]` — `NtTib.ExceptionList` (unused on x64 SEH, zeroed/sentinel).
  - `gs:[0x08]` — `NtTib.StackBase` (top of user thread stack).
  - `gs:[0x10]` — `NtTib.StackLimit` (committed bottom of user thread stack).
  - `gs:[0x30]` — `Self` (linear pointer to this TEB).
  - `gs:[0x40]` / `gs:[0x48]` — `ClientId.UniqueProcess` / `ClientId.UniqueThread` (scoped process/thread IDs, never capability tokens).
  - `gs:[0x60]` — `ProcessEnvironmentBlock` (pointer to validated user-space PEB containing image base, process parameters, heap handle, and loader data).
  - `gs:[0x68]` — `LastErrorValue` (`GetLastError`/`SetLastError`).
  - `gs:[0x1480]` (and expansion slots) — static/dynamic TLS array storage.

## 4. User-mode exception dispatch (SEH and VEH)

Windows x64 applications rely on table-based Structured Exception Handling (`.pdata` `RUNTIME_FUNCTION` + `UNWIND_INFO`) and Vectored Exception Handling (VEH) for both C++/SEH error handling and intentional fault handling (e.g., `PAGE_GUARD` stack growth or JIT/engine traps):

- **Kernel responsibility (fail-closed containment):**
  - When a `Personality::WindowsNt` thread triggers a Ring 3 fault (`#PF`, `#GP`, `#DE`, `#UD`, `#XM`, `#BP`, `#DB`), the kernel never panics.
  - If the fault is a `PAGE_GUARD` hit on a reserved/guarded user stack or VMA, the kernel clears the one-shot guard flag and delivers `STATUS_GUARD_PAGE_VIOLATION` (or grows stack according to VMA policy within quota).
  - For deliverable user exceptions, the kernel constructs a verified, 16-byte-aligned `EXCEPTION_RECORD` and sanitized `CONTEXT` frame on the target thread's user stack (or registered alternate stack) using checked `copy_to_user`, and redirects `RIP` to the process's registered user-mode exception dispatcher entry (`KiUserExceptionDispatcher`-equivalent).
  - If the user stack is unmapped, overflows, points outside lower-half user space, or faults during delivery (double user fault), the kernel terminates the offending process cleanly with an explicit exit status and audit event.
- **Userland responsibility (`compat/windows/`):**
  - Invokes registered VEH handlers, walks `.pdata` unwind tables for matching SEH `__try`/`__except`/`__finally` frames, and resumes via `NtContinue` (which re-validates canonical `RIP`/`RSP`, sanitized `RFLAGS`, and `CS`/`SS` RPL=3 before returning to Ring 3).

## 5. Virtual memory semantics (`MEM_RESERVE` / `MEM_COMMIT`)

Windows applications frequently reserve large contiguous virtual address ranges (`MEM_RESERVE`) and lazily commit physical pages (`MEM_COMMIT`), protect regions (`PAGE_READONLY`, `PAGE_READWRITE`, `PAGE_EXECUTE_READ`, `PAGE_NOACCESS`, `PAGE_GUARD`), and decommit (`MEM_DECOMMIT`) or release (`MEM_RELEASE`) ranges:

- Implemented as a two-stage VMA reservation layer over ArenaOS's per-process address space and `Vmo` primitives (P06):
  - `MEM_RESERVE` allocates a virtual address range in the process VMA tree with zero physical frames consumed (bounded by virtual reservation limits).
  - `MEM_COMMIT` binds zeroed physical frames (charged against the workspace's hard memory quota) and installs page-table entries with requested permissions subject to W^X/NX policy.
  - `MEM_DECOMMIT` unmaps pages (`invlpg`), zeros/returns physical frames to the allocator, and retains the virtual reservation.
  - `MEM_RELEASE` unmaps and frees all committed frames and removes the reservation atomically.
- Cross-process memory operations (`NtReadVirtualMemory`/`NtWriteVirtualMemory`) require an explicit capability right on the target process handle — never granted by raw PID alone.

## 6. NT object handles and synchronization (`WaitForMultipleObjects` -> `WaitSet`)

NT handles are **not** raw pointers or ambient kernel references. Each `Personality::WindowsNt` process maintains an NT handle table translating handles onto ArenaOS's generation-checked kernel capability table (P06):

| NT object / primitive | Native ArenaOS kernel backing |
|---|---|
| Event, Semaphore, Mutant (Mutex), Waitable Timer | Native synchronization/event & monotonic timer objects |
| Section (`NtCreateSection` / `NtMapViewOfSection`) | Native `Vmo` with explicit rights (`READ`, `WRITE`, `EXEC`, `MAP`) |
| File, Directory, Named Pipe | Workspace-scoped VFS / `Channel` capability handles |
| Process, Thread, Job | Native `Process`, `Thread`, and `Job`/`Workspace` capabilities |
| `NtWaitForSingleObject` / `NtWaitForMultipleObjects` | Native **`WaitSet`** (P06) supporting `WaitAny`, `WaitAll`, alertable wakeups, and monotonic timeouts without busy-polling |

Stale, closed, forged, or cross-workspace handles fail closed with `STATUS_INVALID_HANDLE` or `STATUS_ACCESS_DENIED`. Closing or revoking a workspace `Job` cleanly terminates all child `WindowsNt` processes and reclaims all VMOs and handles.

## 7. Case-insensitive and workspace-scoped VFS views

Windows software expects drive letters (`C:\`), backslash path separators (`\`), and case-insensitive (case-preserving) path matching:

- ArenaOS maps Windows paths through a **workspace-scoped VFS view** layered strictly over the workspace's granted capability mounts (`P12`/`P24`).
- `C:\` (or designated project drives) maps **exclusively** to that workspace's scoped root and explicitly granted artifact mounts — never to host directories, kernel internals, or sibling workspaces.
- Path canonicalization normalizes `\`/`/`, resolves `.`/`..` within the mount boundary, enforces case-insensitive lookup with deterministic collision handling, and fail-closes on escape attempts (`..\..\`) or reserved device-name spoofing.

## 8. Licensing and `compat/windows/` boundary (`AGENTS.md` #10)

All third-party userland Windows compatibility components (e.g., Win32 userland runtime libraries, DXVK, vkd3d-proton, shader/Vulkan helpers) live strictly in a separately tracked `compat/windows/` directory — never mixed into `arena-kernel` or core native Rust crates:

- Every component in `compat/windows/` MUST have a tracked manifest entry recording: upstream project name, pinned commit/release version, exact SPDX license (e.g., `LGPL-2.1-or-later`, `Zlib`, `MIT`), download/origin URL, and all local patches in patch-file form.
- Per `AGENTS.md` #10, interface separation alone does not resolve copyleft obligations: source availability, copyright notices, and dynamic-linking/relinking requirements for LGPL components are explicitly tracked and verified as part of release packaging.
- No proprietary Microsoft Windows binaries, DLLs, fonts, or leaked source code may ever be imported or redistributed in the repository.

## 9. Verification gates (P24–P26)

### Positive verification
- **P24 (NT Core):** Load and relocate pinned PE32+ x64 test binaries at `0x140000000` and relocated bases; verify `gs:[0x30]` (TEB) and `gs:[0x60]` (PEB) integrity across preemptive context switches interleaved with `Native` and `Linux` threads; catch and unwind SEH/VEH exceptions and `PAGE_GUARD` faults cleanly; exercise `MEM_RESERVE`/`MEM_COMMIT`/`MEM_DECOMMIT`/`MEM_RELEASE` with zero leak accounting; verify `WaitForMultipleObjects` (`WaitAny`, `WaitAll`, monotonic timeout) over native `WaitSet`; verify case-insensitive file operations within a workspace mount.
- **P25 (Win32 GUI Bridge):** Run real pinned Windows GUI applications inside an isolated `WorkspaceId` alongside Native and Linux apps, verifying window rendering, mouse/keyboard routing, clipboard boundaries, audio, and clean termination.
- **P26 (Direct3D & Creative/Unreal Workflows):** Run D3D11 (DXVK) and D3D12 (vkd3d-proton) conformance scenes over Vulkan/VirtIO-GPU Venus with deterministic frame comparison and representative Windows creative / Unreal project workflows; explicitly record graphics backend and any unsupported features.

### Negative verification (fail-closed)
- Malformed PE32+ headers, truncated files, overlapping sections, out-of-range entry points, and unauthorized RWX sections rejected cleanly.
- Non-canonical or higher-half `GS_BASE` / `FS_BASE` updates rejected without kernel fault.
- Corrupted/unmapped user stack during SEH dispatch terminates the process cleanly without kernel panic.
- Invalid NT syscall numbers return explicit `STATUS_NOT_IMPLEMENTED` (never pretend success); kernel-space pointers in syscall buffers fail with `STATUS_ACCESS_VIOLATION`.
- Forged, stale, or cross-workspace NT handles return `STATUS_INVALID_HANDLE` / `STATUS_ACCESS_DENIED`.
- Path traversal (`C:\..\..\other_workspace`) and unauthorized filesystem/network/device access denied at the workspace boundary.
- GPU command-buffer fault or userland Win32 crash contained to the offending workspace without disrupting Desktop 0 or sibling workspaces.

## 10. Explicit non-claims

- **No kernel-mode Windows drivers:** ArenaOS does NOT load or execute Windows `.sys` drivers (WDM/WDF), Windows kernel anti-cheat modules, or Windows file-system filter drivers.
- **No blanket compatibility guarantee:** P24–P26 target pinned, tested 64-bit (`PE32+`) conformance suites, Win32 apps, and selected creative/Unreal workflows — not arbitrary bug-for-bug compatibility with every Windows application or DRM scheme.
- **No 16-bit or 32-bit WOW64 guarantee in P24–P26:** Initial Windows personality scope is strictly 64-bit x86-64 (`PE32+`). 32-bit WOW64 support, if demanded, requires a separate post-gate ADR.
- **Backend honesty:** Software rendering vs VirtIO-GPU Venus vs physical GPU acceleration must always be explicitly labeled in test receipts and reports.
