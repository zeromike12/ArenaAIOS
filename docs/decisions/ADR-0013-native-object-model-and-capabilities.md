# ADR-0013 — Native Object Model, Typed Capabilities, Shared VMOs, Bounded IPC, and `Job`/`Workspace` Roots (P06)

- **Status:** proposed (P06)
- **Context:** P05 (`main` @ `3cbdaf4`) completed full Ring 3 execution context isolation (higher-half kernel, per-process `AddressSpace`, multi-personality `SYSCALL`/`SYSRETQ`, `SMEP`/`SMAP` + `usermem` fixups, eager `FXSAVE64`/`FXRSTOR64` `x87 + SSE2` isolation, and Ring 3 fault containment). ArenaOS is explicitly non-Unix at its core (`AGENTS.md` #1, #4): processes do not share an ambient global namespace, POSIX UIDs, or unprotected raw addresses. Instead, every kernel resource is accessed exclusively through explicit, generation-checked, rights-attenuated **typed capabilities** scoped to a `Job` / `WorkspaceId` root.
- **Constraints:**
  - Single CPU (`-smp 1`), x86-64 4-level paging (`LA48`), zero third-party runtime dependencies (`ADR-0004`), Ring 0 stays 100% soft-float (except the 3 audited `arena_fpu_*` stubs).
  - Pure capability handle-table, rights-attenuation, bounded channel queue, waitset, and job-quota logic MUST live in `#![forbid(unsafe_code)]` (`arena-kernel/src/cap_model.rs` and `arena-abi/src/syscall.rs`) for fast host testing.
  - Strict W^X across all physical-frame aliases (`ADR-0008`), zero cross-process memory/handle leakage (`AGENTS.md` #8), and exact 0-frame / 0-PT / 0-heap / 0-object / 0-handle reclamation on process exit or `Job` termination.
  - Non-Native personalities (`ProcessPersonality::Linux`, `WindowsNt`) continue failing closed with `ERR_ENOSYS` until P17 and P24.

## Alternatives Considered

1. **Ambient Unix-style integer file descriptors + global PID table + `fork`/`exec`:**
   - Rejected (`AGENTS.md` #1, #4). Ambient namespaces complicate per-agent workspace isolation, invite confused-deputy bugs, and require expensive `fork` COW machinery before native services even exist.
2. **Unbounded heap-allocated channel queues and raw integer object IDs:**
   - Rejected (`AGENTS.md` #8). Unbounded queues permit Ring 3 memory exhaustion DoS; raw sequential handles permit ABA aliasing across closed/reused slots.
3. **Generation-tagged opaque `Handle`s (`u64`), explicit monotonic `Rights` bitmask, bounded `Vmo`/`Channel`/`Event`/`WaitSet`/`Job`/`Process` kernel objects, and 1-byte `FrameMapState::SharedRw(1..=126)` shared-memory paging** — **chosen**.

## Decision

### 1. Opaque Generation-Tagged `Handle` & Monotonic `Rights` (`arena-abi/src/syscall.rs`, `cap_model.rs`)

- **Handle wire format (`u64`):** `((generation as u64) << 16) | (slot as u64)` with `generation >= 1` (`INVALID_HANDLE = 0`). Every handle-table slot bumps its generation on close so stale or forged handles always fail closed with `ERR_EBADF (-9)`.
- **Typed `ObjectKind` (`u32`):** `Vmo (1)`, `Channel (2)`, `Event (3)`, `WaitSet (4)`, `Job (5)`, `Process (6)`.
- **Explicit `Rights` (`u32` bitmask):**
  - `RIGHT_READ (1<<0)`, `RIGHT_WRITE (1<<1)`, `RIGHT_EXECUTE (1<<2)`, `RIGHT_MAP (1<<3)`, `RIGHT_DUPLICATE (1<<4)`, `RIGHT_TRANSFER (1<<5)`, `RIGHT_WAIT (1<<6)`, `RIGHT_SIGNAL (1<<7)`, `RIGHT_MANAGE (1<<8)`.
  - `SYS_HANDLE_DUPLICATE(handle, new_rights)` requires `RIGHT_DUPLICATE` and enforces `(new_rights & !held_rights) == 0`; any attempted rights escalation fails closed with `ERR_EACCES (-13)`.
  - Every object operation checks BOTH `ObjectKind` AND required `Rights` fail-closed.

### 2. Core Kernel Objects & Lifecycle Ownership (`cap_model.rs`, `objects.rs`)

- **`Job` & `WorkspaceId` roots (AI-native isolation foundation):**
  - Every `Process` belongs to a `Job` carrying an explicit `WorkspaceId (u32)` and hard `JobQuota { max_processes, max_handles, max_vmo_pages }`.
  - Quota breaches fail closed with `ERR_ENOMEM (-12)` or `ERR_EMFILE (-24)`.
  - `kill_job(job_id)` / `SYS_JOB_KILL` (requiring `RIGHT_MANAGE`) deterministically terminates all member Ring 3 threads, closes every process handle, unmaps every VMO mapping, drops unread channel messages/handles, destroys every member `AddressSpace`, and reclaims 100% of frames/objects while leaving sibling jobs/workspaces untouched.
- **`Process`:**
  - Owns a kernel `AddressSpaceId`, `ProcessPersonality`, parent `JobId`, bounded per-process `HandleTable` (`MAX_HANDLES_PER_PROCESS = 64`), and active `VmoMapping` list (`MAX_VMO_MAPPINGS_PER_PROCESS = 32`).
  - Each Ring 3 `UserThreadConfig` carries an optional `process_id: u64` (`0` for legacy P04/P05 standalone kernel-spawned test threads; non-zero for full capability-bearing processes).
- **`Vmo` (Virtual Memory Object):**
  - Owns a bounded slice of kernel-allocated, zeroed 4 KiB physical frames (`VMO_MAX_PAGES = 64` per VMO in P06) with independent `handle_refs` and `mapping_refs`.
  - Supports `SYS_VMO_CREATE`, `SYS_VMO_READ`, `SYS_VMO_WRITE`, `SYS_VMO_MAP` (enforcing `RIGHT_MAP` + `PROT_READ`/`PROT_WRITE`/`PROT_EXEC` subset of handle rights + strict W^X), and `SYS_VMO_UNMAP`.
  - Backing frames are zeroed and freed ONLY when `handle_refs == 0 && mapping_refs == 0`, preventing both use-after-free on process exit and frame leaks on job teardown.
- **Shared Writable VMO Paging (`FrameMapState::SharedRw` in `phys.rs`, `paging.rs`, `mm.rs`):**
  - Retains the existing 1-byte-per-frame metadata layout (zero extra metadata RAM):
    - `0x00`: `Unmapped`
    - `0x01..=0x7E`: `Protected(1..=126)` (`RO`/`RX` aliases; HHDM demoted `RO+NX`; zero writable aliases allowed)
    - `0x80..=0xFD`: `SharedRw(1..=126)` (`USER_RW` shared VMO aliases; HHDM stays `RW+NX`; zero `Protected`/`RX` aliases allowed — global W^X preserved!)
    - `0xFE`: `Infrastructure` (page-table frames)
    - `0xFF`: `ExclusiveRw` (existing single-owner RW pages, preserving 100% of P02–P05 semantics)
- **`Channel` (Bounded Bidirectional Message + Capability Transfer):**
  - Created as a linked endpoint pair via `SYS_CHANNEL_CREATE`.
  - Each direction holds a bounded FIFO queue (`CHANNEL_MAX_MESSAGES = 16`, `CHANNEL_MAX_BYTES = 1024`, `CHANNEL_MAX_HANDLES = 4`).
  - `SYS_CHANNEL_SEND` validates `RIGHT_WRITE` on the channel and `RIGHT_TRANSFER` on every transferred handle (and forbids transferring a channel endpoint into itself), atomically moves handles out of the sender's `HandleTable` (rolling back cleanly on any error), enqueues the message, updates `SIG_READABLE` on the peer, and wakes any blocked `WaitSet`. Queue full returns `ERR_EAGAIN`; peer closed returns `ERR_EPIPE (-32)`.
  - `SYS_CHANNEL_RECV` validates `RIGHT_READ`, dequeues the next message, installs transferred handles into the receiver's `HandleTable` (rolling back atomically on `EMFILE` / `EFAULT`), and returns `ERR_EAGAIN` when empty & peer alive or `ERR_EPIPE` when empty & peer closed.
  - Closing an endpoint signals `SIG_PEER_CLOSED` on the peer, wakes any waiting `WaitSet`, and drops + decrements every unread message's transferred object references so zero objects or handles leak.
- **`Event` & `WaitSet` with Native Timed Blocking (`sched_core.rs`, `sched.rs`, `objects.rs`):**
  - `Event` holds a `u32` signal state (`SIG_SIGNALED`, etc.) mutated via `SYS_EVENT_SIGNAL` (`RIGHT_SIGNAL`).
  - `WaitSet` (`WAITSET_MAX_ENTRIES = 32`) multiplexes `(target_handle, watch_signals, user_key)` entries (`SYS_WAITSET_ADD`, `SYS_WAITSET_REMOVE`).
  - `SYS_WAITSET_WAIT(ws_handle, out_event_ptr, timeout_ns)` checks immediate readiness under the object lock; if none ready and `timeout_ns > 0`, blocks via `sched::block_on_with_deadline` using an atomic sequence/epoch counter (`WAIT_EPOCH`) so **zero wakeups are lost** between checking readiness and entering `ThreadState::Blocked { wait_key, deadline }`. Returns `0` on event written (`WaitEventRecord`), `ERR_ETIMEDOUT (-110)` on timeout, or `ERR_ECANCELED (-125)` if the waitset or target is closed/cancelled.

### 3. Lock Ordering & Interrupt Safety

- `IRQ_HANDLER_DEPTH` acquires ONLY `SCHED` (never `MM`, never `OBJECTS`).
- Normal kernel / syscall paths obey strict acyclic lock order: `OBJECTS -> MM` and `OBJECTS -> SCHED` (brief wakeup only); `SCHED` never acquires `OBJECTS` or `MM`; `MM` never acquires `OBJECTS` or `SCHED`.
- All blocking (`sched::block_on_with_deadline`) happens strictly with ZERO locks held (`OBJECTS` dropped before blocking).

### 4. Native Syscall ABI v2 (`arena-abi/src/syscall.rs`)

- Bumps `SYSCALL_ABI_VERSION = 2` while keeping P04 syscalls `0..=5` 100% binary-compatible.
- Adds Native syscalls `6..=23`: `SYS_HANDLE_CLOSE (6)`, `SYS_HANDLE_DUPLICATE (7)`, `SYS_VMO_CREATE (8)`, `SYS_VMO_READ (9)`, `SYS_VMO_WRITE (10)`, `SYS_VMO_MAP (11)`, `SYS_VMO_UNMAP (12)`, `SYS_CHANNEL_CREATE (13)`, `SYS_CHANNEL_SEND (14)`, `SYS_CHANNEL_RECV (15)`, `SYS_EVENT_CREATE (16)`, `SYS_EVENT_SIGNAL (17)`, `SYS_WAITSET_CREATE (18)`, `SYS_WAITSET_ADD (19)`, `SYS_WAITSET_REMOVE (20)`, `SYS_WAITSET_WAIT (21)`, `SYS_JOB_KILL (22)`, `SYS_OBJECT_INFO (23)`.
- All user-pointer arguments use `usermem::copy_from_user` / `copy_to_user` under `SMAP` with fixup recovery and strict range validation.

## Consequences

- **Positive:** Establishes ArenaOS's authentic non-Unix capability kernel foundation (`Handle`, `Rights`, `Vmo`, `Channel`, `Event`, `WaitSet`, `Job`/`WorkspaceId`), enables zero-copy shared memory across isolated Ring 3 processes with strict global W^X, provides native timed blocking for `WaitSet` (and future Linux `futex` / Windows `WaitForMultipleObjects`), and proves zero resource leaks on fault or job kill.
- **Trade-offs / Deferred:** Bounded fixed capacities (`MAX_JOBS = 16`, `MAX_PROCESSES = 32`, `MAX_VMOS = 64`, `MAX_CHANNELS = 64`, `MAX_EVENTS = 64`, `MAX_WAITSETS = 32`); dynamic ELF64 user process loading and initramfs wait for P07; Service Broker discovery waits for P08; SMP lock upgrades wait for P21.

## Affected Interfaces and Tests

- `arena-abi/src/syscall.rs` (ABI v2 constants, `Rights`, `Signals`, `ObjectKind`, `#[repr(C)]` IPC/wait/info structs, host tests).
- `arena-kernel/src/{phys,paging,mm}.rs` (`FrameMapState::SharedRw`, shared VMO map/unmap, host tests).
- `arena-kernel/src/{cap_model,objects}.rs` (pure `#![forbid(unsafe_code)]` model + host tests, kernel `ObjectRegistry`).
- `arena-kernel/src/{sched_core,sched,syscall,guest,test_probes,lib,main}.rs` (timed `Blocked` deadline, `ProcessId` TCB binding, syscalls `6..=23`, 6 P06 Ring 3 guest tests).
- `arena-abi/src/marker.rs`, `xtask/src/{purity,pipeline,env,verify}.rs` (53 guest tests, P06 labels).
