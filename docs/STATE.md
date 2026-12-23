# Project state — P06 Native Object Model, Capabilities, and IPC

Date: 2026-12-23
Status: READY_FOR_REVIEW (P06 — Native Object Model, Capabilities, and IPC)
Accepted phase: P05 FPU/SIMD and Full Execution Context + Rule 22 Mandatory Screenshots — **ACCEPTED** by M (authoritative mainline `main` @ `3cbdaf4ad11411cdaaf1aefd3722a1ea6a70fe19`, PR [#10](https://github.com/zeromike12/ArenaAIOS/pull/10) merged)
Accepted mainline SHA: `3cbdaf4ad11411cdaaf1aefd3722a1ea6a70fe19`
Active branch: `arena/p06-capabilities-ipc` (based on accepted `main` `3cbdaf4ad11411cdaaf1aefd3722a1ea6a70fe19`)
Tested P06 source SHA (`cargo xtask accept --mode full`, `dirty: false`): `e5ac7b80752227a1925b55d61b39dcd351167cf2`
Proposed next phase: P07 — Native Executable Lifecycle & Init Service (only after P06 C review and M acceptance)

## Summary of P06 implementation (branch `arena/p06-capabilities-ipc`, tested source `e5ac7b8`)

1. **Architecture Specification & Syscall ABI v2 (`docs/decisions/ADR-0013-native-object-model-and-capabilities.md`, `arena-abi/src/syscall.rs`):**
   - Authored `ADR-0013` defining ArenaOS's non-Unix, capability-addressed native object model: typed kernel objects (`Vmo`, `Channel`, `Event`, `WaitSet`, `Job`, `Process`), generation-tagged opaque 64-bit `Handle`s (`(gen << 32) | (slot + 1)`), monotonic `Rights` attenuation, `Job`/`WorkspaceId` resource quotas & deterministic subtree termination, bounded message + atomic capability-move `Channel` IPC, `WaitSet` timed/multiplexed blocking, and global W^X across shared `Vmo` mappings.
   - Expanded `#![forbid(unsafe_code)]` `arena-abi/src/syscall.rs` to `SYSCALL_ABI_VERSION = 2` (backwards-compatible with P04 syscalls `0..=5`) adding Native syscalls `6..=23` (`SYS_HANDLE_CLOSE`, `SYS_HANDLE_DUPLICATE`, `SYS_VMO_{CREATE,READ,WRITE,MAP,UNMAP}`, `SYS_CHANNEL_{CREATE,SEND,RECV}`, `SYS_EVENT_{CREATE,SIGNAL}`, `SYS_WAITSET_{CREATE,ADD,REMOVE,WAIT}`, `SYS_JOB_KILL`, `SYS_OBJECT_INFO`), explicit error codes (`ERR_ENOENT/EBADF/ENOMEM/EACCES/EEXIST/EMFILE/EPIPE/ETIMEDOUT/ECANCELED`), `RIGHT_*`, `PROT_*`, `SIG_*`, `ObjectKind`, and pinned `#[repr(C)]` `ChannelRecvArgs` (48B), `WaitEventRecord` (24B), and `ObjectInfo` (24B).

2. **Shared-Memory `Vmo` Paging with Cross-Process Global W^X (`arena-kernel/src/{phys,paging,mm}.rs`):**
   - Extended the 1-byte `FrameMapState` in `phys.rs` with `SharedRw(1..=126)` (`0x80..=0xFD`, `MAX_PROTECTED_ALIASES = 126`, `MAX_SHARED_RW_ALIASES = 126`), keeping per-frame metadata footprint unchanged.
   - Added `PageTableRoot::map_shared_page` and `SharedRw` unmap transitions in `paging.rs`: permits any order-independent combination of cross-process `USER_RW` and `USER_RO` mappings (all `NX = 1`) as well as multi-process `USER_RX`/`USER_RO` code sharing (`Protected(n)` with HHDM demoted `RO + NX`), while rejecting any simultaneous writable + executable alias across all address spaces (`MapError::AliasWxConflict`).
   - Added production runtime helpers in `mm.rs`: `alloc_frame_runtime`, `free_frame_runtime` (zeroes before release), `map_user_shared_page`, `unmap_user_page` (detaches PTE without freeing backing frame), `read_frame_bytes`, and `write_frame_bytes` (rejects writes to `Protected(_)` executable frames).

3. **Pure Capability & IPC Core + Kernel Object Runtime + Timed Blocking (`arena-kernel/src/{cap_model,objects,sched_core,sched,syscall}.rs`):**
   - Implemented `#![forbid(unsafe_code)]` `arena-kernel/src/cap_model.rs` (`ObjectRef`, `HandleEntry`, `HandleTable` with ABA-safe generation counters and atomic `take_for_transfer`/`insert_batch`, `validate_vmo_map_perms`, `ChannelQueue`, `WaitSetCore`, `JobQuota`, `JobUsage`, plus 6 host unit tests).
   - Extended `sched_core.rs` and `sched.rs` with `deadline: Option<u64>` on `ThreadState::Blocked`, `process_id: u64` per TCB, `prepare_block_with_deadline` / `block_on_with_deadline`, timer-driven expiration in `on_timer_tick`, `kill_thread` (removing blocked/sleeping/ready threads cleanly), `wake_all_runtime`, and immediate `objects::on_process_thread_exit(process_id)` inside `exit_current_with_status` so exiting/faulting processes release handles and deliver `SIG_PEER_CLOSED` immediately.
   - Implemented `#![forbid(unsafe_code)]` `arena-kernel/src/objects.rs` (`ObjectRegistry` under `IrqLock` with `forbid_in_irq = true`, strict acyclic `OBJECTS -> MM` / `OBJECTS -> SCHED` lock order, per-process scoped `WaitSetSlot::owner_process` cancellation, lost-wakeup-free `OBJECT_WAIT_EPOCH` blocking in `sys_waitset_wait`, iterative refcount teardown, zero-leak heap reclamation, and all 18 Ring 3 syscalls `6..=23`). Wired Native syscalls `6..=23` in `syscall.rs` while keeping `ProcessPersonality::Linux` and `WindowsNt` failing closed with `ERR_ENOSYS`.

4. **Full Verification & Rule 22 Visual Evidence (`arena-abi/src/marker.rs`, `test_probes.rs`, `guest.rs`, `xtask`):**
   - `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and **178/178** host tests PASS (`arena-abi`: 50, `arena-boot`: 6, `arena-kernel` lib: 74 + `heap_aliasing`: 1, `xtask`: 47).
   - Expanded guest qualification suite from 47 to **53/53** guest assertions PASS across both 256 MiB (`q`, 3386 ms) and 512 MiB (`q512`, 3390 ms), verifying both `objects::stats().all_zero()` (`obj_clean=1`) and `LeakSnapshot::verify_zero_leak()` (`zero_leak=1`) on every test:
     1. `cap-handle-rights-and-stale`: `SYS_VMO_CREATE`, `SYS_OBJECT_INFO` (`workspace_id=7`, `size=4096`), monotonic attenuation, rights escalation rejection (`ERR_EACCES`), `SYS_HANDLE_CLOSE`, stale/forged handle rejection (`ERR_EBADF`), slot-reuse non-aliasing, and wrong-kind rejection (`ERR_EINVAL`).
     2. `cap-vmo-shared-map-and-wx`: zero-copy cross-process `USER_RW` + `USER_RO` + `USER_RW` shared memory across two isolated `CR3`s, capability-denied `PROT_WRITE` (`ERR_EACCES`), cross-process global W^X rejection (`ERR_EACCES`), live Ring 3 execution of a `PROT_READ|PROT_EXEC` VMO (`rx_call=0x1337`), and `SYS_VMO_WRITE` / `USER_RW` alias rejection while mapped `RX`.
     3. `cap-channel-ipc-and-peer-exit`: move-semantics handle transfer (sender's handle immediately `ERR_EBADF`), self-send rejection (`ERR_EINVAL`), bounded 16-message queue saturation (`ERR_EAGAIN`), unread-handle reclamation on closed channel, and automatic `SIG_PEER_CLOSED` / `ERR_EPIPE` on peer exit.
     4. `cap-waitset-multiplex-and-timeout`: deterministic 25 ms timed `ERR_ETIMEDOUT` (`to_ns=40000604 >= 25ms`), `WAIT_INFINITE` multiplexed wakeups across `Event` (`key=202`) and `Channel` (`key=101`), `SYS_WAITSET_REMOVE`, and automatic `SIG_PEER_CLOSED` wakeup on peer exit.
     5. `cap-job-workspace-quota-and-kill`: `workspace_id=42` hard VMO page quota (`max_vmo_pages=2`, 3rd page `ERR_ENOMEM`), unauthorized `SYS_JOB_KILL` denied (`ERR_EACCES`), Ring 3 supervisor in sibling `workspace_id=99` calling `SYS_JOB_KILL` to deterministically terminate running + blocked workers and reclaim 100% of frames/handles/VMOs/channels/waitsets while sibling exits `0`.
     6. `cap-syscall-adversarial-and-personality`: 39/39 adversarial bad-pointer (`NULL`, higher-half, unmapped, non-canonical, guard-straddling) and invalid-argument checks (`fail_mask=0`, `RFLAGS.AC == 0`, intact `IA32_GS_BASE`), plus `Linux` and `WindowsNt` personalities returning `ERR_ENOSYS` on all P06 syscalls.
   - Clean `cargo xtask accept --mode full` on `e5ac7b80752227a1925b55d61b39dcd351167cf2` (`dirty: false`): **13/13** boot cases PASS/EXPECTED (`129254 ms`, 0 budget violations), **26/26** Rule 22 screenshots captured (13 QMP display + 13 terminal) and visually inspected, **723/723** manifest entries verified by `./out/phase/verify.sh` and `cargo xtask verify out/phase`, `cargo xtask selftest` PASS, and complete `arenaos.img` purity (`xtask::purity` with 42 forbidden strings).

## Open decisions

- License selection for original ArenaOS kernel/native code (pending M).
- Physical hardware reference platform selection for P32–P36.
- KVM and physical-hardware qualification cadence for later phases (current P06 evidence is TCG-only).
- Access/merge policy for `main` (M retains merge authority; C retains independent review authority; PR opened from `arena/p06-capabilities-ipc`, not self-merged).
