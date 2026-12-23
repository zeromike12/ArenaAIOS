# P07 Handoff — Native Executable Lifecycle & Ring 3 Init Service

**Status:** Pending C independent review and M acceptance of P06 (`arena/p06-capabilities-ipc`, tested source `e5ac7b80752227a1925b55d61b39dcd351167cf2`).
**Do NOT begin P07 implementation until M merges P06 to `main` and explicitly authorizes P07.**

---

## 1. Verified P06 Baseline Ready for P07

Upon acceptance and merge of P06 to `main`, the following production kernel primitives are live, tested across 178 host tests and 53/53 Ring 3 + kernel guest assertions, and zero-leak verified:

* **Syscall ABI v2 (`arena-abi/src/syscall.rs`, `ADR-0013`):**
  - Native syscalls `0..=23` wired in `arena-kernel/src/syscall.rs` (`ProcessPersonality::Native`), with `Linux` and `WindowsNt` failing closed (`ERR_ENOSYS`).
  - Stable `#[repr(C)]` IPC structs: `ChannelRecvArgs` (48B), `WaitEventRecord` (24B), `ObjectInfo` (24B).
* **Kernel Object Registry (`arena-kernel/src/objects.rs` + `cap_model.rs`, `#![forbid(unsafe_code)]`):**
  - `objects::create_job(JobQuota)` / `objects::kill_job` / `objects::release_job`
  - `objects::create_process(job_ref, personality)` / `objects::register_process_thread` / `objects::destroy_process`
  - `objects::grant_handle_to_process(pid, obj, rights)` / `objects::create_channel_between(proc_a, proc_b)` / `objects::create_event()`
  - Automatic handle teardown, `SIG_PEER_CLOSED` delivery, and VMO unmapping in `sched::exit_current_with_status` via `objects::on_process_thread_exit`.
* **Shared-Memory `Vmo` Paging with Global W^X (`phys.rs`, `paging.rs`, `mm.rs`):**
  - `FrameMapState::SharedRw(1..=126)` + `Protected(1..=126)` + `mm::map_user_shared_page` / `mm::unmap_user_page` / `mm::read_frame_bytes` / `mm::write_frame_bytes`.
  - Ready for P07 ELF segment loading (`PT_LOAD` `PF_X` -> `USER_RX`, `PF_W` -> `USER_RW`, `PF_R` -> `USER_RO`, zero W+X) directly into per-process `AddressSpace`s or VMO-backed segments.
* **Eager FPU/SIMD (`x87 + SSE2`) + Preemptive Scheduler + Timed `WaitSet`:**
  - Clean `FXSAVE64`/`FXRSTOR64` per Ring 3 thread, `FS_BASE`/`GS_BASE` switching, timed `WaitSet` blocking (`block_on_with_deadline`), and Rule 22 mandatory QMP display + terminal screenshot verification.

---

## 2. Authorized Scope for P07 (Native Executable Lifecycle & Ring 3 Init)

1. **ADR-0014 (`docs/decisions/ADR-0014-native-elf-loader-and-init.md`):**
   - Pin the native ArenaOS Ring 3 ELF64 executable format (static or PIE `ET_EXEC`/`ET_DYN` `EM_X86_64` `PT_LOAD` segments, strict W^X rejection of `PF_W | PF_X`, canonical lower-half bounds `[USER_VA_MIN, USER_VA_MAX)`, BSS zeroing, entry point validation).
   - Pin the Ring 3 startup ABI (initial stack frame / bootstrap register contract carrying initial capability handles: `self_job`, `bootstrap_channel`, optional `initramfs_vmo` or service handles).
   - Pin the initial read-only boot bundle / `initramfs` format (simple, zero-dependency, `#![forbid(unsafe_code)]`, SHA-256 or CRC/bounds-checked archive embedded or passed via Boot ABI / ESP).

2. **Pure ELF64 User Loader & Initramfs Parser (`arena-abi` / `arena-kernel`, `#![forbid(unsafe_code)]`):**
   - Pure host-tested ELF64 header/phdr validator (rejecting bad magic, wrong class/endian/machine, overlapping `PT_LOAD` segments, W+X segments, higher-half/null-page VAs, `filesz > memsz`, truncated files, non-executable entry point).
   - Kernel loader wiring `Vmo` / `AddressSpace` pages + guarded user stack (`USER_RW` with unmapped guard page below stack) + initial bootstrap handle grants.

3. **Native User-Space Crate (`arena-user-init` / `arena-rt`) & Process Lifecycle Syscalls:**
   - First real `no_std` Rust Ring 3 native executables compiled as standalone x86-64 ELF64 binaries (`arena-init` + at least one child worker service, e.g., `arena-echo` or `arena-probe`), zero third-party deps.
   - Add Ring 3 process-lifecycle syscalls (`SYSCALL_ABI_VERSION = 3` or compatible extension): e.g., `SYS_PROCESS_SPAWN` (from a `Vmo` containing an ELF64 image + initial channel handle + target `Job`), `SYS_JOB_CREATE` (child job with attenuated quota & `WorkspaceId`), `SYS_PROCESS_WAIT` / `SIG_TERMINATED` on `Process` handles, and `SYS_TLS_SET` (`FS_BASE` update for Rust/C TLS).
   - Production `normal_boot` (`arenaos.img`) boots cleanly into Ring 3 `init`, proves live Ring 3 `init` <-> child IPC over native `Channel` + `Vmo`, and maintains healthy resident operation (`ARENAOS-KERNEL-IDLE` + `HEARTBEAT` or native init heartbeat) while keeping `arenaos.img` 100% pure of test harnesses.

4. **P07 Qualification Tests & Gates:**
   - Host unit tests for ELF64 parser/validator (positive + malformed/W+X/overlap/higher-half/truncation negative cases) and initramfs parser.
   - Guest Ring 3 qualification tests proving: real ELF64 Ring 3 execution (`.text` RX, `.rodata` RO, `.data` RW, `.bss` zeroed, user stack guard `#PF` containment), malformed ELF rejection without leaking frames/objects, `init` spawning a child Ring 3 ELF process with attenuated handles and `WorkspaceId`, round-trip `Channel` + shared `Vmo` IPC between real Rust ELF processes, `Process` `SIG_TERMINATED` notification on child exit/fault, and strict `obj_clean=1` / `zero_leak=1` verification.
   - Clean `cargo xtask accept --mode full`, `./out/phase/verify.sh`, `cargo xtask verify out/phase`, `cargo xtask selftest`, and Rule 22 visual inspection of all QMP display + terminal screenshots.

---

## 3. Guardrails & Reminders for Next Session

* Follow `AGENTS.md` Rules 1–22 (especially `#![forbid(unsafe_code)]` for parsers/ABI/object logic, zero third-party runtime deps, Ring 0 soft-float purity, `arenaos.img` test-marker purity, and **Rule 22** mandatory visual inspection & display of captured PNGs).
* Keep `xtask::build::check_kernel_disassembly` green (only the 3 audited `arena_fpu_*` functions may contain FPU instructions in Ring 0).
* Never self-merge to `main`; open a PR for CI + C review + M acceptance.
