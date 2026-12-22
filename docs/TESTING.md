# Test engineering standard

## Objective

Fast enough to run constantly, rigorous enough to trust. Design for finite agent sessions, no manual GUI dependency, no giant repeated full boots, no fake passing results. P00 establishes real tests and timing; P08 is a targeted optimization/requalification checkpoint; every phase preserves feedback budgets.

## Canonical commands (contract for P00)

One runner, ideally `cargo xtask` or a single documented equivalent approved by C: `doctor`, `build`, `run`, `test --lane quick`, `test --lane guest`, `test --lane phase`, `test --lane release`. P00 must implement doctor/build/run/quick/guest/phase with real scoped tests; release may explicitly return unsupported until defined (never green placeholder). Commands accept a documented backend and case filter when applicable. Setup installs pinned artifacts explicitly; normal runs require no internet. Provide a single CI entrypoint using same runner.

| Lane | Proposed warm target | Hard initial budget | Contents |
|---|---:|---:|---|
| Quick | 5–20 s | 60 s | Format/lint as feasible, host unit tests, targeted compile, affected contracts. |
| Guest smoke | 10–30 s | 90 s | One minimal boot, real guest assertions, clean guest exit; timeout on hangs. |
| Phase acceptance | 1–3 min | 5 min per shard | Focused guest + host suite, earlier critical regressions, negative cases. |
| Full qualification | 5–15 min on provisioned runner | 20 min per shard | All mandatory cases, relevant backend/device matrices; separate stress/fuzz/hardware campaigns. |

These are engineering targets, not measured results or promises; cold setup/build timings separate. A slow environment must report actual latency and explicit budget violations; do not silently exclude cases or treat timeout as pass. A larger campaign can use independently timed shards; report aggregate wall time as well as per shard. Stress/fuzz campaigns have their own declared budgets and are not run after each edit. Acceptance gates still require relevant qualification evidence. If a host cannot meet the target, report and propose a faster runner or specific fix.

## Approved engineering environment (P00-E)

An agent does not require a locally installed compiler or emulator if it has access to an approved remote environment capable of producing genuine build and guest execution evidence. Environment diagnosis must be bounded: use the established infrastructure (`tools/bootstrap.sh`, `tools/doctor.sh`, `.github/workflows/qualification.yml`; see `docs/BUILD-ENVIRONMENT.md`) rather than repeatedly searching for alternative toolchain sources. The qualification workflow provisions pinned Rust (`rust-toolchain.toml`), the `x86_64-unknown-none` and `x86_64-unknown-uefi` targets, QEMU/OVMF (TCG explicitly selected) and disk-image utilities on Ubuntu 24.04, and runs the same repository commands a local agent would run. All original testing integrity and acceptance requirements remain in effect for remote evidence: raw logs, receipts, artifact hashes, negative cases, timeouts and measured timings are mandatory exactly as for local runs, and a written workflow without an executed run is not evidence. Fixtures under `infra/` are CI fixtures, not the kernel.

## Strategy

- Host tests for pure algorithms (allocator metadata, ELF parser, protocol codec, scheduler model, bounds/rights logic). Use same production logic via small modules, not substitute implementations. Property/fuzz tests for parsers/metadata. Hardware/privilege facts require guest or physical tests.
- Guest tests boot a real compiled kernel. Test multiple independent cases in one boot with known cleanup; separate boot for destructive or reboot cases. Use test IDs, begin/end, assertions, final count, failure exit; one parser enforces expected cases and no unexpected missing/duplicate results. Serial logs captured from actual guest. Separate diagnostic and normal image identities; test instrumentation must exercise production paths. Test shipping image smoke as well.
- QEMU QMP for deterministic input and screenshots, serial for state/evidence, explicit guest exit channel (e.g. isa-debug-exit test config). Validate QEMU exit code, guest assertion count and manifest, not only a magic string. Capture guest/host versions and firmware hash. No fixed sleeps where readiness events are possible. Outer watchdog kills hung VM including child processes; report timeout and preserve logs.
- Use content-addressed build cache, incremental compilation, copy-on-write disposable disk images, static fixture assets, fixed seeds, minimal VM memory/config and independent build/test steps. No stale image reuse: check exact kernel/ESP/rootfs digests before each launch; record in evidence. If using snapshots, prove correct image, state and invalidation; never snapshot across changed code. Parallel independent test shards on the same accepted candidate where safe, not different feature branches.
- Use QEMU TCG as portable fallback. KVM if /dev/kvm works; WHPX/HVF or other backend only when configured and verified. No silent accelerator fallback. Probe support and report actual backend. If semantics differ or unsupported (e.g. specific CPU exception behavior), classify as environment gap; obtain required hardware-backed evidence rather than accepting reduced tests. No claims that host or VM performance proves bare-metal advantage.
- Every phase includes positive and negative gates; focus on public behavior, failure paths, real device/IPC use and isolation. Keep regression coverage tied to contracts. Use pinned Linux oracle for compatible syscall tests, fixture source and binary checksums. Screenshots alone not proof: assert observed input delivery and pixel/scene change, plus semantic state where possible.

## Mandatory visual & terminal screenshots (Rule 22)

Every QEMU guest run (`cargo xtask run`, `test --lane guest`, `test --lane phase`, `accept`) MUST capture and preserve visual evidence under `<out>/screenshots/`:

- **`screenshots/<case>-qemu-display.png`**: Captured directly from live QEMU over QMP (`-qmp unix:<tmp>,server=on,wait=off`, `screendump` converted to PNG). Mandatory (gate-failing if missing) for `run`, `n`, `q`, and `q512`, and best-effort for fast-exiting negative cases (`h`, `p`, `x0`..`x2`, `f0`..`f4`).
- **`screenshots/<case>-terminal.png`**: Crisp rendered terminal screenshot of the raw captured COM1 serial output with case metadata and verdict banner. Mandatory for every boot case.
- Both screenshot paths and SHA-256 digests (`display_screenshot_path`, `display_screenshot_sha256`, `terminal_screenshot_path`, `terminal_screenshot_sha256`) are recorded in per-case receipts and `summary.json`, and hashed into `artifact-hashes.sha256`.
- Screenshots supplement—never replace—structured serial/exit assertions. Agents MUST visually inspect and analyze the captured PNGs and present them to M with every run report.

## Required receipt schema (JSON or equivalent structured artifact)

`schema_version`, `phase`, `commit_sha`, `dirty`, `build_profile`, `toolchain`, `runner_version`, `host_os`, `host_cpu`, `qemu_version`, `backend_requested`, `backend_actual`, `machine_cpu_devices`, `firmware_sha256`, `artifact_hashes`, `commands`, `start_utc`, `duration_ms`, `cases[{id,status,duration_ms,log_path,display_screenshot_path,display_screenshot_sha256,terminal_screenshot_path,terminal_screenshot_sha256}]`, `overall`, `log_paths`, `budget_violations`, `environment_gaps`. Preserve raw logs and screenshots and store relative paths; secrets redacted explicitly, never tamper with results. Status allowed PASS/FAIL/TIMEOUT/BLOCKED/NOT_RUN; only required PASS counts. Record candidate SHA before build; final tested source must match it; metadata-only reporting commits may follow with clear diff and link to tested SHA, then review final tree.

## Acceptance and performance

C reruns targeted verification in an independent environment when available; otherwise reports what was only inspected, and M arranges required external runs. Required physical/backend-specific evidence must actually exist. For Linux performance compare equivalent functionality, CPU/memory, backend, kernel/compiler versions and conditions; measure sample distribution, cold/warm, I/O configuration, errors and security policies. Report reproducible workloads, not only fastest run. Establish baseline early and report regressions; choose thresholds with M before optimizing.

