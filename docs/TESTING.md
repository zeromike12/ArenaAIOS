# Test engineering standard

## Objective

Fast enough to run constantly, rigorous enough to trust. Design for finite agent sessions, no manual GUI dependency, no giant repeated full boots, no fake passing results. P00 establishes real tests and timing; P08 is a targeted optimization/requalification checkpoint; every phase preserves feedback budgets.

## Canonical commands (contract for P00)

The canonical runner is `cargo run --locked --release -p xtask -- <command>`: `doctor`, `build`, `run`, `quick`, `guest`, and `accept` (phase acceptance). Release packaging remains undefined and is not a green placeholder. Product guest claims use QEMU/OVMF with explicit TCG; the infrastructure fixtures are run separately by the established CI scripts. Setup installs pinned artifacts explicitly; normal runs require no internet.

| Lane | Proposed warm target | Hard initial budget | Contents |
|---|---:|---:|---|
| Quick | 5–20 s | 60 s | Format/lint as feasible, host unit tests, targeted compile, affected contracts. |
| Guest smoke | 10–30 s | 90 s | One minimal boot, real guest assertions, clean guest exit; timeout on hangs. |
| Phase acceptance | 1–3 min | 5 min per shard | Focused guest + host suite, earlier critical regressions, negative cases. |
| Full qualification | 5–15 min on provisioned runner | 20 min per shard | All mandatory cases, relevant backend/device matrices; separate stress/fuzz/hardware campaigns. |

These are engineering targets, not measured results or promises; cold setup/build timings separate. A slow environment must report actual latency and explicit budget violations; do not silently exclude cases or treat timeout as pass. A larger campaign can use independently timed shards; report aggregate wall time as well as per shard. Stress/fuzz campaigns have their own declared budgets and are not run after each edit. Acceptance gates still require relevant qualification evidence. If a host cannot meet the target, report and propose a faster runner or specific fix.

## Approved engineering environment (P00-E)

An agent does not require a locally installed compiler or emulator if it has access to an approved remote environment capable of producing genuine build and guest execution evidence. Environment diagnosis must be bounded: use the established infrastructure (`tools/bootstrap.sh`, `tools/doctor.sh`, `.github/workflows/qualification.yml`; see `docs/BUILD-ENVIRONMENT.md`) rather than repeatedly searching for alternative toolchain sources. The qualification workflow provisions pinned Rust (`rust-toolchain.toml`), the `x86_64-unknown-none` and `x86_64-unknown-uefi` targets, QEMU/OVMF (TCG explicitly selected) and disk-image utilities on Ubuntu 24.04, and runs the same repository commands a local agent would run. All original testing integrity and acceptance requirements remain in effect for remote evidence: raw logs, receipts, artifact hashes, negative cases, timeouts and measured timings are mandatory exactly as for local runs, and a written workflow without an executed run is not evidence. Fixtures under `infra/` are CI fixtures, not the kernel.

## P00 product matrix and evidence

`cargo run --locked --release -p xtask -- quick` runs host-only shared-ABI and fail-closed evidence regressions plus a genuine success boot. `guest` and `accept` run the full product matrix: success with deliberate stale `ExitBootServices` key/retry, intentional kernel failure, deliberate panic, guest-started timeout, malformed versioned handoff rejection, and normal product image READY smoke. Normal, test and malformed images are distinct identities. The kernel checks map descriptor invariants and framebuffer metadata; marker-only host tests are never guest evidence. Each QEMU receipt contains tested commit, actual/requested TCG backend, fixed machine, QEMU/OVMF identity, loader/kernel/image/serial hashes, exit result, timeout budget, command and raw serial/debug/QEMU logs.

The product verdict parser rejects contradictory or duplicate markers, wrong exits, missing/extra case receipts, stale commit/image/component/log identity, wrong image labels and incomplete artifacts. `tools/product-summary.py --self-test` is explicitly host-synthetic and tests rejection of missing, duplicate, wrong-result, stale-image and incorrect-image inputs. The product archive has its own SHA-256 manifest and `verify-product.sh`; the P00-E outer summary and artifact verifier require this independent product gate. A successful P00-E fixture run alone is not acceptance. CI runs product quick on branch pushes and the full product matrix alongside (not instead of) P00-E qualification.

## Strategy

- Host tests for pure algorithms (allocator metadata, ELF parser, protocol codec, scheduler model, bounds/rights logic). Use same production logic via small modules, not substitute implementations. Property/fuzz tests for parsers/metadata. Hardware/privilege facts require guest or physical tests.
- Guest tests boot a real compiled kernel. Test multiple independent cases in one boot with known cleanup; separate boot for destructive or reboot cases. Use test IDs, begin/end, assertions, final count, failure exit; one parser enforces expected cases and no unexpected missing/duplicate results. Serial logs captured from actual guest. Separate diagnostic and normal image identities; test instrumentation must exercise production paths. Test shipping image smoke as well.
- QEMU QMP for deterministic input and screenshots, serial for state/evidence, explicit guest exit channel (e.g. isa-debug-exit test config). Validate QEMU exit code, guest assertion count and manifest, not only a magic string. Capture guest/host versions and firmware hash. No fixed sleeps where readiness events are possible. Outer watchdog kills hung VM including child processes; report timeout and preserve logs.
- Use content-addressed build cache, incremental compilation, copy-on-write disposable disk images, static fixture assets, fixed seeds, minimal VM memory/config and independent build/test steps. No stale image reuse: check exact kernel/ESP/rootfs digests before each launch; record in evidence. If using snapshots, prove correct image, state and invalidation; never snapshot across changed code. Parallel independent test shards on the same accepted candidate where safe, not different feature branches.
- Use QEMU TCG as portable fallback. KVM if /dev/kvm works; WHPX/HVF or other backend only when configured and verified. No silent accelerator fallback. Probe support and report actual backend. If semantics differ or unsupported (e.g. specific CPU exception behavior), classify as environment gap; obtain required hardware-backed evidence rather than accepting reduced tests. No claims that host or VM performance proves bare-metal advantage.
- Every phase includes positive and negative gates; focus on public behavior, failure paths, real device/IPC use and isolation. Keep regression coverage tied to contracts. Use pinned Linux oracle for compatible syscall tests, fixture source and binary checksums. Screenshots alone not proof: assert observed input delivery and pixel/scene change, plus semantic state where possible.

## Required receipt schema (JSON or equivalent structured artifact)

`schema_version`, `phase`, `commit_sha`, `dirty`, `build_profile`, `toolchain`, `runner_version`, `host_os`, `host_cpu`, `qemu_version`, `backend_requested`, `backend_actual`, `machine_cpu_devices`, `firmware_sha256`, `artifact_hashes`, `commands`, `start_utc`, `duration_ms`, `cases[{id,status,duration_ms,log_path}]`, `overall`, `log_paths`, `budget_violations`, `environment_gaps`. Preserve raw logs and store relative paths; secrets redacted explicitly, never tamper with results. Status allowed PASS/FAIL/TIMEOUT/BLOCKED/NOT_RUN; only required PASS counts. Record candidate SHA before build; final tested source must match it; metadata-only reporting commits may follow with clear diff and link to tested SHA, then review final tree.

## Acceptance and performance

C reruns targeted verification in an independent environment when available; otherwise reports what was only inspected, and M arranges required external runs. Required physical/backend-specific evidence must actually exist. For Linux performance compare equivalent functionality, CPU/memory, backend, kernel/compiler versions and conditions; measure sample distribution, cold/warm, I/O configuration, errors and security policies. Report reproducible workloads, not only fastest run. Establish baseline early and report regressions; choose thresholds with M before optimizing.
