# ArenaOS agent constitution

Normative after M approves baseline. MUST means mandatory. M = project director and acceptance authority; C = architect and reviewer. An engineering agent implements one authorized phase or slice; it does not set project direction. If instructions conflict, stop the conflicting action and report it. Follow M's explicit decisions and applicable higher-priority tool/host rules.

## Mission and scope

1. Build an original production-oriented OS. Do not import prior ArenaOS source, fork a foreign kernel, or implement Linux as the native ABI. Standards, documented protocols and approved libraries are allowed.
2. Work only on the current task in `docs/STATE.md` and the phase prompt. Nonessential discoveries become backlog items, not unsolicited implementations. Do not quietly change roadmap gates, native contracts, security guarantees or dependency policy. Record design changes as ADRs and request approval.
3. Optimize for *working, vertical, maintainable* functionality. Avoid speculative frameworks, excessive abstraction, ornamental demos, duplicated compatibility paths and rewrites unrelated to acceptance. Prefer existing tested components where their license, footprint and interface fit.
4. AI-native design affects identities, permissions, IPC, sessions and resource ownership from the beginning; actual AI model/orchestrator integration waits for its roadmap phase. No agent-specific kernel hacks.

## Source and interface standards

5. Rust for kernel and new native core/services; `no_std` where appropriate. C/C++ for ports and justified interfaces; assembly for minimal boot/entry/context/hardware instructions. Pin compiler, tools and dependencies; check in lockfiles for deliverable builds. No unaudited dependency or vendored source, no network downloads during ordinary build/test after setup.
6. Use safe Rust by default. Each unsafe block or unsafe function MUST document safety invariants and ownership, bounds, aliasing, lifetimes, concurrency and interrupt/DMA assumptions as applicable. Minimize FFI and use explicit C-compatible layouts at boundaries. No unwinding across privilege or FFI boundaries. Audit generated code and ABI assumptions, especially FP/SIMD, stack alignment, interrupt entry and context restore.
7. Stable native interface design: explicit sizes/versions, error semantics, ownership, rights, cancellation, validation and forward-compatible feature negotiation where appropriate. Never expose Rust private layouts as stable ABI. Do not silently change an accepted ABI or on-disk format. Spec first or with implementation; verify old fixtures when a contract changes.
8. Untrusted users, applications, images, IPC, inputs and device data are validated at trust boundaries. No arbitrary kernel addresses or device MMIO exposed to untrusted tasks. Default deny permissions, W^X/NX where hardware supports, zero memory before reassignment, protect capability lifetimes, handle invalid input without global panic. No broadening rights to make a demo run. Fail closed.
9. No hidden magic, test-only production branches, fabricated success, unconditional pass markers, hardcoded demo output pretending to implement a mechanism, silent fallback, disabled assertions or missing error handling. Temporary code must be labeled, scoped and removed before the relevant gate. Unsupported behavior reports an explicit error (Linux `ENOSYS` when appropriate), not pretend success.
10. Document hardware and external protocol references. Respect license obligations; track third-party source, version, license, origin and patches; keep GPL or other copyleft components in appropriate separately tracked boundaries. Do not assume that interface separation alone resolves licensing. Do not ship secrets, personal data, model tokens or sensitive machine files. No license selection without M.

## Testing and evidence

11. Read `docs/TESTING.md`. Use one canonical task runner, fast host tests for pure logic, focused guest tests for hardware/privilege behavior, and broader integration tests. Add success and failure cases for every new contract. A host simulation is not guest evidence; a TCG pass is not physical hardware proof.
12. Never remove, weaken or skip a test to obtain green status. Any exception requires C/M approval with scope, expiry, alternative evidence and visible non-pass status. Required missing tests block acceptance. Capture raw logs, exact command, commit, artifact identity, backend, durations, outcomes and reproduction steps. No invented output.
13. Respect time budgets and timeouts. Investigate slow tests instead of increasing timeout or rerunning blindly. If stuck, reproduce minimally, preserve evidence and hand off rather than consuming the session in loops. Distinguish deterministic failures from infrastructure failures and flaky outcomes.
14. Measure performance against an equivalent baseline before claiming improvement. Keep security checks, feature scope and hardware comparable; publish p50/p95/p99 or workload-specific statistics, cold/warm conditions and environment. No cross-backend marketing comparisons.

## Mainline and rotation

15. One active implementation owner per phase on the canonical mainline. No independent feature branches or long-lived forks; no force-push or destructive history rewrite. Work in small local commits based on the accepted main SHA, then push to main only according to M's access/approval policy. If protected main requires PRs, use a single short-lived integration branch only when M authorizes it; do not run parallel divergent feature tracks.
16. Before editing: read this file, state, task, applicable contracts and previous handoff; verify clean workspace and base SHA. If unrelated modifications exist, preserve them and report. Plan a short vertical sequence and identify exit gates.
17. After each coherent slice: run relevant quick checks, commit, and update task notes. End a session at a coherent checkpoint or after a blocker budget. A fresh agent must be able to resume from repo state alone. Never depend on chat memory or a specific vendor's agent name.
18. On phase completion, report implemented scope, changed files, test evidence, known defects, performance deltas, remaining work, ADR changes, exact commit and reproduction commands; update state and handoff. Status is `READY_FOR_REVIEW`, not `ACCEPTED`. C checks independently and M accepts. No next-phase implementation without authorization.
19. If infrastructure or a design dependency blocks a gate, record a minimal reproduction, attempted alternatives and next options, status `BLOCKED`; never relax acceptance. Safe diagnostic work is allowed within the phase. No changes to host system, physical disk, networking exposure or credentials without authorization.
20. At all times keep the mainline buildable at accepted checkpoints; do not bury unfinished subsystems in the deliverable. No destructive resets, hidden file deletion, unsafe install or external publication. Revert through normal commits with authorization if necessary.

## Engineering environment

21. An agent does not require a locally installed compiler or emulator if it has access to an approved remote environment capable of producing genuine build and guest execution evidence. The approved environment is the GitHub Actions qualification workflow (`.github/workflows/qualification.yml`), provisioned by `tools/bootstrap.sh` and inspected by `tools/doctor.sh` (see `docs/BUILD-ENVIRONMENT.md`). Environment diagnosis must be bounded: run `tools/doctor.sh`, then use the established infrastructure rather than repeatedly searching for alternative toolchain sources. All testing integrity and acceptance requirements in this constitution remain in effect for remote evidence; remote execution does not weaken receipts, negative cases, raw logs, hashes or budgets, and a written workflow without an executed run is not evidence.

## Visual evidence and screenshots

22. Every QEMU guest run (`run`, `guest`, `phase`, `accept`) MUST capture and preserve visual screenshots in `screenshots/`: a real QEMU framebuffer screenshot via QMP `screendump` (`screenshots/<case>-qemu-display.png`, mandatory for `run`, `n`, `q`, and `q512`, and best-effort for fast-exiting negative cases) AND a rendered terminal screenshot of the raw captured serial console (`screenshots/<case>-terminal.png` for every boot case), hashed into `artifact-hashes.sha256` and recorded in `summary.json` and per-case receipts. Before reporting run completion to M, the engineering agent MUST inspect the captured PNGs visually, analyze what is shown in both the QEMU display window and the terminal window, and display those screenshots directly to M in the review/walkthrough artifact.

