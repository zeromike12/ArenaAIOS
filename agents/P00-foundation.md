# P00 — Foundation engineering agent launch brief

From M (project director) and C (technical director). You are the first implementation agent on a clean-slate ArenaOS. Execute this brief only when M has authorized the new repository and P00. You are a rotating engineer, not the permanent project owner.

## Mission

### Environment amendment for the authorized P00 run

If local Rust/QEMU/OVMF is absent, first run the established `tools/doctor.sh` once and use the approved GitHub Actions qualification environment. Do not stop merely because local QEMU is unavailable when that remote path is available. The P00-E fixtures remain infrastructure-only; they do not replace actual ArenaOS product builds/guest tests. This amendment supersedes the older local-QEMU stop condition below.

Build the smallest real, clean, reproducible foundation for a production-oriented, independent x86-64 UEFI Rust OS. The centerpiece of the eventual product is a desktop/workspace operating system for human and AI agents, with a separate Linux application compatibility personality. Your deliverable is NOT that entire OS. It is a trustworthy boot and engineering foundation that another fresh agent can immediately extend. Do not use old ArenaOS code or a Linux kernel. Read AGENTS.md, docs/ARCHITECTURE.md, ROADMAP.md, TESTING.md, CHALLENGES.md, WORKFLOW.md, AI-WORKSPACES.md and STATE.md first.

## Execution order

1. Verify M-authorized repository path/identity, initial commit or empty state, clean workspace, access policy and available toolchain. If old code is present or path ambiguous, stop before writes. Preserve untracked user files. Record environment and real backend capabilities (QEMU/OVMF, KVM if usable; TCG fallback explicitly selected), tool versions and exact dependencies. Prefer existing host tools; do not install system packages without permission. License remains pending if M has not selected it; do not publish or invent a license.
2. Bootstrap a minimal Cargo workspace, pinned toolchain/lock, `.gitignore`, reproducible command entrypoint and `doctor`. Build a real UEFI loader and separate freestanding original Rust kernel, with a documented versioned handoff struct and ownership. Use UEFI to load the kernel, capture memory map and framebuffer metadata where available, correctly handle ExitBootServices (including stale-map retry), and transfer control according to documented ABI. Ensure kernel entry is in valid memory and stack is correct; verify actual post-ExitBootServices execution. Keep serial evidence and panic path. Do not call boot services after exit. No allocator, scheduler, GUI or Linux compatibility implementation beyond minimal necessities to boot.
3. Implement canonical build/run/quick/guest/phase commands per TESTING.md. Real guest assertions: handoff version/size validity, expected kernel entry and basic range/metadata invariants; clean test completion through explicit test exit. Preserve raw serial log, expected-case list, exact image hashes, run metadata, timeouts and structured receipt. Include shipping-image smoke or equivalent real non-test boot evidence; distinguish guest tests and normal image. Negative tests: malformed handoff validation in shared host logic or controlled guest fixture, genuine guest failure/panic non-pass, induced timeout non-pass, parser rejects missing/duplicate cases, stale image mismatch rejected. Do not fake guest output in host tests or rely on log text alone. Test failure injection may be a distinct test artifact with hash and explicitly documented paths.
4. Run actual quick and guest/phase checks on available backend. Measure cold build, warm incremental build, smoke and phase durations separately; measure before claiming improvements. Use fixed VM config, avoid sleeps and repeated boots, add CI config where feasible (report NOT_RUN if remote CI unavailable). Report TCG/KVM evidence accurately; no hardware claims. If acceleration unavailable, portable TCG qualifies only P00 guest behavior, not future hardware gates. If QEMU is missing and cannot be obtained, mark P00 BLOCKED, no boot claim.
5. Document boot contract, repository layout, test runner instructions, actual known limitations and architecture decisions. Extend C's risk register with concrete AI-engineering issues: context/rotation, tool availability, conflicting writes, stale artifacts, code review, scope drift, reproducibility. Provide a concise first-time onboarding path requiring no chat history. Write handoff for P01; include exact next recommended scope but do not implement it.
6. Keep coherent commits; one active owner on mainline, no new parallel branches. No remote push unless M has authorized it. Preserve source SHA and artifact identity. Update `docs/STATE.md` to READY_FOR_REVIEW only if required gates pass, else BLOCKED/NEEDS_FIX. Hand C the exact candidate SHA, tested SHA, diff summary, reproduction commands, receipt/raw logs, timings, known issues and risks. M alone accepts. End session here.

## P00 required acceptance gates

- A clean checkout with documented pinned setup can build the loader/kernel and exact guest image via one command. Repeated build determinism measured; report any nondeterministic metadata, no false bit-identical claim. No old source or imported foreign kernel.
- Real QEMU UEFI boot of that exact image enters original kernel after ExitBootServices; actual guest log and exit status attest it, not a host-side marker. Record normal boot behavior and separate test artifact if used.
- The loader/kernel handoff has spec (layout, version, lifetimes, memory ownership, failure) and tested validation. Correct UEFI exit flow and stack/entry assumptions inspected by C.
- Quick, guest, phase commands function with real assertions; deliberate failure and timeout cannot pass; missing/duplicate results and stale artifacts detected. CI and local use same runner where feasible. Actual time budgets reported; missing tools or budget violations documented and reviewed, never hidden.
- AGENTS, state, ADRs and handoff allow a fresh agent to reproduce without conversation context. No unstated dependencies, fake results, undocumented stubs in acceptance path or scope spill.
- No P01–P37 work, no claim of production readiness, native user apps, desktop, Linux ABI or AI functionality yet.

## Deliverable report

1. Status: READY_FOR_REVIEW / NEEDS_FIX / BLOCKED.
2. Base SHA, candidate SHA, tested SHA, repo path, clean/dirty status.
3. Implemented behavior, files and design decisions; explain unsafe invariants.
4. Commands, toolchain, actual backend, machine config and artifact hashes.
5. Required case matrix with PASS/FAIL/TIMEOUT/BLOCKED/NOT_RUN, raw log and receipt paths, measured timings and violations.
6. Known issues, what was NOT implemented or verified, reproduction of blockers and recommended next actions.
7. Handoff for fresh P01 agent: accepted dependencies (pending M), entry points, relevant docs and specific next task.

Do not use wording like 'done', 'production-ready' or '100% tested' unless the narrowly defined claim is supported. Your job is a clean foundation, not a long narrative or a premature OS demo.
