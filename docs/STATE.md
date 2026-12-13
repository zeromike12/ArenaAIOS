# Project state — P00 Foundation

Date: 2026-12-13
Status: IN_PROGRESS — implementation candidate pushed; actual ArenaOS product qualification is not yet recorded as passing. Do not treat the green P00-E infrastructure runs as kernel evidence.
Accepted phase: P00-E infrastructure (integrated by PR #2; see accepted mainline SHA below)
Accepted source SHA: `0e164c78b92ffbca896ac021e8c54176e1d95a43`
Current authorized phase: P00 original UEFI loader + independent freestanding kernel
Candidate branch: `arena/98bcfb53-arenaaios` (authorized temporary candidate branch; no other branch is in use)
P00 base SHA: `0e164c78b92ffbca896ac021e8c54176e1d95a43`
P00 candidate SHA: pending final coherent commit
P00 tested SHA: none; product acceptance not yet run to completion
PR: pending qualification and source/doc synchronization

## Mainline and infrastructure verification

PR #2 (`zeromike12/ArenaAIOS#2`) is MERGED to `main` at `0e164c78b92ffbca896ac021e8c54176e1d95a43`. `origin/main` resolves to that exact SHA, and it is an ancestor of the current P00 candidate branch. This is the exact starting mainline; the branch was not based on the original documentation-only commit or another default branch. PR #2 brought in the accepted P00-E infrastructure (pinned Rust 1.100.1, bootstrap/doctor, QEMU/OVMF TCG fixture runner, CI workflows, artifact/receipt verification). Its historical fixture qualification is documented in `docs/BUILD-ENVIRONMENT.md`; it proves infrastructure only.

Local `tools/doctor.sh` was run once. This sandbox has no Rust/rustup, QEMU, OVMF, mtools, dosfstools or `file`, so it reports `MISSING`; no local setup was attempted. The authorized GitHub Actions environment is the intended route and uses Ubuntu 24.04, pinned Rust and explicit QEMU TCG. KVM and physical hardware are not required for this phase.

## P00 implementation checkpoint

The first coherent product implementation commit is `a5cf5552054a19f2d8ae96a32cbc033ddacea18f` (original UEFI loader, separate Rust ELF kernel, shared boot ABI, xtask, image construction, guest test runner, product evidence gate, and product steps added without removing P00-E fixture jobs). Subsequent code review corrections and documentation changes are in progress and must be committed before they can be qualified. The first quick workflow dispatch is run `49152606302` on `a5cf5552054a19f2d8ae96a32cbc033ddacea18f`; it had not reported a completed result at the time of this state edit. It is not qualification evidence.

Implementation layout and ABI: `docs/P00-FOUNDATION.md`; candidate architecture record: `docs/decisions/ADR-0002-p00-boot-contract.md`. P00 includes normal product boot, success (with forced stale map key retry), intentional failure, panic, guest-started timeout, malformed versioned handoff rejection, and separate host-synthetic evidence-verifier tests. The outer infra summary is modified to require and verify product evidence as well as P00-E fixtures.

## Required next actions

1. Finish and push the source/docs checkpoint on this same candidate branch.
2. Run the branch quick workflow; fix genuine build/guest defects without weakening gates.
3. Dispatch the full qualification workflow, then open one PR targeting `main`; let the PR workflow run on the final exact SHA.
4. Download/review the archived source binaries, images, receipts, raw logs and both manifests where the channel permits. A summary/annotation alone does not replace C's independent source and evidence review.
5. Update this state with final branch SHA, actual tested SHA, workflow/PR references, matrix results, archive location, exact timings, known defects and status. Use `READY_FOR_REVIEW` only if every required gate passed on the final tested SHA; otherwise use `NEEDS_FIX` or `BLOCKED`.

## Open decisions and limits

The license remains pending with M. TCG qualification is not physical hardware proof. No P01 or later work is authorized. The fixed 256 KiB UEFI memory-map buffer, 2 MiB kernel placement, handwritten UEFI protocol ABI and identity-mapped address assumptions are known review risks (details in `docs/P00-FOUNDATION.md` and `docs/CHALLENGES.md`). No P00 guest outcome, timing, product artifact hash, or acceptance claim is currently recorded as passing.
