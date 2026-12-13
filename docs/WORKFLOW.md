# Mainline and agent workflow

## Roles and sequence

M is final authority for direction, public release and phase acceptance. C defines architecture/phase brief, reviews source and evidence, identifies risks, and proposes next phase. The implementation agent works in one exclusive session on one scoped phase/slice. A fresh reviewer must not simply repeat the implementation agent's narrative. Additional agents may read, test in isolated disposable checkouts, or propose designs but may not edit main concurrently. Agent providers can change freely: all instructions and progress are vendor-neutral, stored in Git.

Workflow: M approves phase brief -> C records base SHA and tests -> engineer reads repo/doctor -> small coherent commits and quick tests -> engineer delivers candidate SHA, evidence and handoff -> C independent review/reproduction -> M accepts (or sends targeted repair) -> C updates accepted state -> fresh agent gets next brief. No agent independently accepts its own phase. For a blocked phase, diagnose and repair within scope, not parallel feature work. One phase can contain multiple sessions; rotation at checkpoint is preferable to a giant session. Proposed blocker budget: after two materially different failed attempts or 15 minutes of unproductive repeated testing, preserve minimal repro and escalate; not an instruction to wait 15 minutes or a deadline for implementation.

## Proposed tree (create only directories in use)

```
AGENTS.md
README.md
.github/workflows/  # qualification CI (P00-E)
Cargo.toml / Cargo.lock / rust-toolchain.toml
tools/              # bootstrap / doctor / timing / summary helpers
infra/              # P00-E CI fixtures + VM case runner (NOT kernel code)
boot/              # loader
kernel/            # original privileged code
crates/            # production shared logic, ABI types as needed
services/          # native user-mode services, later
apps/              # native examples and apps, later
compat/linux/      # Linux personality and runtime recipes, later
drivers/           # device code as introduced
xtask/             # canonical host CLI
tests/            # fixtures / guest and integration checks 
docs/             # contracts, roadmap, state, decisions, handoffs
agents/           # current brief and templates
```

Keep actual layout small. Do not create dozens of empty crates or placeholder systems. `docs/decisions/ADR-0001-*.md`, `docs/handoffs/P00-*.md` and `docs/contracts/` created as needed. `out/` ignored, generated images/logs stored as CI or attached evidence artifacts, not committed wholesale. Keep small machine-readable receipts or pointers and hashes in repo as practical. Source fixture files and small golden samples are versioned. No agent logs with secrets in git.

## Phase acceptance record

State includes accepted SHA, current candidate SHA and status; record tested commit separately if evidence-only docs follow. Review final tree and candidate; if source changes, rerun. Record required tests, exact receipts, differences from prior state, outstanding issues and M decision. Candidate that passes tests is not automatically accepted. If failed, mark `NEEDS_FIX` or `BLOCKED`, specify minimal repair. If a regression appears after acceptance, halt new phase and fix/revert through an authorized commit; record why. Never overwrite accepted history. Direct main commits are allowed only with M-approved policy and one owner; if remote push is not authorized, deliver local candidate. Protected main may require one short-lived PR, only by explicit approval, no parallel feature forks.

## Engineering environment (P00-E)

An agent does not require a locally installed compiler or emulator if it has access to an approved remote environment capable of producing genuine build and guest execution evidence. Environment diagnosis must be bounded: use `tools/bootstrap.sh` and `tools/doctor.sh` and the qualification workflow instead of repeatedly searching for alternative toolchain sources. Infrastructure files: `.github/workflows/qualification.yml`, `rust-toolchain.toml`, `tools/`, `infra/` (CI fixtures, not kernel code) and `docs/BUILD-ENVIRONMENT.md`. The platform candidate branch (`arena/...`) serves as the temporary review branch for CI runs; **`main` is the authoritative accepted development history**, and the qualification workflow is portable across future `arena/**` engineering branches (triggers: `workflow_dispatch`, push to `main`, same-repo pull requests targeting `main` — no per-branch workflow edits; `.github/workflows/quick.yml` gives routine branch pushes a fast path without the 30 s hang case, while the full gate stays mandatory for accepted evidence). Do not create long-lived infrastructure branches, force-push, or merge into `main` without approval. All original testing integrity and acceptance requirements remain in effect for remote evidence.

## Definition of done

Real production code within scope; interface/contract docs; positive and negative tests; required previous regressions; actual backend and artifact identity; fast feedback metrics; no required missing or flaky tests; clean tracked source; no undisclosed hacks or known phase-blocking defect; reproducible build/test steps; handoff; independent C review and M acceptance. Partial completion is useful but never marked pass. Accepted phase is an auditable snapshot, not a claim of OS-wide completeness.
