# ArenaOS — clean-slate engineering charter

Revision 0.1 | 2026-12-13 | Proposed baseline by C for M

ArenaOS is an independent, non-Unix, AI-native desktop operating system. It is not a Linux distribution, a Linux kernel fork, a Unix clone, or a desktop shell running on an existing OS. Its native application and security models are original; Linux application compatibility is a separate personality. Human and agent workspaces are equally first-class, isolated and governable.

## Start here

1. M approves this proposed baseline and provides a **new empty repository** (or explicitly identifies a clean new root). Never overwrite the previous ArenaOS repository.
2. Put this directory's contents at the new repo root. Preserve `AGENTS.md` there so coding tools can discover it; also explicitly include it in every agent task.
3. Launch a fresh foundation engineering session with `agents/P00-foundation.md`. It covers P00 only, not the entire roadmap.
4. C reviews the exact commit/diff and independently checks the evidence. M accepts or rejects each phase. Only then authorize the next phase.

## Canonical documents

- `AGENTS.md`: mandatory engineering rules and agent lifecycle.
- `docs/ARCHITECTURE.md`: product principles and architecture contracts.
- `docs/ROADMAP.md`: sequential delivery program with exit gates.
- `docs/TESTING.md`: fast feedback and qualification policy.
- `docs/CHALLENGES.md`: initial risk register and mitigations.
- `docs/WORKFLOW.md`: repository structure, ownership, reporting and phase acceptance.
- `docs/AI-WORKSPACES.md`: product requirements for the AI-native system.
- `docs/STATE.md`: single authoritative current phase and progress record.
- `docs/SOURCES.md`: technical reference starting points.
- `agents/P00-foundation.md`: initial agent prompt.
- `agents/PHASE-TEMPLATE.md`: template for future agent assignments.
- `agents/REVIEW-TEMPLATE.md`: independent review template.

## Status

Planning package only. No kernel, repository, agent run, executable or guest-test result is supplied. The project license, real test hardware and CI resources require M's approval or confirmation. Until then, treat the baseline as proposed and do not publish or distribute project code. No exact calendar deadline is promised; phase advancement depends on evidence, not elapsed time.
