# ArenaOS — clean-slate engineering charter

Revision 0.2 | 2026-12-13 | Foundation candidate on accepted P00-E mainline

ArenaOS is an independent, non-Unix, AI-native desktop operating system. It is not a Linux distribution, a Linux kernel fork, a Unix clone, or a desktop shell running on an existing OS. Its native application and security models are original; Linux application compatibility is a separate personality. Human and agent workspaces are equally first-class, isolated and governable.

## Start here

1. Read `AGENTS.md` and `docs/STATE.md`; the accepted P00-E mainline is the verified base for this implementation.
2. Use the pinned environment from `tools/bootstrap.sh` / `tools/doctor.sh`; the approved CI workflow is the remote QEMU/OVMF TCG environment when local Rust or QEMU is absent.
3. The current P00 implementation is the UEFI loader, independent freestanding Rust kernel, versioned boot handoff, and product guest/evidence runner. Start with `docs/P00-FOUNDATION.md` and run `cargo run --locked --release -p xtask -- quick`.
4. C reviews the exact candidate commit and independently checks the source and guest artifacts. M alone accepts P00. Do not begin P01 until that acceptance and a separate authorization.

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

The accepted P00-E infrastructure is in main. P00's original UEFI bootloader, separate freestanding kernel and evidence runner are an implementation candidate pending technical review, executed CI product qualification and M's acceptance. This is not a production-ready OS. The project license remains pending; no license grant is implied. TCG guest evidence is not physical hardware proof. No exact calendar deadline is promised; phase advancement depends on evidence, not elapsed time.
