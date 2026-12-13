# `infra/` — P00-E infrastructure fixtures

**These files are CI fixtures that qualify the build/run environment. They are
NOT the ArenaOS kernel, loader, or any product code, and must never be
represented as such.**

| Path | Purpose |
| --- | --- |
| `Cargo.toml`, `Cargo.lock` | Fixture-only workspace (no external dependencies). |
| `fixtures/freestanding/` | `x86_64-unknown-none` compile + ELF inspection check (never executed). |
| `fixtures/uefi-app/` | Minimal UEFI executables (`success`, `fail`, `hang`) booted under QEMU/OVMF. |
| `mkimage.sh` | Builds the FAT superfloppy ESP image containing `\EFI\BOOT\BOOTX64.EFI`. |
| `run-case.sh` | Bounded QEMU/OVMF (TCG) runner: classification + JSON receipt per case. |

Canonical invocations and evidence layout: see `docs/BUILD-ENVIRONMENT.md`.
