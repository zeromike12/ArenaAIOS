# Build environment (P00-E)

This document defines the approved engineering environment for ArenaOS: how to
provision it, how to inspect it, which commands are canonical, and what the CI
qualification workflow actually proves. It exists so that **an agent does not
require a locally installed compiler or emulator when it has access to an
approved remote environment capable of producing genuine build and guest
execution evidence.**

Status: P00-E infrastructure. The fixtures under `infra/` are **CI fixtures,
NOT the ArenaOS kernel** or any product code. Original P00 kernel work has not
started; C must review this infrastructure first.

## Pinned environment

| Component | Pin / source | Notes |
| --- | --- | --- |
| Runner OS | GitHub Actions `ubuntu-24.04` | Initial remote build environment (C directive). |
| Rust | `1.100.1` via `rust-toolchain.toml` | Stable. Nightly requires a documented technical justification (ADR). |
| Rust profile | `minimal` + `rust-src`, `llvm-tools`, `rustfmt`, `clippy` | Declared in `rust-toolchain.toml`; installed by `tools/bootstrap.sh`. |
| Rust targets | `x86_64-unknown-none`, `x86_64-unknown-uefi` | Declared in `rust-toolchain.toml`. |
| rustup | official `https://sh.rustup.rs` | No unofficial compiler binaries, ever. |
| QEMU | Ubuntu package `qemu-system-x86` (apt) | System x86-64 emulator. |
| Firmware | Ubuntu package `ovmf` (apt) | OVMF code/vars images; paths reported by `tools/doctor.sh`. |
| Disk-image tools | Ubuntu packages `mtools`, `dosfstools` | FAT superfloppy ESP images. |
| Inspection tools | Ubuntu packages `binutils`, `file` | `readelf`/`objdump`/`file` assertions in CI. |
| Backend | **TCG, explicitly selected** (`-accel tcg`) | P00-E: TCG accepted; KVM not required and unavailable on the current sandbox (no `/dev/kvm`). No hardware claims. |

Official package sources only (rustup distribution + Ubuntu apt). No paid
services, no repository visibility changes, no sandbox bypasses, no unrelated
host system changes.

## Canonical commands (identical locally and in CI)

```bash
# Provision (idempotent; safe to rerun; no downloads when already provisioned)
tools/bootstrap.sh                 # flags: --skip-rust, --skip-apt

# Inspect environment: versions, targets, QEMU, firmware, acceleration, gaps
tools/doctor.sh                    # exit 0 = ready; exit 1 = MISSING list

# Build the infrastructure fixtures (same commands in CI)
cargo build --release -p fixture-freestanding \
  --target x86_64-unknown-none    --manifest-path infra/Cargo.toml
cargo build --release -p fixture-uefi-app \
  --target x86_64-unknown-uefi    --manifest-path infra/Cargo.toml

# Boot one fixture case under QEMU/OVMF (TCG) with a JSON receipt
#   <case>: success | fail | hang     <expect>: PASS | FAILED | TIMEOUT
./infra/run-case.sh success \
  infra/target/x86_64-unknown-uefi/release/success.efi \
  out/qualification PASS 90
```

Timing helper used by every measured step: `tools/timed.sh <label> <timings-file> -- <cmd>`
(appends `<label>_ms` / `<label>_rc`).

When P00 lands, its canonical `doctor/build/run/quick/guest/phase` runner
(per `docs/TESTING.md`) sits on top of this same environment; the fixture
commands above are P00-E scope only.

## Environment diagnosis is bounded

1. Run `tools/doctor.sh` once.
2. If it reports `MISSING:...`, either run `tools/bootstrap.sh` (authorized
   hosts: CI runners and approved project-local environments) or use the CI
   workflow.
3. If provisioning is impossible (e.g. a sandbox whose egress allowlist blocks
   `static.rust-lang.org` and Debian mirrors — as documented in
   `docs/P00-BLOCKED.md`), **stop**. Use the approved remote environment.

Do not repeatedly search for alternative toolchain sources, unofficial
binaries, or unrelated hosts. That is wasted effort and a supply-chain risk.

## CI qualification workflow

`.github/workflows/qualification.yml`

- **Triggers:** push to the platform candidate review branch
  (`arena/2aba2455-arenaaios`; `docs/**`, `agents/**`, `**.md`-only pushes are
  ignored) and `workflow_dispatch`.
- **Least privilege:** `permissions: contents: read`. No secrets are used, and
  no credentials appear in logs or artifacts.
- **Pinned actions:** `actions/checkout` v7.0.1, `actions/cache` v6.1.0,
  `actions/upload-artifact` v7.0.2 — each pinned to its full commit SHA.
- **Caching:** `~/.rustup` + `~/.cargo` keyed on `hashFiles('rust-toolchain.toml')`.
  The cache-hit flag is recorded as `cache_hit` in the timings.
- **Bounded timeouts:** job `timeout-minutes: 30`; bootstrap steps 10 min each;
  every guest run wrapped in `timeout --kill-after=10s <90|30>s`.
- **Artifacts:** `p00e-qualification-a<attempt>` (30-day retention) containing
  `doctor.log`, `timings.env`, per-case JSON receipts, raw serial logs, OVMF
  debugcon logs, QEMU stderr, ESP images, `readelf`/`file`/`objdump` outputs,
  `Cargo.lock.after-build`, `artifact-hashes.sha256`, `summary.json`.

### What the run proves (and how)

| # | Claim | Machine-verifiable condition |
| --- | --- | --- |
| 1 | Compiler + emulator provisioned | `tools/doctor.sh` exits 0; versions in `doctor.log`. |
| 2 | Freestanding target compiles | `cargo build --target x86_64-unknown-none` + `readelf` asserts ELF64 / x86-64 / symbol `_start`. |
| 3 | UEFI executable compiles | `cargo build --target x86_64-unknown-uefi` + `file`/`objdump` assert PE32+ `pei-x86-64` for all three fixtures. |
| 4 | QEMU/OVMF executes a fixture | `infra/run-case.sh success` boots the FAT ESP under OVMF (TCG). |
| 5 | Machine-verifiable success | QEMU exit status **33** (`isa-debug-exit` value `0x10` → `(v<<1)|1`) **and** exact serial marker `P00E-FIXTURE-PASS` **and** receipt `classification=PASS`. |
| 6 | Failure detection | Fixture `fail` signals exit **35**; runner must classify `FAILED`; any `PASS` classification fails the CI step. |
| 7 | Timeout behavior | Fixture `hang` never signals; outer `timeout` kills QEMU; runner must classify `TIMEOUT`; a pass classification fails the CI step. |
| 8 | Evidence retrieval | Artifacts downloadable with `gh run download <id> --name p00e-qualification-a<N>`; `artifact-hashes.sha256` enables independent verification. |

Classification is derived from the QEMU exit status and raw serial content —
never from a host-side marker or log text alone (a `PASS` requires exit 33
*and* the marker).

### Measurements

`timings.env` / `summary.json` record, separately:

- `bootstrap_1_ms` — first provisioning on the job VM (**cold** when
  `cache_hit=false`, **cached** when `cache_hit=true`),
- `bootstrap_2_ms` — idempotent warm re-provision on the same VM (no downloads),
- `compile_*_cold_ms` / `compile_*_warm_ms` — first build vs. no-op rebuild,
- `guest_*_ms` — per-case QEMU execution (success / fail / hang),
- `doctor_ms`, every step's return code (`*_rc`), and `lock_drift`
  (whether cargo rewrote `infra/Cargo.lock` — surfaced, never hidden).

Cold vs. cached provisioning across runs: attempt 1 of a fresh cache key is
cold; rerunning the workflow after the cache is saved measures cached
provisioning (same commit, `cache_hit=true`).

## Local use

On a host that can reach `sh.rustup.org`/`static.rust-lang.org` and the
Debian/Ubuntu mirrors: `tools/bootstrap.sh && tools/doctor.sh`, then the
canonical commands above. On network-restricted hosts (such as the Arena
sandbox — see `docs/P00-BLOCKED.md`), `tools/doctor.sh` still runs and reports
the gaps, but provisioning must happen in CI. `tools/bootstrap.sh` fails with
an explicit message rather than hunting for alternate sources.

## Known limitations

- **TCG only** on the current infrastructure: no `/dev/kvm` on the originating
  sandbox, and P00-E explicitly accepts TCG. TCG evidence qualifies P00-E/P00
  guest behavior only; it is not hardware proof and does not satisfy future
  hardware gates.
- The `infra/` fixtures are deliberately not the kernel: no loader, no handoff,
  no memory map, no ExitBootServices flow. Those belong to P00, which starts
  only after C reviews this infrastructure.
- Apt packages are not cache-cached (re-provisioning pays the apt step each
  job); only the Rust toolchain is cached. Reported honestly in `timings.env`.
- `docs/STATE.md` records the exact candidate/tested SHAs and run identity for
  any qualification run; a written workflow without an executed run is not
  evidence.
