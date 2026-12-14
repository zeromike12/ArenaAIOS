# Build environment (P00 / P00-E)

This document defines the approved engineering environment for ArenaOS: how to
provision it, how to inspect it, which commands are canonical, and how local
Antigravity execution and GitHub Actions qualification work together.

- **Local-development-first (Antigravity cloud Linux VM):** When the workspace
  exposes Rust 1.100.1 (`rust-toolchain.toml`), QEMU 8.2.2, OVMF, `mtools`,
  `dosfstools`, `binutils`, and `file` locally (`./tools/doctor.sh` exits `0`),
  engineers iterate, format, lint, unit-test, build images, and execute full
  guest boots locally using `cargo xtask` before pushing.
- **Independent remote CI qualification (GitHub Actions):** `.github/workflows/product.yml`
  (`P00 product qualification`) and `.github/workflows/qualification.yml`
  (`P00-E qualification`) remain authoritative for clean-runner verification
  and uploadable review artifacts on PRs targeting `main`. An agent without local
  tooling still never needs unofficial sources (see `AGENTS.md` item 21).

## Pinned environment

| Component | Pin / source | Notes |
| --- | --- | --- |
| Runner OS | Ubuntu 24.04 (`ubuntu-24.04`) | Identical OS/package versions in Antigravity VM and GitHub Actions. |
| Rust | `1.100.1` via `rust-toolchain.toml` | Stable. Nightly requires a documented technical justification (ADR). |
| Rust profile | `minimal` + `rust-src`, `llvm-tools`, `rustfmt`, `clippy` | Declared in `rust-toolchain.toml`; installed by `tools/bootstrap.sh`. |
| Rust targets | `x86_64-unknown-none`, `x86_64-unknown-uefi` | Declared in `rust-toolchain.toml`. |
| rustup | official `https://sh.rustup.rs` | No unofficial compiler binaries, ever. |
| QEMU | Ubuntu package `qemu-system-x86` (`8.2.2`, apt) | System x86-64 emulator. |
| Firmware | Ubuntu package `ovmf` (`2024.02-2ubuntu0.10`, apt) | `/usr/share/OVMF/OVMF_CODE_4M.fd`; exact sha256 reported by `doctor`. |
| Disk-image tools | Ubuntu packages `mtools`, `dosfstools` | FAT superfloppy ESP images. |
| Inspection tools | Ubuntu packages `binutils`, `file` | `readelf`/`objdump`/`file` assertions in `xtask` and CI. |
| Backend | **TCG, explicitly selected** (`-machine pc,accel=tcg`) | P00/P00-E: TCG accepted; KVM unavailable in Antigravity VM and unused on CI. No hardware claims. |

Official package sources only (rustup distribution + Ubuntu apt). No paid
services, no repository visibility changes, no sandbox bypasses, no unrelated
host system changes.

## Canonical commands (identical locally and in CI)

```bash
# Provision (idempotent; safe to rerun; no downloads when already provisioned)
tools/bootstrap.sh                 # flags: --skip-rust, --skip-apt

# Inspect environment: versions, targets, QEMU, firmware, acceleration, gaps
tools/doctor.sh                    # exit 0 = ready; exit 1 = MISSING list
cargo xtask doctor

# Host checks (fast feedback loop)
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Product build, normal boot, and test lanes (`cargo xtask`)
cargo xtask build --mode image     # or --mode full
cargo xtask run --timeout 10       # normal product image (arenaos.img)
cargo xtask test --lane quick      # host tests + normal build
cargo xtask test --lane guest      # builds all + boots qualify (q)
cargo xtask accept --mode full     # full 9-case qualification + archive in out/phase
./out/phase/verify.sh && cargo xtask verify out/phase
```

Infrastructure fixtures (`infra/`) remain verified by `tools/timed.sh` and
`./infra/run-case.sh` under `.github/workflows/qualification.yml` (`P00-E`).

## Environment diagnosis is bounded

1. Run `tools/doctor.sh` once.
2. If it reports `MISSING:...`, run `tools/bootstrap.sh` on approved hosts or
   use GitHub Actions.
3. If provisioning is blocked on an egress-restricted sandbox (as documented in
   `docs/P00-BLOCKED.md`), **stop** and use the approved remote CI environment.

Do not repeatedly search for alternative toolchain sources, unofficial
binaries, or unrelated hosts. That is wasted effort and a supply-chain risk.

## CI qualification workflows

- **Product gate (`.github/workflows/product.yml`):** runs `cargo xtask doctor`,
  `cargo xtask accept --mode full`, `./out/phase/verify.sh`, and
  `cargo xtask verify out/phase` on `workflow_dispatch`, pushes to `main` /
  `arena/**`, and pull requests targeting `main`, uploading `out/phase/` and
  `out/ci/` as `p00-product-<attempt>`.
- **Infra gate (`.github/workflows/qualification.yml` & `.github/workflows/quick.yml`):**
  retains P00-E bootstrap/fixture regression checks with identical least-privilege
  `permissions: contents: read`, no secrets, `rm -rf out` fresh output per run,
  and full commit-SHA pinned official actions (`actions/checkout` v7.0.1,
  `actions/cache` v6.1.0, `actions/upload-artifact` v7.0.2).
- **Caching:** `~/.rustup` + `~/.cargo` keyed on `hashFiles('rust-toolchain.toml')`.
  The cache-hit flag is recorded as `cache_hit` in the timings.
- **Bounded timeouts:** job `timeout-minutes: 30`; bootstrap steps 10 min each;
  every guest run wrapped in `timeout --kill-after=10s <90|30>s`.
- **Artifacts:** `p00e-qualification-a<attempt>` (30-day retention) containing
  `bin/` (freestanding ELF + all three UEFI executables), `verify-artifact.sh`,
  `doctor.log` (incl. exact dpkg versions), `timings.env`, per-case JSON
  receipts, raw serial logs, OVMF debugcon logs, QEMU stderr, ESP images,
  `readelf`/`file`/`objdump` outputs, `test-classify.log`,
  `Cargo.lock.after-build`, `artifact-hashes.sha256` (paths relative to the
  artifact root), `summary.json`.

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

Classification (`infra/classify.sh`, host-testable) is derived from the real
QEMU exit status **and exact whole-line serial markers** (CR-normalized) —
never from a host-side marker or log text alone: `PASS` requires exit 33
*and* `P00E-FIXTURE-PASS`, `FAILED` requires exit 35 *and* the fail marker,
`TIMEOUT` requires our timeout (rc 124) *and* the hang marker (proving the
guest started — firmware-only timeouts and rc 137 kills are rejected), rc 63
with the panic marker is `PANIC`; anything else is `UNEXPECTED`.
`infra/test-classify.sh` runs 29 bounded host-side negative regression
tests (wrong rc, missing/wrong markers, kills, firmware-only timeout) as a
CI step before any guest boots. **Actual guest execution remains the
authoritative qualification mechanism** — the tests validate verdict logic,
they do not replace boots. `tools/summarize.py` then fails the job
(exit 1) on any incomplete/inconsistent/stale evidence: exact receipt set,
classification + exit-code match, commit identity vs `GITHUB_SHA`, mandatory
hashes, all step return codes, `doctor_result=OK`, `lock_drift=false`;
artifact upload still runs (`if: always()`).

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

## Qualification results (2026-12-13, recorded by the P00-E engineer)

Five workflow runs on `arena/2aba2455-arenaaios`; the first three failed and
were fixed from annotation-captured evidence (component-name matching, then a
missing-OVMF-argument bug), the last two passed completely:

| Run | Commit | Result | Notes |
| --- | --- | --- | --- |
| [49081745921](https://github.com/zeromike12/ArenaAIOS/actions/runs/49081745921) | `bd9f458` | FAIL | doctor false-negative (`component list --installed` prints target-suffixed names) |
| [49083242347](https://github.com/zeromike12/ArenaAIOS/actions/runs/49083242347) | `dbc7828` | FAIL | same; full doctor report captured via annotation |
| [49083822544](https://github.com/zeromike12/ArenaAIOS/actions/runs/49083822544) | `2d3b3f6` | FAIL | doctor OK, builds OK; guest timed out because OVMF pflash args were not passed (SeaBIOS booted) — debugcon evidence in annotation |
| [49084205840](https://github.com/zeromike12/ArenaAIOS/actions/runs/49084205840) | `e7ed7bc` | **PASS ×2** | attempt 1 = cold provisioning, attempt 2 = cached provisioning |
| [49084720085](https://github.com/zeromike12/ArenaAIOS/actions/runs/49084720085) | `86e29ab` | **PASS** | tested SHA; job wall 70 s; artifact `p00e-qualification-a1` (id 16663193295, 216103 B) |

Corrective-pass runs on the corrected infrastructure (C's six items), all
single-attempt green:

| Run | Trigger | SHA | Result | Job wall | Artifact |
| --- | --- | --- | --- | ---: | --- |
| [49146034715](https://github.com/zeromike12/ArenaAIOS/actions/runs/49146034715) | `workflow_dispatch` (full gate) | `7499bbb` | **PASS** (19 steps incl. classifier tests) | 69 s (cache hit; hang 30.5 s) | `p00e-qualification-a1` id 16689616529, 221742 B |
| [49146020615](https://github.com/zeromike12/ArenaAIOS/actions/runs/49146020615) | push (quick) | `7499bbb` | **PASS** (no hang case) | 39 s | `p00e-quick-a1` id 16688759027, 152336 B |
| [49146395289](https://github.com/zeromike12/ArenaAIOS/actions/runs/49146395289) | pull_request → main | merge `5481389a` | **PASS** | 86 s (cold cache) | `p00e-qualification-a1` id 16689647884, 221736 B |
| [49147049641](https://github.com/zeromike12/ArenaAIOS/actions/runs/49147049641) | `workflow_dispatch` (full + in-job artifact verify) | `8ac2a5b` | **PASS** | 93 s (hang 30.1 s) | `p00e-qualification-a1` id 16689438327, 221737 B |
| [49147042295](https://github.com/zeromike12/ArenaAIOS/actions/runs/49147042295) | pull_request → main | `8ac2a5b` | **PASS** | 64 s | `p00e-qualification-a1` id 16689243696, 221734 B |
| [49147036080](https://github.com/zeromike12/ArenaAIOS/actions/runs/49147036080) | push (quick) | `8ac2a5b` | **PASS** (no hang) | 39 s | `p00e-quick-a1` id 16689228717, 152347 B |

(Run 49146963476 — a pull_request run superseded by a newer push — was
`cancelled` by the concurrency group; that is expected behavior, not a
failure.) Since `8ac2a5b`, every full run also executes
`Verify shipped artifact (manifest + summary)` in-job before upload: the
verifier embedded in the artifact checks required files, `sha256sum -c`
over all 43 manifest entries, and `summary.json` overall=PASS with the
expected verdicts — the manifest verification results are in each run's
log.

Demonstrated on the corrected infrastructure: genuine success (exit 33 +
marker), genuine intentional-failure detection (exit 35 + marker), genuine
timeout detection (exit 124 + hang marker), and rejection of
incorrect/missing guest evidence — 29 classifier regression tests green
in-run, plus 10 synthetic fail-closed `summarize.py` tests executed locally
(empty dir, stale receipt, wrong commit, wrong exit code, missing doctor,
tampered artifact file, mode mismatches — each exits 1). Manifest sizes:
43 entries (full), 36 (quick). Serial-log hashes were identical across all
runs (`success a6b5b58e…`, `fail 380c6ef9…`, `hang e6b3a86d…`); UEFI PE and
ESP image hashes vary per run — **no bit-for-bit reproducibility is
claimed** across runs or runner updates; per-run identities live in the
receipts and manifest.

## Artifact integrity and verification

Every full-gate artifact ships the hashed binaries (`bin/fixture-freestanding`,
`bin/{success,fail,hang}.efi`) and `tools/verify-artifact.sh` itself. The
manifest is written after `summary.json` with paths relative to the
artifact root, so verification runs from the extracted directory:

```bash
./verify-artifact.sh . full        # full independent check
# equivalent core check, run inside the extracted directory:
sha256sum -c artifact-hashes.sha256
```

`verify-artifact.sh` checks required files, every manifest entry, and that
`summary.json` reports `overall=PASS` with the expected case verdicts.
`doctor.log` records exact installed dependency versions via `dpkg-query`
(`pkg_qemu_system_x86`, `pkg_ovmf`, `pkg_mtools`, `pkg_dosfstools`,
`pkg_binutils`, `pkg_file`). Builds use `cargo build --locked`; unexpected
lockfile drift fails the job (`lock_drift=true` → step failure).

Measured durations (ms), from `timings.env`/annotations:

| Metric | cold (attempt 1) | cached (attempt 2) | tested SHA (`86e29ab`, cached) |
| --- | ---: | ---: | ---: |
| bootstrap run 1 (provisioning) | 47782 (`cache_hit` empty = miss) | 18956 (`cache_hit=true`) | 21545 (`cache_hit=true`) |
| bootstrap run 2 (idempotent) | 215 | 325 | 295 |
| doctor | 200 | 262 | 259 |
| compile freestanding cold / warm | 74 / 25 | 132 / 42 | 108 / 35 |
| compile UEFI cold / warm | 66 / 27 | 117 / 41 | 101 / 36 |
| guest success (total / QEMU) | 1370 / 1232 | 2193 / 2023 | 2332 / 1864 |
| guest fail (total / QEMU) | 1355 / 1220 | 2115 / 1946 | 2263 / 1795 |
| guest hang (total / QEMU) | 30141 / 30005 | 30174 / 30008 | 30471 / 30006 |

Guest verdicts on the tested SHA: `success` → PASS (QEMU exit 33), `fail` →
FAILED (exit 35), `hang` → TIMEOUT (exit 124) — machine-verifiable, negative
and timeout cases cannot pass. Artifact identity on the tested SHA (sha256):
`success.efi` `c94a126d…`, ESP `a734c404…`, serial `a6b5b58e…`, OVMF code
`ad23261d…` (full values in the run annotations and in
`artifact-hashes.sha256` inside the artifact; 31 files hashed).

Environment actually used: GitHub-hosted `ubuntu-24.04` runner (QEMU 8.2.2,
OVMF `_4M` build, rustup 1.29.3, rustc/cargo 1.100.1, mkfs.fat 4.2, git
2.56.1, Python 3.12.3), backend **TCG by explicit selection**
(`-machine pc,accel=tcg`); the runner exposes `/dev/kvm` but KVM was not used
and no hardware performance claims are made.

### Evidence retrieval channels

- **Annotations** (reachable from the sandbox via `api.github.com`):
  `gh api repos/OWNER/REPO/commits/SHA/check-runs` then
  `gh api repos/OWNER/REPO/check-runs/ID/annotations` — carries doctor
  report, per-case verdicts, hashes and timings.
- **Artifacts** (from any unrestricted network, e.g. M's browser):
  run page → Artifacts, or `gh run download RUN_ID`. From inside the
  Arena sandbox the redirect targets (`*.blob.core.windows.net`,
  `results-receiver.actions.githubusercontent.com`) are egress-blocked —
  this is recorded as a known limitation, not a failure of the workflow.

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
