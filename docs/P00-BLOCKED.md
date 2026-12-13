# P00 BLOCKED — environment evidence

> **Status note (2026-12-13, P00-E):** this record is preserved as the original
> blocker evidence. It is superseded *for provisioning purposes* by the approved
> remote environment established in P00-E (`.github/workflows/qualification.yml`,
> `tools/bootstrap.sh`, `tools/doctor.sh`, `docs/BUILD-ENVIRONMENT.md`): pinned
> Rust and QEMU/OVMF now run on GitHub-hosted Ubuntu 24.04 with TCG, and no
> system packages were installed in this sandbox. The license decision remains
> pending. P00 kernel work still requires C review of P00-E first.

Date: 2026-12-13
Phase: P00 Foundation
Status: BLOCKED (no boot claim, no build claim)

## Summary

P00 cannot proceed on this host under the standing constraint "prefer existing host
tools; do not install system packages without permission." Two required tools are
absent, and the sandbox egress allowlist prevents obtaining either one:

1. **Rust toolchain** (`rustc`, `cargo`, `rustup`) — not installed. The official
   distribution host `static.rust-lang.org` is unreachable (TLS handshake aborted).
2. **QEMU system emulator + UEFI firmware** (`qemu-system-x86_64`, OVMF) — not
   installed. Debian package mirrors (`deb.debian.org`) are unreachable (empty
   reply). Without QEMU there is no guest to boot, so no guest evidence of any
   kind can be produced.

Both failures are reproducible; commands and outputs are recorded below. Per the
brief ("If QEMU is missing and cannot be obtained, mark P00 BLOCKED, no boot
claim"), no boot, smoke, quick, guest or phase claim is made and no implementation
writes (workspace skeleton, loader, kernel, runner) were performed — building them
without any way to compile or run them would only produce unverifiable artifacts.

## What was verified as OK

| Item | Result |
| --- | --- |
| Repository path / identity | `/home/user/ArenaAIOS`, clean tree, no untracked files |
| Branch | `arena/2aba2455-arenaaios` (from `main` @ `d8dac36`) |
| Base SHA | `d8dac368283a176585b7ac76c3c61035506cf4e3` |
| Initial-state check | single merge commit history, no old ArenaOS source present |
| Baseline docs read | AGENTS, README, ARCHITECTURE, ROADMAP, TESTING, CHALLENGES, WORKFLOW, AI-WORKSPACES, STATE, SOURCES, agents/P00-foundation.md |
| Host | Debian GNU/Linux 12 (bookworm), x86_64, kernel 6.1.158+, Intel Xeon @ 2.60 GHz, 2 CPUs, 3.8 GiB RAM, 20 GB free disk |
| Available tools | git 2.x, python3 3.11.2, gcc 12.2.0, make, curl, wget, node 22, npm |
| Reachable hosts (egress allowlist) | `github.com`, `api.github.com`, `registry.npmjs.org`, `pypi.org` (all HTTP 200) |

## Blocker 1 — Rust toolchain unavailable

```
$ rustc --version ; cargo --version ; rustup --version
bash: rustc: command not found
bash: cargo: command not found
bash: rustup: command not found

$ ls ~/.cargo/bin /usr/local/cargo/bin /opt
(only /opt/llvm exists; no cargo/rustc binaries anywhere on PATH or disk)

$ curl -sS -o /tmp/rust-test.toml -w "HTTP:%{http_code}\n" \
      https://static.rust-lang.org/dist/channel-rust-stable.toml
curl: (35) OpenSSL SSL_connect: SSL_ERROR_SYSCALL in connection to
static.rust-lang.org:443
HTTP:000 SIZE:0   (exit 35)
```

TLS is reset after ClientHello — the host is blocked at the network policy layer,
not a local CA problem. crates.io (`index.crates.io`, `static.crates.io`) is also
unreachable, so even vendored-build bootstrap via cargo's registry is impossible
without the toolchain itself.

No Rust installation media is reachable: `github.com` works, but the Rust project
does not publish prebuilt toolchains as GitHub release assets (release `1.100.1`
has zero assets). npm and PyPI are reachable but do not carry a `rustc`/`cargo`
toolchain or a QEMU system emulator.

## Blocker 2 — QEMU + OVMF unavailable

```
$ qemu-system-x86_64 --version
bash: qemu-system-x86_64: command not found

$ ls -d /usr/share/OVMF* /usr/share/qemu* /usr/share/edk2* /usr/share/ovmf
No such file or directory

$ ls /dev/kvm
ls: cannot access '/dev/kvm': No such file or directory
```

No KVM: `/dev/kvm` does not exist and CPU flags expose neither `vmx` nor `svm`,
so even if QEMU were installed only TCG (emulation) would be available — which
the brief permits as a P00 fallback ("TCG fallback explicitly selected"), but the
emulator binary itself is the blocker.

Package acquisition attempts (all failed):

```
$ apt-cache policy rustc cargo qemu-system-x86 ovmf
(no output — apt lists not populated)

$ curl -sS -o /dev/null -w "%{http_code}\n" \
      http://deb.debian.org/debian/dists/bookworm/InRelease
curl: (52) Empty reply from server
HTTP:000   (exit 52)
```

`deb.debian.org` (and by extension `ftp.debian.org`, `security.debian.org`) are
blocked by the same egress policy that blocks `static.rust-lang.org`. Downloading
`.deb` files by hand is therefore impossible, and no other Debian mirror is on the
allowlist. `apt-get install` was **not** attempted: it would require modifying
system package state, which the standing constraint forbids without permission,
and it cannot succeed anyway given the mirror is unreachable.

## Consequence for P00 gates

| Gate | Outcome |
| --- | --- |
| One-command build of loader/kernel/image | BLOCKED — no Rust toolchain |
| Real QEMU UEFI boot entering kernel after ExitBootServices | BLOCKED — no QEMU/OVMF, no guest possible |
| Handoff validation tests, negative tests, timeouts | BLOCKED — nothing can execute |
| Measured cold/warm/smoke/phase timings | BLOCKED — no build, no boot |
| Receipts / raw serial logs / image hashes | NOT_RUN — no artifacts exist |
| CI configuration | NOT_RUN — would depend on the same missing toolchain |

No gate passes, therefore `docs/STATE.md` is set to **BLOCKED**, not
READY_FOR_REVIEW. No commits contain implementation code; only this evidence
record and the state update.

## What is needed to unblock (for M)

Pick one and re-dispatch P00:

1. **Allow egress** to `static.rust-lang.org` (for rustup/rust dist) and a Debian
   mirror (for `qemu-system-x86` + `ovmf`), or
2. **Pre-install on the host**: a pinned Rust toolchain (nightly with
   `rust-src`, plus `llvm-tools` and `llvm` for `objcopy`) and
   `qemu-system-x86_64` with OVMF firmware files, or
3. **Authorize the agent to install** the above via `apt-get`/`rustup` (requires
   lifting the no-system-packages constraint *and* a reachable mirror).

Additionally confirm whether TCG-only emulation is acceptable for P00 guest
evidence (KVM is not available on this host regardless), and confirm the license
decision remains pending.

## Environment probe log (raw)

All probe commands ran 2026-12-13 from `/home/user/ArenaAIOS` on branch
`arena/2aba2455-arenaaios` @ `d8dac36`, working tree clean before and after.
Probe session performed no writes to the repository.
