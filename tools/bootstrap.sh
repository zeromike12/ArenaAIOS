#!/usr/bin/env bash
set -euo pipefail

# P00-E environment bootstrap.
#
# Provisions the pinned Rust toolchain from rust-toolchain.toml (via the
# official rustup distribution) and, when missing, QEMU + OVMF + disk-image
# utilities via the OS package manager (apt on Debian/Ubuntu).
#
# Idempotent and safe to rerun: a fully provisioned host re-runs with no
# downloads. Flags: --skip-rust, --skip-apt, -h/--help.
#
# Authorized scope: dedicated build runners (CI) and approved project-local
# environments only. Does not modify unrelated host system state, does not
# bypass sandbox restrictions, installs no unofficial binaries.
# On hosts where the network policy blocks rustup/apt, run this in CI
# instead — see docs/BUILD-ENVIRONMENT.md.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

SKIP_RUST=0
SKIP_APT=0
for arg in "$@"; do
  case "$arg" in
    --skip-rust) SKIP_RUST=1 ;;
    --skip-apt)  SKIP_APT=1 ;;
    -h|--help)
      echo "usage: tools/bootstrap.sh [--skip-rust] [--skip-apt]"
      exit 0
      ;;
    *)
      echo "[bootstrap] ERROR: unknown flag: $arg" >&2
      exit 2
      ;;
  esac
done

log() { printf '[bootstrap] %s\n' "$*"; }
die() { printf '[bootstrap] ERROR: %s\n' "$*" >&2; exit 1; }

T0=$(date +%s)

# ---- Rust ------------------------------------------------------------------
RUST_S=0
if [ "$SKIP_RUST" = 1 ]; then
  log "rust provisioning skipped (--skip-rust)"
else
  RUST_T0=$(date +%s)

  # Find rustup: PATH, then the conventional install location.
  if ! command -v rustup >/dev/null 2>&1; then
    if [ -f "$HOME/.cargo/env" ]; then
      # shellcheck disable=SC1091
      . "$HOME/.cargo/env"
    fi
    export PATH="$HOME/.cargo/bin:$PATH"
  fi

  if ! command -v rustup >/dev/null 2>&1; then
    log "rustup not found; installing official rustup from https://sh.rustup.rs"
    command -v curl >/dev/null 2>&1 || die "curl is required to install rustup"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup-init.sh \
      || die "cannot reach sh.rustup.rs (network restricted?) — use the CI qualification workflow instead"
    sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain none --no-modify-path \
      || die "rustup-init failed"
    export PATH="$HOME/.cargo/bin:$PATH"
    command -v rustup >/dev/null 2>&1 || die "rustup not on PATH after install"
  fi

  # Parse pins from rust-toolchain.toml (arrays are single-line by convention).
  PARSED=$(python3 - "$REPO_ROOT/rust-toolchain.toml" <<'PYEOF'
import re, shlex, sys

path = sys.argv[1]
txt = open(path, encoding="utf-8").read()

def quoted(key):
    m = re.search(r"^%s\s*=\s*\"([^\"]+)\"" % key, txt, re.M)
    return m.group(1) if m else None

def array(key):
    m = re.search(r"^%s\s*=\s*\[([^\]]*)\]" % key, txt, re.M)
    if not m:
        return []
    return [x.strip().strip('"') for x in m.group(1).split(",") if x.strip()]

channel = quoted("channel")
if not channel:
    sys.exit("rust-toolchain.toml: channel missing")
print("CHANNEL=" + shlex.quote(channel))
print("RUST_COMPONENTS=" + shlex.quote(" ".join(array("components"))))
print("RUST_TARGETS=" + shlex.quote(" ".join(array("targets"))))
PYEOF
) || die "failed to parse rust-toolchain.toml"
  eval "$PARSED"
  log "pinned channel=$CHANNEL components='${RUST_COMPONENTS:-}' targets='${RUST_TARGETS:-}'"

  if rustup run "$CHANNEL" rustc --version >/dev/null 2>&1; then
    log "toolchain $CHANNEL already installed"
  else
    log "installing toolchain $CHANNEL (profile: minimal)"
    rustup toolchain install "$CHANNEL" --profile minimal \
      || die "rustup toolchain install $CHANNEL failed"
  fi
  if [ -n "${RUST_COMPONENTS:-}" ]; then
    # shellcheck disable=SC2086
    rustup component add --toolchain "$CHANNEL" $RUST_COMPONENTS \
      || die "rustup component add failed ($RUST_COMPONENTS)"
  fi
  if [ -n "${RUST_TARGETS:-}" ]; then
    # shellcheck disable=SC2086
    rustup target add --toolchain "$CHANNEL" $RUST_TARGETS \
      || die "rustup target add failed ($RUST_TARGETS)"
  fi

  rustup run "$CHANNEL" rustc --version | sed 's/^/[bootstrap] /'
  rustup run "$CHANNEL" cargo --version | sed 's/^/[bootstrap] /'

  # Make cargo/rustup available to later CI steps (same-machine persistence).
  if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$HOME/.cargo/bin" >> "$GITHUB_PATH"
  fi

  RUST_S=$(( $(date +%s) - RUST_T0 ))
fi

# ---- OS packages (QEMU, OVMF, image utilities) -----------------------------
APT_S=0
if [ "$SKIP_APT" = 1 ]; then
  log "apt provisioning skipped (--skip-apt)"
else
  APT_T0=$(date +%s)
  PKGS=(qemu-system-x86 ovmf mtools dosfstools binutils file)
  MISSING=()
  for p in "${PKGS[@]}"; do
    dpkg -s "$p" >/dev/null 2>&1 || MISSING+=("$p")
  done
  if [ "${#MISSING[@]}" -eq 0 ]; then
    log "OS packages already installed: ${PKGS[*]}"
  else
    log "installing OS packages: ${MISSING[*]}"
    if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
      SUDO=(sudo -n)
    elif [ "$(id -u)" = "0" ]; then
      SUDO=()
    else
      die "need root or passwordless sudo to install: ${MISSING[*]} (or rerun with --skip-apt if provided another way)"
    fi
    "${SUDO[@]}" apt-get update -qq \
      || die "apt-get update failed (network restricted?) — use the CI qualification workflow instead"
    DEBIAN_FRONTEND=noninteractive "${SUDO[@]}" apt-get install -y -qq "${MISSING[@]}" \
      || die "apt-get install failed"
  fi
  APT_S=$(( $(date +%s) - APT_T0 ))
fi

TOTAL_S=$(( $(date +%s) - T0 ))
log "done in ${TOTAL_S}s (rust=${RUST_S}s apt=${APT_S}s)"
printf 'bootstrap_total_s=%s\nbootstrap_rust_s=%s\nbootstrap_apt_s=%s\n' \
  "$TOTAL_S" "$RUST_S" "$APT_S"
