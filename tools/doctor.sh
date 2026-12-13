#!/usr/bin/env bash
set -uo pipefail

# P00-E environment doctor.
#
# Reports installed tool versions, Rust target/component availability, QEMU,
# firmware paths, acceleration capabilities and missing dependencies as
# grep-able `key=value` lines. Diagnosis only — never installs anything.
#
# Exit 0 when the environment can build the pinned targets and run fixture/product guest cases;
# exit 1 with `doctor_result=MISSING:...` listing every gap.
#
# Bounded diagnosis rule: run this once, then either fix the listed gaps with
# tools/bootstrap.sh or use the approved CI environment. Do not wander off
# searching for alternative toolchain sources (AGENTS.md item 21).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

kv() { printf '%s=%s\n' "$1" "$2"; }

# rustup may be installed but not on PATH (non-login shells).
if ! command -v rustup >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/rustup" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

MISSING=()
CHANNEL=""
RUST_COMPONENTS=""
RUST_TARGETS=""

kv doctor_schema 1
kv doctor_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
kv repo_commit "$(git rev-parse HEAD 2>/dev/null || echo unknown)"
kv repo_status "$(git status --porcelain 2>/dev/null | head -c 200 | tr '\n' ';')"

# ---- pinned toolchain ------------------------------------------------------
if [ -f rust-toolchain.toml ]; then
  if PARSED=$(python3 - rust-toolchain.toml <<'PYEOF'
import re, shlex, sys
txt = open(sys.argv[1], encoding="utf-8").read()
def quoted(key):
    m = re.search(r"^%s\s*=\s*\"([^\"]+)\"" % key, txt, re.M)
    return m.group(1) if m else None
def array(key):
    m = re.search(r"^%s\s*=\s*\[([^\]]*)\]" % key, txt, re.M)
    if not m:
        return []
    return [x.strip().strip('"') for x in m.group(1).split(",") if x.strip()]
c = quoted("channel")
if not c:
    sys.exit(1)
print("CHANNEL=" + shlex.quote(c))
print("RUST_COMPONENTS=" + shlex.quote(" ".join(array("components"))))
print("RUST_TARGETS=" + shlex.quote(" ".join(array("targets"))))
PYEOF
  ); then
    eval "$PARSED"
    kv toolchain_pin "$CHANNEL"
  else
    kv toolchain_pin "MISSING(unparsable rust-toolchain.toml)"
    MISSING+=("toolchain_pin")
  fi
else
  kv toolchain_pin "MISSING(rust-toolchain.toml absent)"
  MISSING+=("toolchain_pin")
fi

# ---- rust / cargo / targets / components -----------------------------------
if command -v rustup >/dev/null 2>&1; then
  kv rustup "$(rustup --version 2>/dev/null | head -n 1)"
else
  kv rustup MISSING
  MISSING+=("rustup")
fi

if [ -n "$CHANNEL" ] && command -v rustup >/dev/null 2>&1; then
  HOST_TARGET="$(rustup run "$CHANNEL" rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
  kv rust_host_target "${HOST_TARGET:-unknown}"
  INSTALLED_COMPONENTS="$(rustup component list --toolchain "$CHANNEL" --installed 2>/dev/null || true)"
  if V=$(rustup run "$CHANNEL" rustc --version 2>/dev/null); then
    kv rustc "$V"
  else
    kv rustc "MISSING(toolchain $CHANNEL not installed)"
    MISSING+=("rustc:$CHANNEL")
  fi
  if V=$(rustup run "$CHANNEL" cargo --version 2>/dev/null); then
    kv cargo "$V"
  else
    kv cargo "MISSING(toolchain $CHANNEL not installed)"
    MISSING+=("cargo:$CHANNEL")
  fi
  for t in $RUST_TARGETS; do
    if rustup target list --toolchain "$CHANNEL" --installed 2>/dev/null | grep -qx "$t"; then
      kv "target_$t" installed
    else
      kv "target_$t" MISSING
      MISSING+=("target:$t")
    fi
  done
  for c in $RUST_COMPONENTS; do
    # rustup `component list --installed` prints Manifest::name(), which is
    # "<short>-<target>" for target-specific components (e.g. rustfmt-x86_64-...)
    # and bare for wildcard components (e.g. rust-src). Accept both forms.
    if printf '%s\n' "$INSTALLED_COMPONENTS" | grep -qxF "$c" || \
       printf '%s\n' "$INSTALLED_COMPONENTS" | grep -qxF "$c-$HOST_TARGET"; then
      kv "component_$c" installed
    else
      kv "component_$c" MISSING
      MISSING+=("component:$c")
    fi
  done
else
  kv rustc MISSING
  kv cargo MISSING
  MISSING+=("rustc" "cargo")
fi

# ---- QEMU + acceleration ---------------------------------------------------
QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
if command -v "$QEMU_BIN" >/dev/null 2>&1; then
  kv qemu "$("$QEMU_BIN" --version 2>/dev/null | head -n 1)"
  kv qemu_path "$(command -v "$QEMU_BIN")"
  ACCS="$("$QEMU_BIN" -accel help 2>/dev/null | tr '\n' ',' | sed 's/,$//;s/,/, /g')"
  kv qemu_accels "${ACCS:-unknown}"
else
  kv qemu MISSING
  MISSING+=("qemu")
fi

if [ -e /dev/kvm ]; then
  kv kvm "/dev/kvm present"
else
  kv kvm "absent"
fi
kv backend_selected "tcg (P00-E: TCG accepted; KVM not required)"

# ---- firmware ---------------------------------------------------------------
OVMF_FOUND=0
for c in \
  /usr/share/OVMF/OVMF_CODE.fd \
  /usr/share/OVMF/OVMF_CODE_4M.fd \
  /usr/share/edk2/ovmf/OVMF_CODE.fd \
  /usr/share/ovmf/OVMF_CODE.fd; do
  if [ -f "$c" ]; then
    kv firmware_code "$c"
    kv firmware_sha256 "$(sha256sum "$c" | cut -d' ' -f1)"
    v="$(dirname "$c")/$(basename "$c" | sed 's/CODE/VARS/')"
    if [ -f "$v" ]; then
      kv firmware_vars "$v"
    else
      kv firmware_vars "absent (will fall back to -bios)"
    fi
    OVMF_FOUND=1
    break
  fi
done
if [ "$OVMF_FOUND" = 0 ]; then
  for m in /usr/share/ovmf/OVMF.fd /usr/share/OVMF/OVMF.fd; do
    if [ -f "$m" ]; then
      kv firmware_code "$m"
      kv firmware_sha256 "$(sha256sum "$m" | cut -d' ' -f1)"
      kv firmware_vars "monolithic"
      OVMF_FOUND=1
      break
    fi
  done
fi
if [ "$OVMF_FOUND" = 0 ]; then
  kv firmware_code MISSING
  MISSING+=("ovmf")
fi

# ---- image / build utilities -----------------------------------------------
if command -v mcopy >/dev/null 2>&1 && command -v mmd >/dev/null 2>&1; then
  kv mtools "installed ($(command -v mcopy))"
else
  kv mtools MISSING
  MISSING+=("mtools")
fi
if command -v mkfs.vfat >/dev/null 2>&1; then
  V="$(mkfs.vfat --version 2>/dev/null | head -n 1)"
  kv mkfs_vfat "${V:-installed}"
else
  kv mkfs_vfat MISSING
  MISSING+=("dosfstools")
fi
if command -v readelf >/dev/null 2>&1; then
  kv readelf "installed ($(command -v readelf))"
else
  kv readelf MISSING
  MISSING+=("binutils")
fi
if command -v file >/dev/null 2>&1; then
  kv file "installed"
else
  kv file MISSING
  MISSING+=("file")
fi

# ---- exact installed package versions (Debian/Ubuntu) -----------------------
if command -v dpkg-query >/dev/null 2>&1; then
  for p in qemu-system-x86 ovmf mtools dosfstools binutils file; do
    key="pkg_$(printf '%s' "$p" | tr '-' '_')"
    if V="$(dpkg-query -W -f='${Version}' "$p" 2>/dev/null)" && [ -n "$V" ]; then
      kv "$key" "$V"
    else
      kv "$key" "not-installed"
    fi
  done
fi

# ---- misc host tools --------------------------------------------------------
if command -v git >/dev/null 2>&1; then
  kv git "$(git --version)"
else
  kv git MISSING
  MISSING+=("git")
fi
if command -v python3 >/dev/null 2>&1; then
  kv python3 "$(python3 --version 2>&1)"
else
  kv python3 MISSING
  MISSING+=("python3")
fi

# ---- verdict ----------------------------------------------------------------
if [ "${#MISSING[@]}" -eq 0 ]; then
  kv doctor_result OK
  echo "doctor: OK — environment can build the pinned targets and run fixture/product guest cases"
  exit 0
else
  kv doctor_result "MISSING:${MISSING[*]}"
  echo "doctor: MISSING -> ${MISSING[*]}" >&2
  echo "doctor: fix with tools/bootstrap.sh, or use the approved CI environment" >&2
  echo "doctor: (bounded diagnosis — do not search for alternative toolchain sources)" >&2
  exit 1
fi
