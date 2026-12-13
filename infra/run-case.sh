#!/usr/bin/env bash
set -euo pipefail

# P00-E infrastructure fixture runner.
#
# Boots one prebuilt UEFI fixture executable under QEMU + OVMF (TCG),
# captures raw serial output, classifies the outcome, and writes a JSON
# receipt. Exits 0 only when the classification matches the expectation,
# so deliberate failure and timeout cases cannot pass by accident.
#
# usage: infra/run-case.sh <success|fail|hang> <path-to.efi> <workdir> \
#                          <PASS|FAILED|TIMEOUT> [timeout_seconds]
#
# env overrides:
#   QEMU_BIN   emulator binary            (default qemu-system-x86_64)
#   OVMF_CODE  firmware code image path   (auto-detected otherwise)
#   OVMF_VARS  firmware vars template     (auto-detected otherwise)
#
# Classification is delegated to infra/classify.sh (host-testable, covered by
# infra/test-classify.sh) and is fail-closed:
#   PASS      rc=33      + exact success marker line
#   FAILED    rc=35      + exact failure marker line
#   TIMEOUT   rc=124     + exact hang marker line (proves the guest started;
#             firmware-only timeouts and unrelated kills rc!=124 are rejected)
#   PANIC     rc=63      + exact panic marker line (never a pass)
#   UNEXPECTED anything else
# Only the guest's real QEMU exit status and real raw serial log are used.

CASE="${1:?usage: run-case.sh <success|fail|hang> <efi> <workdir> <expect> [timeout_s]}"
EFI="${2:?usage: run-case.sh <success|fail|hang> <efi> <workdir> <expect> [timeout_s]}"
WORK="${3:?usage: run-case.sh <success|fail|hang> <efi> <workdir> <expect> [timeout_s]}"
EXPECT="${4:?usage: run-case.sh <success|fail|hang> <efi> <workdir> <expect> [timeout_s]}"
TMO="${5:-90}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

log() { printf '[run-case] %s\n' "$*"; }

case "$CASE" in success|fail|hang) ;; *) log "unknown case: $CASE" >&2; exit 2 ;; esac
case "$EXPECT" in PASS|FAILED|TIMEOUT) ;; *) log "bad expectation: $EXPECT" >&2; exit 2 ;; esac
[ -f "$EFI" ] || { log "EFI binary not found: $EFI" >&2; exit 2; }

QEMU="${QEMU_BIN:-qemu-system-x86_64}"
command -v "$QEMU" >/dev/null 2>&1 || { log "$QEMU not found — run tools/doctor.sh" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { log "python3 required for receipts" >&2; exit 2; }

mkdir -p "$WORK" "$WORK/receipts"

# ---- firmware discovery ----------------------------------------------------
find_ovmf() {
  # prints: code_path<newline>vars_path (vars may be empty)
  if [ -n "${OVMF_CODE:-}" ]; then
    printf '%s\n%s\n' "$OVMF_CODE" "${OVMF_VARS:-}"
    return 0
  fi
  local c v
  for c in \
    /usr/share/OVMF/OVMF_CODE.fd \
    /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/edk2/ovmf/OVMF_CODE.fd \
    /usr/share/ovmf/OVMF_CODE.fd; do
    if [ -f "$c" ]; then
      v="$(dirname "$c")/$(basename "$c" | sed 's/CODE/VARS/')"
      [ -f "$v" ] || v=""
      printf '%s\n%s\n' "$c" "$v"
      return 0
    fi
  done
  return 1
}

FW_CODE=""
FW_VARS=""
if ! FW_OUT="$(find_ovmf)"; then
  log "OVMF firmware not found (install the 'ovmf' package or set OVMF_CODE)" >&2
  exit 2
fi
FW_CODE="$(printf '%s\n' "$FW_OUT" | sed -n 1p)"
FW_VARS="$(printf '%s\n' "$FW_OUT" | sed -n 2p)"

FW_ARGS=()
if [ -n "$FW_CODE" ] && [ -n "$FW_VARS" ]; then
  cp "$FW_VARS" "$WORK/OVMF_VARS.fd"
  FW_ARGS=(
    -drive "if=pflash,format=raw,readonly=on,file=$FW_CODE"
    -drive "if=pflash,format=raw,file=$WORK/OVMF_VARS.fd"
  )
  FW_PATH="$FW_CODE"
elif [ -n "$FW_CODE" ]; then
  FW_ARGS=(-bios "$FW_CODE")
  FW_PATH="$FW_CODE"
else
  log "OVMF firmware discovery produced no code image" >&2
  exit 2
fi
FW_SHA="$(sha256sum "$FW_PATH" | cut -d' ' -f1)"
FW_ARGS_STR="${FW_ARGS[*]}"

# ---- disk image ------------------------------------------------------------
IMG="$WORK/esp-$CASE.img"
"$REPO_ROOT/infra/mkimage.sh" "$EFI" "$IMG" | tee "$WORK/mkimage-$CASE.log"
IMG_SHA="$(sha256sum "$IMG" | cut -d' ' -f1)"
EFI_SHA="$(sha256sum "$EFI" | cut -d' ' -f1)"

SERIAL="$WORK/serial-$CASE.log"
QERR="$WORK/qemu-$CASE.stderr"
DBG="$WORK/debugcon-$CASE.log"
rm -f "$SERIAL" "$QERR" "$DBG"

# ---- run (bounded) ---------------------------------------------------------
QEMU_VERSION="$("$QEMU" --version | head -n 1)"
START_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
START_NS="$(date +%s%N)"
set +e
timeout --foreground --kill-after=10s "${TMO}s" "$QEMU" \
  "${FW_ARGS[@]}" \
  -machine pc,accel=tcg \
  -cpu max \
  -smp 1 \
  -m 256M \
  -display none \
  -serial "file:$SERIAL" \
  -debugcon "file:$DBG" -global isa-debugcon.iobase=0x402 \
  -drive "format=raw,file=$IMG,if=ide" \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -net none \
  -no-reboot \
  >"$QERR" 2>&1
RC=$?
set -e
END_NS="$(date +%s%N)"
DUR_MS=$(( (END_NS - START_NS) / 1000000 ))

# ---- classify --------------------------------------------------------------
CLASS="$("$REPO_ROOT/infra/classify.sh" "$CASE" "$RC" "$SERIAL")"
if [ "$RC" -eq 124 ]; then
  TIMED_OUT=true
else
  TIMED_OUT=false
fi

# Marker facts for the receipt (same exact-line rule as classify.sh).
case "$CASE" in
  success) EXPECT_MARKER='P00E-FIXTURE-PASS case=success' ;;
  fail)    EXPECT_MARKER='P00E-FIXTURE-FAIL case=fail' ;;
  hang)    EXPECT_MARKER='P00E-FIXTURE-HANG case=hang' ;;
esac
SER_NORM="$(tr -d '\r' < "$SERIAL" 2>/dev/null || true)"
if printf '%s\n' "$SER_NORM" | grep -qxF -- "$EXPECT_MARKER"; then
  MARKER_PRESENT=true
else
  MARKER_PRESENT=false
fi

# ---- receipt ---------------------------------------------------------------
RECEIPT="$WORK/receipts/$CASE.json"
REPO_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
OVERALL="PASS"
[ "$CLASS" = "$EXPECT" ] || OVERALL="FAIL"

CASE_NAME="$CASE" CLASS="$CLASS" EXPECT="$EXPECT" OVERALL="$OVERALL" \
RECEIPT="$RECEIPT" REPO_SHA="$REPO_SHA" QEMU_VERSION="$QEMU_VERSION" \
FW_PATH="$FW_PATH" FW_SHA="$FW_SHA" FW_ARGS_STR="$FW_ARGS_STR" \
EXPECT_MARKER="$EXPECT_MARKER" MARKER_PRESENT="$MARKER_PRESENT" \
EFI="$EFI" EFI_SHA="$EFI_SHA" \
IMG="$IMG" IMG_SHA="$IMG_SHA" SERIAL="$SERIAL" QERR="$QERR" DBG="$DBG" \
RC="$RC" TIMED_OUT="$TIMED_OUT" DUR_MS="$DUR_MS" TMO="$TMO" \
START_UTC="$START_UTC" \
python3 - <<'PY'
import hashlib, json, os, sys

def sha256_file(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None

e = os.environ
serial_sha = sha256_file(e["SERIAL"])
receipt = {
    "schema_version": 1,
    "phase": "P00-E",
    "scope": "infrastructure fixture — NOT the ArenaOS kernel",
    "case": e["CASE_NAME"],
    "expect": e["EXPECT"],
    "classification": e["CLASS"],
    "expected_marker": e["EXPECT_MARKER"],
    "marker_present": e["MARKER_PRESENT"] == "true",
    "overall": e["OVERALL"],
    "commit_sha": e["REPO_SHA"],
    "start_utc": e["START_UTC"],
    "duration_ms": int(e["DUR_MS"]),
    "timeout_s": int(e["TMO"]),
    "timed_out": e["TIMED_OUT"] == "true",
    "qemu_exit_code": int(e["RC"]),
    "qemu_version": e["QEMU_VERSION"],
    "backend_requested": "tcg",
    "backend_actual": "tcg",
    "machine": "pc,accel=tcg,cpu=max,smp=1,mem=256M",
    "firmware_path": e["FW_PATH"],
    "firmware_sha256": e["FW_SHA"],
    "artifact_hashes": {
        "efi_sha256": e["EFI_SHA"],
        "image_sha256": e["IMG_SHA"],
        "serial_sha256": serial_sha,
    },
    "verdict_source": "infra/classify.sh (exact-line marker + qemu exit status)",
    "log_paths": {
        "serial": e["SERIAL"],
        "qemu_stderr": e["QERR"],
        "debugcon": e["DBG"],
        "mkimage": os.path.join(os.path.dirname(e["IMG"]), "mkimage-%s.log" % e["CASE_NAME"]),
    },
    "commands": [
        "infra/mkimage.sh %s %s" % (e["EFI"], e["IMG"]),
        "timeout --foreground --kill-after=10s %ss qemu-system-x86_64 %s -machine pc,accel=tcg -cpu max -smp 1 -m 256M -display none -serial file:%s -debugcon file:debugcon.log -drive format=raw,file=%s,if=ide -device isa-debug-exit,iobase=0xf4,iosize=0x04 -net none -no-reboot" % (e["TMO"], e["FW_ARGS_STR"], e["SERIAL"], e["IMG"]),
    ],
}
with open(e["RECEIPT"], "w", encoding="utf-8") as f:
    json.dump(receipt, f, indent=2, sort_keys=True)
    f.write("\n")
print("receipt: %s" % e["RECEIPT"])
PY

# ---- verdict ---------------------------------------------------------------
log "case=$CASE expect=$EXPECT classification=$CLASS qemu_exit=$RC duration_ms=$DUR_MS serial=$SERIAL receipt=$RECEIPT"
# In CI, surface the verdict as an annotation (annotations remain readable via
# api.github.com even when log/artifact hosts are unreachable from the sandbox).
# Include artifact hashes so identity evidence is inspectable without downloads.
if [ -n "${GITHUB_ACTIONS:-}" ]; then
  SERIAL_SHA="$(sha256sum "$SERIAL" 2>/dev/null | cut -d' ' -f1 || true)"
  HASHES="commit=$REPO_SHA efi_sha256=$EFI_SHA image_sha256=$IMG_SHA serial_sha256=${SERIAL_SHA:-missing} firmware_sha256=$FW_SHA"
  if [ "$CLASS" != "$EXPECT" ]; then
    echo "::error::run-case $CASE: expect=$EXPECT got=$CLASS qemu_exit=$RC duration_ms=$DUR_MS $HASHES"
    SER_ESC=$(head -c 1200 "$SERIAL" 2>/dev/null | tr '\n\r' '||' | sed 's/%/%25/g')
    QERR_ESC=$(tail -c 1600 "$QERR" 2>/dev/null | tr '\n\r' '||' | sed 's/%/%25/g')
    DBG_ESC=$(tail -c 1600 "$DBG" 2>/dev/null | tr '\n\r' '||' | sed 's/%/%25/g')
    echo "::error::run-case $CASE evidence: serial[${SER_ESC}] qemu_stderr[${QERR_ESC}] debugcon[${DBG_ESC}]"
  else
    echo "::notice::run-case $CASE: classification=$CLASS qemu_exit=$RC duration_ms=$DUR_MS $HASHES"
  fi
fi
if [ "$CLASS" != "$EXPECT" ]; then
  log "MISMATCH: expected $EXPECT, got $CLASS (see $QERR and $DBG)"
  exit 1
fi
exit 0
