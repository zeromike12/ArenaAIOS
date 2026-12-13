#!/usr/bin/env bash
set -uo pipefail

# Independently verify a downloaded/extracted qualification artifact.
#
# usage: tools/verify-artifact.sh <extracted-artifact-dir> [full|quick]
#
# Checks, relative to the extracted directory:
#   1. required files exist (binaries, receipts, serial logs, doctor, timing);
#   2. every entry of artifact-hashes.sha256 matches via `sha256sum -c`
#      (paths in the manifest resolve from this directory);
#   3. summary.json reports overall=PASS with the expected case verdicts.
#
# Exit 0 only when everything verifies.

DIR="${1:?usage: verify-artifact.sh <extracted-artifact-dir> [full|quick]}"
MODE="${2:-full}"
case "$MODE" in full|quick) ;; *) echo "verify: bad mode: $MODE" >&2; exit 2 ;; esac

cd "$DIR" || { echo "verify: cannot cd to $DIR" >&2; exit 2; }
FAIL=0
ok()  { printf '[verify] ok: %s\n' "$*"; }
bad() { printf '[verify] FAIL: %s\n' "$*" >&2; FAIL=1; }

[ -f artifact-hashes.sha256 ] || bad "artifact-hashes.sha256 missing"
[ -f summary.json ] || bad "summary.json missing"
[ "$FAIL" -eq 0 ] || exit 1

# ---- required files --------------------------------------------------------
for f in \
  bin/fixture-freestanding bin/success.efi bin/fail.efi bin/hang.efi \
  doctor.log timings.env verify-artifact.sh \\
  product/product-summary.json product/product-hashes.sha256 product/verify-product.sh; do
  [ -f "$f" ] && ok "present: $f" || bad "missing: $f"
done

CASES=(success fail)
[ "$MODE" = "full" ] && CASES+=(hang)
for c in "${CASES[@]}"; do
  [ -f "receipts/$c.json" ] && ok "present: receipts/$c.json" || bad "missing: receipts/$c.json"
  [ -f "serial-$c.log" ] && ok "present: serial-$c.log" || bad "missing: serial-$c.log"
done

# ---- manifest --------------------------------------------------------------
if sha256sum -c --quiet artifact-hashes.sha256; then
  ok "sha256sum -c: all $(wc -l < artifact-hashes.sha256) manifest entries match"
else
  bad "sha256sum -c reported mismatches"
fi

# Verify the independently manifested genuine product evidence as well as the
# outer P00-E infrastructure archive.
if bash product/verify-product.sh product "$MODE"; then
  ok "ArenaOS product evidence verified"
else
  bad "ArenaOS product evidence verification failed"
fi

# ---- summary verdict -------------------------------------------------------
if python3 - "$MODE" <<'PY'
import json, sys
mode = sys.argv[1]
s = json.load(open("summary.json", encoding="utf-8"))
ok = True
if s.get("overall") != "PASS":
    print("[verify] FAIL: summary overall =", s.get("overall"))
    for r in s.get("failure_reasons", []):
        print("[verify]   reason:", r)
    ok = False
else:
    print("[verify] ok: summary overall=PASS mode=", s.get("mode"))
expects = {"success": "PASS", "fail": "FAILED"}
if mode == "full":
    expects["hang"] = "TIMEOUT"
for case, want in expects.items():
    got = (s.get("cases") or {}).get(case, {}).get("classification")
    if got != want:
        print(f"[verify] FAIL: case {case} classification {got} != {want}")
        ok = False
    else:
        print(f"[verify] ok: case {case} -> {got}")
sys.exit(0 if ok else 1)
PY
then
  :
else
  FAIL=1
fi

if [ "$FAIL" -eq 0 ]; then
  printf '[verify] RESULT: artifact verified (%s mode)\n' "$MODE"
  exit 0
fi
printf '[verify] RESULT: VERIFICATION FAILED\n' >&2
exit 1
