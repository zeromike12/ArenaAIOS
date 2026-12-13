#!/usr/bin/env bash
set -euo pipefail
ROOT=${1:-out/qualification/product}
MODE=${2:-full}
case "$MODE" in full|quick) ;; *) echo "usage: verify-product.sh [product-dir] [full|quick]" >&2; exit 2;; esac
[ -d "$ROOT" ] || { echo "product evidence directory missing: $ROOT" >&2; exit 1; }
cd "$ROOT"
[ -f product-summary.json ] && [ -f product-hashes.sha256 ] || { echo 'product summary/manifest missing' >&2; exit 1; }
python3 - "$MODE" <<'PY'
import json,sys
mode=sys.argv[1]
r=json.load(open('product-summary.json',encoding='utf-8'))
if r.get('overall')!='PASS' or r.get('mode')!=mode:
    raise SystemExit(f"product summary not PASS for {mode}: overall={r.get('overall')} mode={r.get('mode')}")
expected={'success'} if mode=='quick' else {'success','failure','panic','hang','malformed','normal'}
if set(r.get('cases',{}))!=expected:
    raise SystemExit('product summary case set mismatch')
PY
sha256sum -c product-hashes.sha256
for f in verify-product.sh product-summary.json product-hashes.sha256; do [ -f "$f" ] || { echo "required product evidence missing: $f" >&2; exit 1; }; done
printf 'product evidence verified: mode=%s cases=%s\n' "$MODE" "$(python3 -c 'import json;print(",".join(json.load(open("product-summary.json"))["cases"]))')"
