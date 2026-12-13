#!/usr/bin/env bash
set -euo pipefail

# Run a command and append `<label>_ms` / `<label>_rc` to a timings file,
# so cold/warm provisioning, compilation and guest execution are measured
# separately and consistently (locally and in CI).
#
# usage: tools/timed.sh <label> <timings-file> [--] <command...>

LABEL="${1:?usage: timed.sh <label> <timings-file> <command...>}"
OUT="${2:?usage: timed.sh <label> <timings-file> <command...>}"
shift 2
[ "${1:-}" = "--" ] && shift
[ "$#" -ge 1 ] || { echo "timed: no command given" >&2; exit 2; }

START_NS=$(date +%s%N)
set +e
"$@"
RC=$?
set -e
END_NS=$(date +%s%N)
MS=$(( (END_NS - START_NS) / 1000000 ))

mkdir -p "$(dirname "$OUT")"
printf '%s_ms=%s\n%s_rc=%s\n' "$LABEL" "$MS" "$LABEL" "$RC" >> "$OUT"
printf '[timed] %s: %s ms (rc=%s)\n' "$LABEL" "$MS" "$RC"

exit "$RC"
