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
LOG="$(dirname "$OUT")/${LABEL}.cmd.log"
set +e
"$@" 2>&1 | tee "$LOG"
RC=${PIPESTATUS[0]}
set -e
END_NS=$(date +%s%N)
MS=$(( (END_NS - START_NS) / 1000000 ))

mkdir -p "$(dirname "$OUT")"
printf '%s_ms=%s\n%s_rc=%s\n' "$LABEL" "$MS" "$LABEL" "$RC" >> "$OUT"
printf '[timed] %s: %s ms (rc=%s)\n' "$LABEL" "$MS" "$RC"

# On failure, surface the command output tail as a CI annotation so results
# stay diagnosable when log hosts are unreachable (see BUILD-ENVIRONMENT.md).
if [ "$RC" -ne 0 ] && [ -n "${GITHUB_ACTIONS:-}" ]; then
  TAIL=$(tail -c 3000 "$LOG" 2>/dev/null | tr '\n\r' '||' | sed 's/%/%25/g')
  echo "::error::${LABEL} failed rc=${RC} log=${LOG} tail:${TAIL}"
fi

exit "$RC"
