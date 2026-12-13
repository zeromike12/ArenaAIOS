#!/usr/bin/env bash
set -euo pipefail

# Pure verdict classifier for P00-E guest cases.
#
# Host-testable WITHOUT QEMU (see infra/test-classify.sh) so the verdict logic
# itself is under bounded negative regression tests. Guest execution remains
# the authoritative qualification mechanism: run-case.sh feeds this script the
# REAL QEMU exit status and the REAL raw serial log from the boot.
#
# usage: infra/classify.sh <success|fail|hang> <qemu_exit_code> <serial_file>
#
# Prints exactly one of: PASS FAILED TIMEOUT PANIC UNEXPECTED
#
# Rules (fail closed):
#   PASS      case=success, rc=33,      exact line 'P00E-FIXTURE-PASS case=success'
#   FAILED    case=fail,    rc=35,      exact line 'P00E-FIXTURE-FAIL case=fail'
#   TIMEOUT   case=hang,    rc=124 (our outer timeout fired), exact line
#             'P00E-FIXTURE-HANG case=hang' — the marker proves the intended
#             guest actually began execution before the timeout.
#   PANIC     rc=63,        exact line 'P00E-FIXTURE-PANIC'
#   UNEXPECTED everything else: wrong exit status, missing or incorrect
#             marker, firmware-only timeout (rc 124 without the hang marker),
#             QEMU crash, unrelated process kill (rc 137), rc 0, ...
#
# Serial lines are matched as WHOLE LINES after CR removal (fixtures emit
# CRLF); `grep -qxF` is fixed-string, so markers can never match by substring.

CASE="${1:?usage: classify.sh <case> <qemu_exit_code> <serial_file>}"
RC="${2:?usage: classify.sh <case> <qemu_exit_code> <serial_file>}"
SERIAL="${3:?usage: classify.sh <case> <qemu_exit_code> <serial_file>}"

case "$CASE" in
  success) EXPECT_MARKER='P00E-FIXTURE-PASS case=success' ;;
  fail)    EXPECT_MARKER='P00E-FIXTURE-FAIL case=fail' ;;
  hang)    EXPECT_MARKER='P00E-FIXTURE-HANG case=hang' ;;
  *) echo "UNEXPECTED"; exit 0 ;;
esac
PANIC_MARKER='P00E-FIXTURE-PANIC'

if [ ! -f "$SERIAL" ]; then
  echo "UNEXPECTED"
  exit 0
fi

NORM="$(tr -d '\r' < "$SERIAL" 2>/dev/null || true)"
has_line() { printf '%s\n' "$NORM" | grep -qxF -- "$1"; }

if [ "$RC" = "124" ]; then
  # Only the intentional hang case counts as TIMEOUT, and only when its
  # marker proves the guest started. A firmware-only timeout (no marker) or
  # a timeout of the wrong case is UNEXPECTED.
  if [ "$CASE" = "hang" ] && has_line "$EXPECT_MARKER"; then
    echo "TIMEOUT"
  else
    echo "UNEXPECTED"
  fi
  exit 0
fi

case "$RC" in
  33)
    if [ "$CASE" = "success" ] && has_line "$EXPECT_MARKER"; then
      echo "PASS"
    else
      echo "UNEXPECTED"
    fi
    ;;
  35)
    if [ "$CASE" = "fail" ] && has_line "$EXPECT_MARKER"; then
      echo "FAILED"
    else
      echo "UNEXPECTED"
    fi
    ;;
  63)
    if has_line "$PANIC_MARKER"; then
      echo "PANIC"
    else
      echo "UNEXPECTED"
    fi
    ;;
  *)
    echo "UNEXPECTED"
    ;;
esac
exit 0
