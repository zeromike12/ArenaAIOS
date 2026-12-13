#!/usr/bin/env bash
set -euo pipefail

# Bounded negative regression tests for infra/classify.sh.
#
# Proves that incorrect, missing, mismatched or mistimed guest evidence is
# rejected by the verdict logic (host-side, <1s, no QEMU required). These
# tests do NOT replace guest execution: the qualification workflows still run
# real QEMU/OVMF boots and feed their real exit codes and serial logs through
# classify.sh via run-case.sh.

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS_N=0
FAIL_N=0

mkserial() { printf '%b' "$2" > "$TMP/$1"; }

# CRLF serials, exactly as the fixtures emit them.
mkserial success_crlf   'P00E-FIXTURE-PASS case=success\r\n'
mkserial success_lf     'P00E-FIXTURE-PASS case=success\n'
mkserial fail_crlf      'P00E-FIXTURE-FAIL case=fail\r\n'
mkserial hang_crlf      'P00E-FIXTURE-HANG case=hang\r\n'
mkserial panic_crlf     'P00E-FIXTURE-PANIC\r\n'
mkserial empty          ''
mkserial wrong_marker   'P00E-FIXTURE-PASS case=wrong\r\n'
mkserial prefixed       'xP00E-FIXTURE-PASS case=success\r\n'
mkserial mixed_noise    'noise line\r\nP00E-FIXTURE-HANG case=hang\r\nmore noise\r\n'

check() { # <desc> <case> <rc> <serial-name> <want-classification>
  local desc="$1" c="$2" rc="$3" ser="$4" want="$5" got
  got="$("$DIR/classify.sh" "$c" "$rc" "$TMP/$ser")"
  if [ "$got" = "$want" ]; then
    PASS_N=$((PASS_N + 1))
    printf 'ok   %-58s -> %s\n' "$desc" "$got"
  else
    FAIL_N=$((FAIL_N + 1))
    printf 'FAIL %-58s want=%s got=%s\n' "$desc" "$want" "$got"
  fi
}

match() { # <desc> <classification> <expect> <want-run-case-exit 0|1>
  local desc="$1" cls="$2" exp="$3" want="$4" rc=0
  [ "$cls" = "$exp" ] || rc=1
  if [ "$rc" -eq "$want" ]; then
    PASS_N=$((PASS_N + 1))
    printf 'ok   %-58s -> exit %s\n' "$desc" "$rc"
  else
    FAIL_N=$((FAIL_N + 1))
    printf 'FAIL %-58s want-exit=%s got-exit=%s\n' "$desc" "$want" "$rc"
  fi
}

echo "== positive classifications (correct evidence accepted) =="
check "success: rc33 + exact CRLF marker"            success 33 success_crlf PASS
check "success: rc33 + LF-only marker (normalization)" success 33 success_lf   PASS
check "fail: rc35 + exact marker"                    fail    35 fail_crlf    FAILED
check "hang: rc124 + exact marker"                   hang   124 hang_crlf    TIMEOUT
check "panic: rc63 + panic marker"                   success 63 panic_crlf   PANIC
check "hang: marker among noise lines"               hang   124 mixed_noise  TIMEOUT

echo "== negative: missing markers rejected =="
check "rc33 but serial empty"                        success 33 empty        UNEXPECTED
check "rc35 but serial empty"                        fail    35 empty        UNEXPECTED
check "rc124 firmware-only timeout (no marker)"      hang   124 empty        UNEXPECTED
check "rc63 but no panic marker"                     success 63 empty        UNEXPECTED
check "serial file missing entirely"                 success 33 missing.log  UNEXPECTED

echo "== negative: incorrect markers rejected =="
check "rc33 wrong marker text"                       success 33 wrong_marker UNEXPECTED
check "rc33 fail marker on success case"             success 33 fail_crlf    UNEXPECTED
check "rc35 success marker on fail case"             fail    35 success_crlf  UNEXPECTED
check "rc124 success marker (wrong guest hung)"      hang   124 success_crlf  UNEXPECTED
check "marker as substring/prefix does not match"    success 33 prefixed     UNEXPECTED

echo "== negative: wrong exit status rejected =="
check "rc0 with success marker"                      success  0 success_crlf UNEXPECTED
check "rc124 on success case never counts as TIMEOUT" success 124 success_crlf UNEXPECTED
check "rc137 unrelated kill with hang marker"        hang   137 hang_crlf    UNEXPECTED
check "rc139 qemu crash with hang marker"            hang   139 hang_crlf    UNEXPECTED
check "rc33 on hang case"                            hang    33 success_crlf UNEXPECTED
check "rc63 on hang case (guest panicked)"           hang    63 panic_crlf   PANIC
check "rc35 on success case"                         success 35 fail_crlf    UNEXPECTED

echo "== expectation matching (run-case verdict semantics) =="
match "PANIC rejected for fail expectation"          PANIC       FAILED    1
match "UNEXPECTED rejected for hang expectation"     UNEXPECTED  TIMEOUT   1
match "PASS rejected for fail expectation"           PASS        FAILED    1
match "TIMEOUT accepted for hang expectation"        TIMEOUT     TIMEOUT   0
match "FAILED accepted for fail expectation"         FAILED      FAILED    0
match "UNEXPECTED rejected for success expectation"  UNEXPECTED  PASS      1

echo
printf 'classify regression: %s passed, %s failed\n' "$PASS_N" "$FAIL_N"
[ "$FAIL_N" -eq 0 ] || exit 1
exit 0
