#!/usr/bin/env python3
"""Emit a gate summary's verdict and evidence as a few GitHub annotations.

GitHub keeps only a small number of annotations per step, so this emits at
most four *combined* annotations rather than one per case:

1. `gate`        overall verdict, mode, commit, case count, duration;
2. `cases`       every case's family, classification, status and hashes;
3. `boot-lines`  the loaders' own `ARENAOS-BOOT*` lines, plus any QEMU
                 stderr tail, for every case (this is what explains a
                 failure when the job log is unreachable);
4. `gate-reason` every failure reason and budget violation.

The gate's own exit code decides the job; this only reports.
"""

import json
import sys

MAX_BODY = 60000


def load(path):
    try:
        with open(path) as handle:
            return json.load(handle)
    except OSError as exc:
        print(f"::warning title=gate::cannot read {path}: {exc}")
    except ValueError as exc:
        print(f"::warning title=gate::invalid JSON in {path}: {exc}")
    return None


def annotate(level, title, message):
    body = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{level} title={title}::{body[:MAX_BODY]}")


def main(argv):
    if len(argv) < 2:
        print("usage: annotate-gate.py <summary.json>", file=sys.stderr)
        return 2
    summary = load(argv[1])
    if summary is None:
        return 0

    overall = summary.get("overall", "MISSING")
    cases = summary.get("cases", [])

    annotate(
        "notice" if overall == "PASS" else "error",
        "gate",
        "overall=%s phase=%s mode=%s commit=%s cases=%d duration_ms=%s"
        % (
            overall,
            summary.get("phase"),
            summary.get("mode"),
            str(summary.get("commit_sha"))[:12],
            len(cases),
            summary.get("duration_ms"),
        ),
    )

    rows = []
    for case in cases:
        rows.append(
            "%s: %s %s status=%s timeout=%s %sms image=%s loader=%s serial=%s"
            % (
                case.get("id"),
                case.get("family"),
                case.get("classification"),
                case.get("actual_status"),
                case.get("timed_out"),
                case.get("duration_ms"),
                str(case.get("image_sha256"))[:12],
                str(case.get("loader_sha256"))[:12],
                str(case.get("serial_sha256"))[:12],
            )
        )
    annotate("notice", "cases", "\n".join(rows))

    boot = []
    for case in cases:
        for line in case.get("boot_lines") or []:
            boot.append(f"{case.get('id')}: {line}")
        err = (case.get("qemu_stderr_tail") or "").strip()
        if err:
            boot.append(f"{case.get('id')}: qemu-stderr: {err}")
    if boot:
        annotate("notice", "boot-lines", "\n".join(boot))
    else:
        annotate(
            "notice",
            "boot-lines",
            "no loader output and no QEMU diagnostics recorded for any case",
        )

    reasons = list(summary.get("failure_reasons", [])) + list(
        summary.get("budget_violations", [])
    )
    if reasons:
        annotate("error", "gate-reason", "\n".join(f"- {r}" for r in reasons))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
