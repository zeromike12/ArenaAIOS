#!/usr/bin/env python3
"""Emit a gate summary's verdict and reasons as GitHub annotations.

The product gate must explain its own failure without the job log, which
may be unreachable from a restricted network. This prints the overall
verdict, every failure reason, budget violation and per-case
classification, then exits 0 (the gate's own exit code decides the job).

Usage: annotate-gate.py <summary.json> [<expected-cases.json>]
"""

import json
import sys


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
    # Newlines and percent signs must be escaped in the workflow command.
    body = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{level} title={title}::{body}")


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
        "notice",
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
    for case in cases:
        annotate(
            "notice",
            f"case {case.get('id')}",
            "%s %s status=%s timeout=%s duration_ms=%s image=%s serial_sha256=%s"
            % (
                case.get("family"),
                case.get("classification"),
                case.get("actual_status"),
                case.get("timed_out"),
                case.get("duration_ms"),
                str(case.get("image_sha256"))[:16],
                str(case.get("serial_sha256"))[:16],
            ),
        )
    for case in cases:
        err = case.get("qemu_stderr_tail") or ""
        if err:
            annotate("error", f"qemu-stderr {case.get('id')}", err[:1500])
    for case in cases:
        lines = case.get("boot_lines") or []
        if lines:
            annotate(
                "notice",
                f"boot {case.get('id')}",
                " | ".join(lines)[:4000],
            )
    for reason in summary.get("failure_reasons", []):
        annotate("error", "gate-reason", reason)
    for violation in summary.get("budget_violations", []):
        annotate("error", "budget", violation)
    for gap in summary.get("environment_gaps", []):
        annotate("notice", "environment", gap)
    if overall != "PASS":
        annotate("error", "gate", f"overall={overall}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
