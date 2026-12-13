#!/usr/bin/env python3
"""Assemble the P00-E qualification summary from collected evidence.

Reads out/qualification/{timings.env,doctor.log,receipts/*.json,...},
hashes every evidence artifact, writes:
  - out/qualification/artifact-hashes.sha256
  - out/qualification/summary.json
  - a markdown table on $GITHUB_STEP_SUMMARY (when set)

Never fails the job by itself: case expectations are enforced by
infra/run-case.sh at execution time; this only reports.
"""
from __future__ import annotations

import datetime
import glob
import hashlib
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(REPO, "out", "qualification")
os.makedirs(OUT, exist_ok=True)

EXPECT = {"success": "PASS", "fail": "FAILED", "hang": "TIMEOUT"}


def sha256_file(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def read_timings() -> dict[str, str]:
    timings: dict[str, str] = {}
    path = os.path.join(OUT, "timings.env")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    timings[k] = v
    return timings


def read_receipts() -> dict[str, dict]:
    receipts: dict[str, dict] = {}
    for rp in sorted(glob.glob(os.path.join(OUT, "receipts", "*.json"))):
        name = os.path.basename(rp)
        try:
            with open(rp, encoding="utf-8") as f:
                r = json.load(f)
            receipts[r.get("case", name)] = r
        except (OSError, ValueError) as e:
            receipts[name] = {"error": str(e)}
    return receipts


def doctor_result() -> str:
    path = os.path.join(OUT, "doctor.log")
    if not os.path.exists(path):
        return "NOT_RUN"
    result = "UNKNOWN"
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("doctor_result="):
                result = line.strip().split("=", 1)[1]
    return result


def collect_hashes() -> dict[str, str]:
    patterns = [
        "infra/Cargo.lock",
        "infra/target/x86_64-unknown-none/release/fixture-freestanding",
        "infra/target/x86_64-unknown-uefi/release/*.efi",
        "out/qualification/doctor.log",
        "out/qualification/freestanding.readelf.txt",
        "out/qualification/uefi.*.txt",
        "out/qualification/serial-*.log",
        "out/qualification/debugcon-*.log",
        "out/qualification/qemu-*.stderr",
        "out/qualification/esp-*.img",
        "out/qualification/mkimage-*.log",
        "out/qualification/receipts/*.json",
    ]
    hashes: dict[str, str] = {}
    for pat in patterns:
        for p in sorted(glob.glob(os.path.join(REPO, pat))):
            digest = sha256_file(p)
            if digest:
                hashes[os.path.relpath(p, REPO)] = digest
    return hashes


def main() -> int:
    timings = read_timings()
    receipts = read_receipts()
    doc = doctor_result()
    hashes = collect_hashes()

    hashes_path = os.path.join(OUT, "artifact-hashes.sha256")
    with open(hashes_path, "w", encoding="utf-8") as f:
        for rel, digest in sorted(hashes.items()):
            f.write(f"{digest}  {rel}\n")

    cases: dict[str, dict] = {}
    for case, expect in EXPECT.items():
        r = receipts.get(case)
        if r is None:
            cases[case] = {"expect": expect, "classification": "NOT_RUN"}
        else:
            cases[case] = {
                "expect": expect,
                "classification": r.get("classification", "UNKNOWN"),
                "qemu_exit_code": r.get("qemu_exit_code"),
                "duration_ms": r.get("duration_ms"),
                "timed_out": r.get("timed_out"),
                "efi_sha256": (r.get("artifact_hashes") or {}).get("efi_sha256"),
                "image_sha256": (r.get("artifact_hashes") or {}).get("image_sha256"),
                "serial_sha256": (r.get("artifact_hashes") or {}).get("serial_sha256"),
                "firmware_sha256": r.get("firmware_sha256"),
                "receipt": f"receipts/{case}.json",
            }

    cases_ok = all(c["classification"] == c["expect"] for c in cases.values())
    rcs_ok = all(v == "0" for k, v in timings.items() if k.endswith("_rc"))
    doctor_ok = doc == "OK"
    overall = "PASS" if (cases_ok and rcs_ok and doctor_ok) else "FAIL"

    env_sha = os.environ.get("GITHUB_SHA") or ""
    if not env_sha:
        import subprocess

        env_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO, text=True
        ).strip()

    run_id = os.environ.get("GITHUB_RUN_ID", "")
    run_url = ""
    server = os.environ.get("GITHUB_SERVER_URL", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if server and repo and run_id:
        run_url = f"{server}/{repo}/actions/runs/{run_id}"

    def as_int(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    summary = {
        "schema_version": 1,
        "phase": "P00-E",
        "scope": "infrastructure fixture — NOT the ArenaOS kernel",
        "commit_sha": env_sha,
        "run": {
            "id": run_id,
            "number": os.environ.get("GITHUB_RUN_NUMBER", ""),
            "attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
            "url": run_url,
            "ref": os.environ.get("GITHUB_REF", ""),
        },
        "cache_hit": timings.get("cache_hit"),
        "cache_state": {
            "true": "hit",
            "false": "hit(stale-key)",
        }.get(timings.get("cache_hit", ""), "miss"),
        "timings": {
            "bootstrap_1_ms": as_int(timings.get("bootstrap_1_ms")),
            "bootstrap_2_ms": as_int(timings.get("bootstrap_2_ms")),
            "doctor_ms": as_int(timings.get("doctor_ms")),
            "compile_freestanding_cold_ms": as_int(timings.get("compile_freestanding_cold_ms")),
            "compile_freestanding_warm_ms": as_int(timings.get("compile_freestanding_warm_ms")),
            "compile_uefi_cold_ms": as_int(timings.get("compile_uefi_cold_ms")),
            "compile_uefi_warm_ms": as_int(timings.get("compile_uefi_warm_ms")),
            "guest_success_ms": as_int(timings.get("guest_success_ms")),
            "guest_fail_ms": as_int(timings.get("guest_fail_ms")),
            "guest_hang_ms": as_int(timings.get("guest_hang_ms")),
        },
        "step_return_codes": {k: v for k, v in timings.items() if k.endswith("_rc")},
        "lock_drift": timings.get("lock_drift"),
        "doctor_result": doc,
        "cases": cases,
        "artifact_hashes_path": "out/qualification/artifact-hashes.sha256",
        "n_artifacts_hashed": len(hashes),
        "overall": overall,
        "generated_utc": datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
    }

    summary_path = os.path.join(OUT, "summary.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write("\n")

    lines = [
        "## P00-E qualification summary",
        "",
        f"- **overall:** {overall}",
        f"- **commit:** `{env_sha}`"
        + (f" ([run]({run_url}))" if run_url else ""),
        f"- **doctor:** {doc}",
        f"- **cache_hit:** {summary['cache_hit']}",
        f"- **lock_drift:** {summary['lock_drift']}",
        f"- **artifacts hashed:** {len(hashes)} → `artifact-hashes.sha256`",
        "",
        "| step | ms |",
        "| --- | ---: |",
    ]
    for k, v in summary["timings"].items():
        lines.append(f"| {k} | {v if v is not None else 'NOT_RUN'} |")
    lines += [
        "",
        "| case | expect | classification | qemu exit | duration ms |",
        "| --- | --- | --- | ---: | ---: |",
    ]
    for case, c in cases.items():
        lines.append(
            f"| {case} | {c['expect']} | {c['classification']} "
            f"| {c.get('qemu_exit_code', '-')} | {c.get('duration_ms', '-')} |"
        )
    md = "\n".join(lines) + "\n"

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as f:
            f.write(md)

    # Annotations: the only evidence channel reachable from sandboxes that
    # block results-receiver / blob-storage hosts (see docs/BUILD-ENVIRONMENT.md).
    if os.environ.get("GITHUB_ACTIONS"):
        def enc(text: str) -> str:
            return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

        if overall != "PASS":
            # Include the full doctor report on failure (it is small).
            doctor_text = ""
            dpath = os.path.join(OUT, "doctor.log")
            if os.path.exists(dpath):
                with open(dpath, encoding="utf-8", errors="replace") as f:
                    doctor_text = f.read().strip()
            msg = (
                f"P00-E overall={overall} doctor={doc} "
                f"cases=" + ",".join(f"{c}:{v['classification']}" for c, v in cases.items())
            )
            if doctor_text:
                msg += "\n--- doctor.log ---\n" + doctor_text
            print(f"::error::{enc(msg)}")
        else:
            print(
                f"::notice::P00-E overall=PASS commit={env_sha} "
                f"cache={summary['cache_state']} doctor={doc} "
                f"artifacts_hashed={len(hashes)} "
                "timings_ms="
                + ",".join(f"{k}={v}" for k, v in summary["timings"].items() if v is not None)
            )

    print(md)
    print(f"summary: {summary_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
