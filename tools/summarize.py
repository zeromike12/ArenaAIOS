#!/usr/bin/env python3
"""Assemble and GATE the P00-E qualification summary (fail closed).

usage: tools/summarize.py [--mode full|quick]

Reads out/qualification/{timings.env,doctor.log,receipts/*.json,...} and:
  1. validates the mandatory evidence set for the mode (exact receipt set,
     classifications, expected QEMU exit codes, commit identity, return
     codes, doctor result, lockfile stability, mandatory hashes/files);
  2. writes out/qualification/summary.json;
  3. writes out/qualification/artifact-hashes.sha256 with paths relative to
     out/qualification/ so `sha256sum -c` works from the extracted artifact
     directory (tools/verify-artifact.sh);
  4. exits 0 ONLY when overall=PASS — incomplete, inconsistent, stale or
     failed mandatory evidence exits 1 so the qualification job fails.

Artifact upload runs after this step with if: always(), so failure still
ships the evidence for debugging.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(REPO, "out", "qualification")

MODES = {
    "full": {
        "expects": {"success": ("PASS", 33), "fail": ("FAILED", 35), "hang": ("TIMEOUT", 124)},
        "timing_keys": [
            "bootstrap_1_rc", "bootstrap_2_rc", "doctor_rc",
            "compile_freestanding_cold_rc", "compile_freestanding_warm_rc",
            "compile_uefi_cold_rc", "compile_uefi_warm_rc",
            "guest_success_rc", "guest_fail_rc", "guest_hang_rc",
        ],
        "binaries": [
            "bin/fixture-freestanding", "bin/success.efi", "bin/fail.efi", "bin/hang.efi",
        ],
        "serials": ["serial-success.log", "serial-fail.log", "serial-hang.log"],
        "product_cases": ["success", "failure", "panic", "hang", "malformed", "normal"],
    },
    "quick": {
        "expects": {"success": ("PASS", 33), "fail": ("FAILED", 35)},
        "timing_keys": [
            "bootstrap_1_rc", "bootstrap_2_rc", "doctor_rc",
            "compile_freestanding_cold_rc", "compile_freestanding_warm_rc",
            "compile_uefi_cold_rc", "compile_uefi_warm_rc",
            "guest_success_rc", "guest_fail_rc",
        ],
        "binaries": [
            "bin/fixture-freestanding", "bin/success.efi", "bin/fail.efi", "bin/hang.efi",
        ],
        "serials": ["serial-success.log", "serial-fail.log"],
        "product_cases": ["success"],
    },
}

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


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


def read_receipts() -> tuple[dict[str, dict], list[str]]:
    receipts: dict[str, dict] = {}
    problems: list[str] = []
    for rp in sorted(glob_receipts()):
        stem = os.path.splitext(os.path.basename(rp))[0]
        try:
            with open(rp, encoding="utf-8") as f:
                r = json.load(f)
        except (OSError, ValueError) as e:
            problems.append(f"unreadable receipt {os.path.basename(rp)}: {e}")
            continue
        case = r.get("case")
        if case != stem:
            problems.append(f"receipt file/name mismatch: {os.path.basename(rp)} case={case!r}")
            continue
        if case in receipts:
            problems.append(f"duplicate receipt for case {case}")
            continue
        receipts[case] = r
    return receipts, problems


def glob_receipts():
    import glob

    return glob.glob(os.path.join(OUT, "receipts", "*.json"))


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
    """Hash every file under OUT with paths relative to OUT (artifact root).

    summary.json and the manifest itself are handled separately so the
    manifest always contains the hash of the FINAL summary.json.
    """
    hashes: dict[str, str] = {}
    for root, _dirs, files in os.walk(OUT):
        for name in files:
            p = os.path.join(root, name)
            rel = os.path.relpath(p, OUT)
            if rel in ("artifact-hashes.sha256", "summary.json"):
                continue
            digest = sha256_file(p)
            if digest:
                hashes[rel] = digest
    return hashes


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("full", "quick"), default="full")
    args = parser.parse_args()
    spec = MODES[args.mode]
    expects = spec["expects"]

    os.makedirs(OUT, exist_ok=True)
    reasons: list[str] = []

    timings = read_timings()
    receipts, receipt_problems = read_receipts()
    reasons.extend(receipt_problems)
    doc = doctor_result()

    # --- commit identity ---------------------------------------------------
    env_sha = os.environ.get("GITHUB_SHA") or ""
    if not env_sha:
        env_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO, text=True
        ).strip()

    # --- exact receipt set (missing + unexpected/stale both fail) ----------
    expected_names = set(expects)
    actual_names = set(receipts)
    for missing in sorted(expected_names - actual_names):
        reasons.append(f"missing receipt: {missing}")
    for extra in sorted(actual_names - expected_names):
        reasons.append(f"unexpected (stale?) receipt: {extra}")

    cases: dict[str, dict] = {}
    for case, (expect, want_exit) in expects.items():
        r = receipts.get(case)
        if r is None:
            cases[case] = {"expect": expect, "classification": "NOT_RUN"}
            continue
        entry = {
            "expect": expect,
            "classification": r.get("classification", "UNKNOWN"),
            "qemu_exit_code": r.get("qemu_exit_code"),
            "duration_ms": r.get("duration_ms"),
            "timed_out": r.get("timed_out"),
            "marker_present": r.get("marker_present"),
            "commit_sha": r.get("commit_sha"),
            "efi_sha256": (r.get("artifact_hashes") or {}).get("efi_sha256"),
            "image_sha256": (r.get("artifact_hashes") or {}).get("image_sha256"),
            "serial_sha256": (r.get("artifact_hashes") or {}).get("serial_sha256"),
            "firmware_sha256": r.get("firmware_sha256"),
            "receipt": f"receipts/{case}.json",
        }
        cases[case] = entry
        if entry["classification"] != expect:
            reasons.append(
                f"{case}: classification {entry['classification']} != expected {expect}"
            )
        if entry["qemu_exit_code"] != want_exit:
            reasons.append(
                f"{case}: qemu_exit_code {entry['qemu_exit_code']} != expected {want_exit}"
            )
        if r.get("commit_sha") != env_sha:
            reasons.append(
                f"{case}: receipt commit {r.get('commit_sha')} != run commit {env_sha}"
            )
        if not r.get("marker_present"):
            reasons.append(f"{case}: expected guest marker not present")
        ah = r.get("artifact_hashes") or {}
        for key in ("efi_sha256", "image_sha256", "serial_sha256"):
            if not SHA256_RE.match(str(ah.get(key) or "")):
                reasons.append(f"{case}: mandatory hash {key} missing/invalid")
        if not SHA256_RE.match(str(r.get("firmware_sha256") or "")):
            reasons.append(f"{case}: firmware_sha256 missing/invalid")

    # --- step return codes -------------------------------------------------
    for key in spec["timing_keys"]:
        if key not in timings:
            reasons.append(f"missing timing: {key}")
        elif timings[key] != "0":
            reasons.append(f"{key}={timings[key]} (must be 0)")
    for key, value in sorted(timings.items()):
        if key.endswith("_rc") and key not in spec["timing_keys"] and value != "0":
            reasons.append(f"{key}={value} (must be 0)")

    # --- doctor / lockfile -------------------------------------------------
    if doc != "OK":
        reasons.append(f"doctor_result={doc} (must be OK)")
    if timings.get("lock_drift") != "false":
        reasons.append(f"lock_drift={timings.get('lock_drift')!r} (must be 'false')")

    # --- product verdict is an independent mandatory gate -----------------
    product_root = os.path.join(OUT, "product")
    product_mode = args.mode
    product_cases = spec["product_cases"]
    product_expected = set(product_cases)
    product_summary_path = os.path.join(product_root, "product-summary.json")
    try:
        with open(product_summary_path, encoding="utf-8") as f:
            product_summary = json.load(f)
        if product_summary.get("overall") != "PASS" or product_summary.get("mode") != product_mode:
            reasons.append(f"product summary not PASS for {product_mode}")
        if product_summary.get("commit_sha") != env_sha:
            reasons.append("product summary commit does not match workflow commit")
        if set((product_summary.get("cases") or {}).keys()) != product_expected:
            reasons.append("product summary case set mismatch")
        verifier = subprocess.run(["bash", os.path.join(product_root, "verify-product.sh"), product_root, product_mode],
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if verifier.returncode != 0:
            reasons.append(f"product artifact verifier failed: {verifier.stdout[-2000:]}")
    except (OSError, ValueError) as e:
        reasons.append(f"product summary missing/invalid: {e}")

    product_files = ["product/product-summary.json", "product/product-hashes.sha256", "product/verify-product.sh",
                     "product/timings.env"]
    product_files += [f"product/{c}.json" for c in product_cases]
    image_labels = ["normal", "success"] if args.mode == "quick" else ["normal", "success", "failure", "panic", "hang", "malformed"]
    product_files += [f"product/images/{c}.img" for c in image_labels]
    product_files += [f"product/images/{c}.img.json" for c in image_labels]
    product_files += [f"product/bin/kernel-{c}.elf" for c in image_labels]
    product_files += ["product/bin/boot-normal.efi", "product/bin/boot-success.efi"]
    if args.mode == "full":
        product_files += ["product/bin/boot-malformed.efi"]
    for c in product_cases:
        product_files += [f"product/raw/serial-{c}.log", f"product/raw/qemu-{c}.stderr", f"product/raw/debugcon-{c}.log"]

    # --- mandatory files in this artifact ---------------------------------
    required_files = (
        spec["binaries"]
        + spec["serials"]
        + [f"receipts/{c}.json" for c in expects]
        + product_files
        + ["doctor.log", "timings.env", "summary.json", "verify-artifact.sh"]
    )
    for rel in required_files:
        if rel == "summary.json":
            continue  # written below; presence asserted by the write itself
        if not os.path.exists(os.path.join(OUT, rel)):
            reasons.append(f"missing required artifact file: {rel}")

    # --- manifest coverage (before the summary is written) -----------------
    hashes = collect_hashes()
    for rel in required_files:
        if rel == "summary.json":
            continue
        if rel not in hashes:
            reasons.append(f"not covered by manifest: {rel}")

    # --- summary + manifest ------------------------------------------------
    def as_int(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    run_id = os.environ.get("GITHUB_RUN_ID", "")
    run_url = ""
    server = os.environ.get("GITHUB_SERVER_URL", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if server and repo and run_id:
        run_url = f"{server}/{repo}/actions/runs/{run_id}"

    overall = "PASS" if not reasons else "FAIL"
    summary = {
        "schema_version": 2,
        "phase": "P00-E",
        "mode": args.mode,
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
        "timings": {k: as_int(v) for k, v in sorted(timings.items()) if k.endswith("_ms")},
        "step_return_codes": {k: v for k, v in sorted(timings.items()) if k.endswith("_rc")},
        "lock_drift": timings.get("lock_drift"),
        "doctor_result": doc,
        "cases": cases,
        "manifest_path": "artifact-hashes.sha256",
        "failure_reasons": reasons,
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

    # Hash the final summary.json now that it is written, then the manifest.
    summary_digest = sha256_file(summary_path)
    if summary_digest:
        hashes["summary.json"] = summary_digest

    hashes_path = os.path.join(OUT, "artifact-hashes.sha256")
    with open(hashes_path, "w", encoding="utf-8") as f:
        for rel, digest in sorted(hashes.items()):
            f.write(f"{digest}  {rel}\n")

    # --- report ------------------------------------------------------------
    lines = [
        f"## P00-E qualification summary ({args.mode})",
        "",
        f"- **overall:** {overall}",
        f"- **commit:** `{env_sha}`" + (f" ([run]({run_url}))" if run_url else ""),
        f"- **doctor:** {doc}",
        f"- **cache_hit:** {summary['cache_hit']}",
        f"- **lock_drift:** {summary['lock_drift']}",
        f"- **manifest entries:** {len(hashes)} → `artifact-hashes.sha256`",
    ]
    if reasons:
        lines += ["", "**Failure reasons:**", ""] + [f"- {r}" for r in reasons]
    lines += [
        "",
        "| timing | ms |",
        "| --- | ---: |",
    ]
    for k, v in summary["timings"].items():
        lines.append(f"| {k} | {v if v is not None else 'NOT_RUN'} |")
    lines += [
        "",
        "| case | expect | classification | qemu exit | marker | duration ms |",
        "| --- | --- | --- | ---: | --- | ---: |",
    ]
    for case, c in cases.items():
        lines.append(
            f"| {case} | {c['expect']} | {c['classification']} "
            f"| {c.get('qemu_exit_code', '-')} | {c.get('marker_present', '-')} "
            f"| {c.get('duration_ms', '-')} |"
        )
    md = "\n".join(lines) + "\n"

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as f:
            f.write(md)

    if os.environ.get("GITHUB_ACTIONS"):
        def enc(text: str) -> str:
            return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

        if overall != "PASS":
            msg = f"P00-E {args.mode} overall={overall} commit={env_sha}\n" + "\n".join(
                f"- {r}" for r in reasons
            )
            print(f"::error::{enc(msg)}")
        else:
            print(
                f"::notice::P00-E {args.mode} overall=PASS commit={env_sha} "
                f"cache={summary['cache_state']} doctor={doc} "
                f"manifest_entries={len(hashes)} "
                "timings_ms="
                + ",".join(f"{k}={v}" for k, v in summary["timings"].items() if v is not None)
            )

    print(md, end="")
    print(f"summary: {summary_path}", file=sys.stderr)
    if overall != "PASS":
        print(f"QUALIFICATION FAILED ({len(reasons)} reason(s))", file=sys.stderr)
        for r in reasons:
            print(f"  - {r}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
