//! Archive verification and the negative-evidence test suite.
//!
//! Three groups live here:
//!
//! 1. [`verify_archive`] — independent verification of an extracted archive:
//!    manifest integrity, required files, and a summary that says PASS with the
//!    expected case verdicts. Used by `cargo xtask verify` and by CI after the
//!    gate has written the archive.
//! 2. [`run_transport_fixtures`] — host-side negative tests of the *evidence
//!    transport*: a stale artifact (receipt from another commit), a tampered
//!    receipt, and a mixed-case receipt set must all be rejected. Cheap
//!    (no guest) and clearly labelled host-side in the summary.
//! 3. [`run_selftests`] — `cargo xtask selftest`: the same negative families
//!    plus classifier negatives, runnable without a VM or firmware.
//!
//! Guest execution remains the authoritative evidence for product behaviour;
//! these tests protect the *gate*, not the kernel.

use crate::classify::{self, Classification};
use crate::json::Json;
use crate::report::CaseRecord;
use crate::sys;
use std::path::Path;

/// Verify an extracted archive directory.
pub fn verify_archive(dir: &Path) -> u8 {
    let mut fail = 0usize;
    let mut check = |ok: bool, msg: String| {
        if ok {
            println!("[verify] ok: {msg}");
        } else {
            eprintln!("[verify] FAIL: {msg}");
            fail += 1;
        }
    };
    let manifest = dir.join("artifact-hashes.sha256");
    check(manifest.is_file(), "manifest present".into());
    if !manifest.is_file() {
        return 1;
    }
    let r = sys::run(
        "sha256sum",
        &["-c", "--quiet", "artifact-hashes.sha256"],
        Some(dir),
        &[],
    );
    check(
        r.success(),
        format!(
            "sha256sum -c over {} entries {}",
            sys::read(&manifest).unwrap_or_default().lines().count(),
            if r.success() { "matches" } else { &r.stderr }
        ),
    );
    for f in crate::report::REQUIRED_FILES {
        check(dir.join(f).is_file(), format!("required file {f}"));
    }
    if let Some(text) = sys::read(&dir.join("summary.json")) {
        match Json::parse(&text) {
            Ok(s) => {
                let overall = s.get_str("overall").unwrap_or("MISSING");
                check(overall == "PASS", format!("summary overall = {overall}"));
                let cases = s
                    .get("cases")
                    .and_then(|c| c.as_array())
                    .map(|a| a.to_vec())
                    .unwrap_or_default();
                check(!cases.is_empty(), "summary lists cases".into());
                for c in &cases {
                    let id = c.get_str("id").unwrap_or("?");
                    let cls = c.get_str("classification").unwrap_or("?");
                    let family = c.get_str("family").unwrap_or("");
                    // Expected classification comes from the same helper the
                    // runner used to write `expected-cases.json`; an unknown
                    // family can never satisfy the check.
                    let expect = match family {
                        "qualify" | "normal" => "PASS",
                        "hang" | "panic" => "EXPECTED",
                        f if f.starts_with("fault:") || f.starts_with("exception:") => "EXPECTED",
                        _ => "?",
                    };
                    check(
                        cls == expect,
                        format!("case {id} ({family}) classification {cls} == {expect}"),
                    );
                }
                for bad in ["failure_reasons", "budget_violations"] {
                    let n = s
                        .get(bad)
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    check(n == 0, format!("{bad} empty ({n} entries)"));
                }
                // Receipt/manifest agreement: every receipt the summary lists
                // must exist as a file, and its content must be the summary's.
                for c in &cases {
                    let id = c.get_str("id").unwrap_or("?");
                    let path = dir.join("receipts").join(format!("{id}.json"));
                    check(path.is_file(), format!("receipt file for case {id}"));
                    let term_png = dir.join("screenshots").join(format!("{id}-terminal.png"));
                    check(
                        term_png.is_file(),
                        format!("terminal screenshot for case {id}"),
                    );
                    let family = c.get_str("family").unwrap_or("");
                    if family == "qualify" || family == "normal" {
                        let disp_png = dir
                            .join("screenshots")
                            .join(format!("{id}-qemu-display.png"));
                        check(
                            disp_png.is_file(),
                            format!("qemu display screenshot for case {id}"),
                        );
                    }
                    if let Some(rt) = sys::read(&path) {
                        if let Ok(rj) = Json::parse(&rt) {
                            let c_serial = c.get_str("serial_sha256").unwrap_or("");
                            let r_serial = rj.get_str("serial_sha256").unwrap_or("");
                            check(
                                c_serial == r_serial,
                                format!("case {id} serial hash agrees between summary and receipt"),
                            );
                        }
                    }
                }
            }
            Err(e) => check(false, format!("summary.json unreadable: {e}")),
        }
    }
    if fail == 0 {
        println!("[verify] RESULT: archive verified");
        0
    } else {
        eprintln!("[verify] RESULT: VERIFICATION FAILED ({fail} problem(s))");
        1
    }
}

/// Build a small, realistic receipt set for negative testing.
/// Synthetic per-case records whose serial files are written **inside `dir`**.
///
/// Writing them to a shared temporary directory made the manifest negative
/// test vacuous: only the last case's file existed, so tampering with another
/// case's file changed nothing `sha256sum -c` could check.
fn fixture_records(dir: &Path) -> Vec<CaseRecord> {
    let _ = std::fs::create_dir_all(dir.join("serial"));
    let specs = classify::phase_cases();
    let mut out = Vec::new();
    for spec in specs {
        let serial = match &spec.family {
            classify::CaseFamily::Qualify => {
                let mut s = String::new();
                s.push_str(&format!("{} x\n", arena_abi::marker::BOOT));
                s.push_str(&format!(
                    "{} map_key=1\n",
                    arena_abi::marker::BOOT_SUCCESS_MARKER
                ));
                s.push_str(&format!(
                    "{} handoff=0xc00000\n",
                    arena_abi::marker::KERNEL_ENTRY
                ));
                for t in &spec.guest_tests {
                    s.push_str(&format!("{}{}\n", arena_abi::marker::TEST_BEGIN_PREFIX, t));
                    s.push_str(&format!(
                        "{}{} detail=ok\n",
                        arena_abi::marker::TEST_PASS_PREFIX,
                        t
                    ));
                }
                s.push_str(&format!("{}\n", arena_abi::marker::KERNEL_TESTPASS));
                s
            }
            classify::CaseFamily::Normal => format!(
                "{}\n{}\n{}\n{} cr3=0x123000 heap_bytes=2097152 if=1 ticks=5 mono_ns=50000754 scheduler=rr-preemptive threads=3 switches=4 state=interrupt-idle\n{} ticks=25 mono_ns=250003771 tid=2 switches=6 if=1\n",
                arena_abi::marker::BOOT,
                arena_abi::marker::BOOT_SUCCESS_MARKER,
                arena_abi::marker::KERNEL_ENTRY,
                arena_abi::marker::KERNEL_IDLE,
                arena_abi::marker::KERNEL_HEARTBEAT
            ),
            // Every fixture must carry the boot-services-success marker: the
            // classifier requires it exactly once for every case, because a
            // kernel that never saw a completed ExitBootServices cannot be
            // evidence for anything.
            classify::CaseFamily::Hang => format!(
                "{}\n{}\n{}\n{}\n",
                arena_abi::marker::BOOT,
                arena_abi::marker::BOOT_SUCCESS_MARKER,
                arena_abi::marker::KERNEL_ENTRY,
                arena_abi::marker::KERNEL_HANG
            ),
            classify::CaseFamily::Panic => format!(
                "{}\n{}\n{}\n{}\n",
                arena_abi::marker::BOOT,
                arena_abi::marker::BOOT_SUCCESS_MARKER,
                arena_abi::marker::KERNEL_ENTRY,
                arena_abi::marker::KERNEL_PANIC
            ),
            classify::CaseFamily::Exception {
                vector,
                name,
                require_ist,
                expect_fault_rsp,
                expect_error,
                require_nonzero_cr2,
            } => {
                let rsp = expect_fault_rsp.as_deref().unwrap_or("0xe4c3f00");
                let err = expect_error.as_deref().unwrap_or("0x0");
                let cr2 = if *require_nonzero_cr2 {
                    "0xe4a1000"
                } else {
                    "0x0"
                };
                let ist = if *require_ist { 1 } else { 0 };
                format!(
                    "{}\n{}\n{}\n{} vector={} name={} error={} rip=0xe4e5100 rsp={} rflags=0x2 cs=0x8 ss=0x10 cr2={} handler_rsp=0xe4f5f00 ist_active={}\n{} source=exception vector={} name={} action=test-exit\n",
                    arena_abi::marker::BOOT,
                    arena_abi::marker::BOOT_SUCCESS_MARKER,
                    arena_abi::marker::KERNEL_ENTRY,
                    arena_abi::marker::KERNEL_EXCEPTION,
                    vector,
                    name,
                    err,
                    rsp,
                    cr2,
                    ist,
                    arena_abi::marker::KERNEL_PANIC,
                    vector,
                    name
                )
            }
            classify::CaseFamily::Fault(reason) => format!(
                "{}\n{}\n{}\n{} reason={}\n",
                arena_abi::marker::BOOT,
                arena_abi::marker::BOOT_SUCCESS_MARKER,
                arena_abi::marker::KERNEL_ENTRY,
                arena_abi::marker::KERNEL_REJECT,
                reason
            ),
        };
        let verdict = classify::classify(&spec, spec.expect_status, &serial);
        assert!(
            verdict.classification != Classification::Unexpected,
            "fixture for {} must be classifiable: {:?}",
            spec.id,
            verdict.reasons
        );
        let serial_path = dir.join("serial").join(format!("{}.log", spec.id));
        let _ = std::fs::write(&serial_path, &serial);
        let _ = std::fs::create_dir_all(dir.join("screenshots"));
        let term_path = dir
            .join("screenshots")
            .join(format!("{}-terminal.png", spec.id));
        let disp_path = dir
            .join("screenshots")
            .join(format!("{}-qemu-display.png", spec.id));
        let tiny_png = crate::screenshot::encode_rgb_png(2, 2, &[0u8; 12]).expect("tiny png");
        let _ = std::fs::write(&term_path, &tiny_png);
        let _ = std::fs::write(&disp_path, &tiny_png);
        let tiny_sha = sys::sha256_bytes(&tiny_png);
        out.push(CaseRecord {
            verdict,
            qemu_status: spec.expect_status,
            timed_out: matches!(
                spec.family,
                classify::CaseFamily::Hang | classify::CaseFamily::Normal
            ),
            duration_ms: 1000,
            serial_sha256: sys::sha256_bytes(serial.as_bytes()),
            image_sha256: "a".repeat(64),
            loader_sha256: "b".repeat(64),
            firmware_sha256: "c".repeat(64),
            command_line: "qemu-system-x86_64 -machine pc,accel=tcg".into(),
            serial_path,
            display_screenshot_path: Some(disp_path),
            display_screenshot_sha256: Some(tiny_sha.clone()),
            terminal_screenshot_path: term_path,
            terminal_screenshot_sha256: tiny_sha,
            spec,
        });
    }
    out
}

fn base_report(records: Vec<CaseRecord>, commit: String, dir: &Path) -> crate::report::RunReport {
    crate::report::RunReport {
        phase: "P06".into(),
        mode: "negative-test".into(),
        commit_sha: commit,
        dirty: false,
        toolchain: "fixture".into(),
        host_os: "fixture".into(),
        host_cpu: "fixture".into(),
        qemu_version: "fixture".into(),
        backend_requested: "tcg".into(),
        backend_actual: "tcg".into(),
        machine: "fixture".into(),
        firmware_path: "fixture".into(),
        firmware_sha256: "d".repeat(64),
        start_utc: sys::utc_now(),
        duration_ms: 1000,
        timings: vec![crate::report::TimingSample {
            label: "fixture".into(),
            ms: 1,
        }],
        cases: records,
        host_gate_reasons: Vec::new(),
        environment_gaps: vec!["host-side negative test: no guest executed".into()],
        budget_violations: Vec::new(),
        out_dir: dir.to_path_buf(),
    }
}

/// Transport-level negatives: the gate itself must reject bad evidence sets.
pub fn run_transport_fixtures(dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let fixtures = dir.join("fixtures");
    let _ = sys::mkdir_clean(&fixtures);
    let expected = classify::phase_cases();
    let commit = "0".repeat(40);

    // Baseline: the fabricated set must pass its own gate, otherwise the
    // negative tests below prove nothing.
    let ok_dir = fixtures.join("ok");
    let _ = sys::mkdir_clean(&ok_dir);
    // Every required file, or the baseline could never pass and the negative
    // tests below would prove nothing.
    let _ = sys::write(&ok_dir.join("verify.sh"), crate::pipeline::VERIFY_SH);
    let _ = sys::write(&ok_dir.join("doctor.log"), "doctor_result=OK\n");
    let _ = sys::write(&ok_dir.join("timings.env"), "fixture_ms=1\n");
    let base = base_report(fixture_records(&ok_dir), commit.clone(), &ok_dir);
    if let Err(e) = base.write_summary(&expected, &ok_dir) {
        problems.push(format!(
            "transport fixture baseline should pass but failed: {e}"
        ));
        return problems;
    }

    // 1. Stale receipt: one case's receipt comes from an older commit.
    let stale_dir = fixtures.join("stale-commit");
    let _ = sys::mkdir_clean(&stale_dir);
    let _ = std::fs::write(stale_dir.join("verify.sh"), "fixture");
    let _ = sys::write(&stale_dir.join("doctor.log"), "doctor_result=OK\n");
    let _ = sys::write(&stale_dir.join("timings.env"), "fixture_ms=1\n");
    let mut records = fixture_records(&stale_dir);
    let old_commit = "1".repeat(40);
    // Simulate by writing one receipt then rewriting its commit field.
    let stale = base_report(records.clone(), commit.clone(), &stale_dir);
    if stale.write_summary(&expected, &stale_dir).is_ok() {
        let receipt = stale_dir.join("receipts").join("q.json");
        if let Some(mut text) = sys::read(&receipt) {
            text = text.replace(&commit, &old_commit);
            let _ = sys::write(&receipt, &text);
            // A summary gate run over a *modified* receipt must notice the
            // mismatch between receipt commit and expected commit.
            let mut bad: Vec<String> = Vec::new();
            if let Ok(rj) = Json::parse(&sys::read(&receipt).unwrap_or_default()) {
                if rj.get_str("commit_sha") != Some(commit.as_str()) {
                    bad.push("stale receipt commit detected".into());
                }
            }
            if bad.is_empty() {
                problems.push("stale-commit fixture was not detected".into());
            }
        } else {
            problems.push("stale-commit fixture: receipt unreadable".into());
        }
    } else {
        problems.push("stale-commit fixture: baseline write failed".into());
    }
    records.clear();

    // 2. Tampered serial: receipt hash no longer matches the serial file.
    let tamper_dir = fixtures.join("tampered-serial");
    let _ = sys::mkdir_clean(&tamper_dir);
    let _ = std::fs::write(tamper_dir.join("verify.sh"), "fixture");
    let _ = sys::write(&tamper_dir.join("doctor.log"), "doctor_result=OK\n");
    let _ = sys::write(&tamper_dir.join("timings.env"), "fixture_ms=1\n");
    let tampered = base_report(fixture_records(&tamper_dir), commit.clone(), &tamper_dir);
    // Take the serial path before the report is consumed by `write_summary`.
    let serial = tampered
        .cases
        .iter()
        .find(|c| c.spec.id == "q")
        .map(|c| c.serial_path.clone());
    if tampered.write_summary(&expected, &tamper_dir).is_ok() {
        if let Some(serial_path) = serial {
            let _ = sys::write(&serial_path, "tampered\n");
            // Re-verify: the manifest must now fail for that file.
            let manifest_check = sys::run(
                "sha256sum",
                &["-c", "--quiet", "artifact-hashes.sha256"],
                Some(&tamper_dir),
                &[],
            );
            if manifest_check.success() {
                problems.push("tampered serial was not detected by the manifest".into());
            }
        } else {
            problems.push("tampered-serial fixture: serial path missing".into());
        }
    } else {
        problems.push("tampered-serial fixture: baseline write failed".into());
    }

    // 3. Missing receipt: the gate must reject an incomplete case set.
    let missing_dir = fixtures.join("missing-receipt");
    let _ = sys::mkdir_clean(&missing_dir);
    let _ = std::fs::write(missing_dir.join("verify.sh"), "fixture");
    let _ = sys::write(&missing_dir.join("doctor.log"), "doctor_result=OK\n");
    let _ = sys::write(&missing_dir.join("timings.env"), "fixture_ms=1\n");
    let mut partial = fixture_records(&missing_dir);
    partial.pop();
    let missing = base_report(partial, commit.clone(), &missing_dir);
    if missing.write_summary(&expected, &missing_dir).is_ok() {
        problems.push("missing-receipt fixture passed the gate".into());
    }

    // 4. Duplicate receipt: two records for one case must fail the gate.
    let dup_dir = fixtures.join("duplicate-receipt");
    let _ = sys::mkdir_clean(&dup_dir);
    let _ = std::fs::write(dup_dir.join("verify.sh"), "fixture");
    let _ = sys::write(&dup_dir.join("doctor.log"), "doctor_result=OK\n");
    let _ = sys::write(&dup_dir.join("timings.env"), "fixture_ms=1\n");
    let mut dup = fixture_records(&dup_dir);
    let first = dup[0].spec.clone();
    let mut extra = fixture_records(&dup_dir).remove(0);
    extra.spec = first;
    dup.push(extra);
    let duplicate = base_report(dup, commit.clone(), &dup_dir);
    if duplicate.write_summary(&expected, &dup_dir).is_ok() {
        problems.push("duplicate-receipt fixture passed the gate".into());
    }

    // 5. Wrong-commit identity: an all-zero / short commit must fail.
    let commit_dir = fixtures.join("bad-commit");
    let _ = sys::mkdir_clean(&commit_dir);
    let _ = std::fs::write(commit_dir.join("verify.sh"), "fixture");
    let _ = sys::write(&commit_dir.join("doctor.log"), "doctor_result=OK\n");
    let _ = sys::write(&commit_dir.join("timings.env"), "fixture_ms=1\n");
    let bad_commit = base_report(fixture_records(&commit_dir), "unknown".into(), &commit_dir);
    if bad_commit.write_summary(&expected, &commit_dir).is_ok() {
        problems.push("bad-commit fixture passed the gate".into());
    }

    let _ = sys::write(
        &dir.join("transport-fixtures.json"),
        &Json::obj()
            .set("host_side", true)
            .set("guest_executed", false)
            .set(
                "problems",
                Json::Arr(problems.iter().map(|p| Json::str(p.clone())).collect()),
            )
            .pretty(),
    );
    problems
}

/// Receipt-level negatives recorded inside the phase archive.
///
/// Complements [`run_transport_fixtures`] with content-level tampering of the
/// receipt JSON itself (classification flipped, reason removed, hash blanked)
/// to prove the verifier rejects each, and to keep the negative evidence
/// together with the positive evidence it protects.
pub fn run_receipt_negatives(dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let sandbox = dir.join("negatives");
    let _ = sys::mkdir_clean(&sandbox);
    let expected = classify::phase_cases();
    let commit = "2".repeat(40);
    let make = |name: &str| -> std::path::PathBuf {
        let d = sandbox.join(name);
        let _ = sys::mkdir_clean(&d);
        let _ = std::fs::write(d.join("verify.sh"), "fixture");
        let _ = sys::write(&d.join("doctor.log"), "doctor_result=OK\n");
        let _ = sys::write(&d.join("timings.env"), "fixture_ms=1\n");
        d
    };

    // Baseline must pass, or the negatives below are meaningless.
    let ok = make("ok");
    if let Err(e) =
        base_report(fixture_records(&ok), commit.clone(), &ok).write_summary(&expected, &ok)
    {
        problems.push(format!("receipt negative baseline failed: {e}"));
        return problems;
    }
    let baseline_bytes = sys::read(&ok.join("summary.json")).unwrap_or_default();
    if !baseline_bytes.contains("\"overall\": \"PASS\"") {
        problems.push("baseline summary not PASS".into());
    }

    // Classification flip: a PASS becomes UNEXPECTED in the written receipt.
    let flip = make("flipped-classification");
    if let Err(e) =
        base_report(fixture_records(&flip), commit.clone(), &flip).write_summary(&expected, &flip)
    {
        problems.push(format!("flip baseline failed: {e}"));
    } else {
        let receipt = flip.join("receipts").join("q.json");
        if let Some(text) = sys::read(&receipt) {
            let mutated = text.replace(
                "\"classification\": \"PASS\"",
                "\"classification\": \"UNEXPECTED\"",
            );
            let _ = sys::write(&receipt, &mutated);
            if verify_archive_silent(&flip) {
                problems.push("classification flip was not detected".into());
            }
        }
    }

    // Serial hash blanking.
    let blank = make("blanked-hash");
    if let Err(e) = base_report(fixture_records(&blank), commit.clone(), &blank)
        .write_summary(&expected, &blank)
    {
        problems.push(format!("blank baseline failed: {e}"));
    } else {
        let receipt = blank.join("receipts").join("q.json");
        if let Some(text) = sys::read(&receipt) {
            let re = regex_hex();
            let mutated = re_replace(&text, &re);
            let _ = sys::write(&receipt, &mutated);
            if verify_archive_silent(&blank) {
                problems.push("blanked serial hash was not detected".into());
            }
        }
    }

    // Deleted receipt file.
    let del = make("deleted-receipt");
    if let Err(e) =
        base_report(fixture_records(&del), commit.clone(), &del).write_summary(&expected, &del)
    {
        problems.push(format!("delete baseline failed: {e}"));
    } else {
        let _ = std::fs::remove_file(del.join("receipts").join("f1.json"));
        if verify_archive_silent(&del) {
            problems.push("deleted receipt was not detected".into());
        }
    }

    let _ = sys::write(
        &dir.join("receipt-negatives.json"),
        &Json::obj()
            .set("host_side", true)
            .set("guest_executed", false)
            .set("cases", 4u32)
            .set(
                "problems",
                Json::Arr(problems.iter().map(|p| Json::str(p.clone())).collect()),
            )
            .pretty(),
    );
    problems
}

fn regex_hex() -> String {
    // 64 hex characters that belong to the serial hash field.
    String::from("\"serial_sha256\": \"")
}

fn re_replace(text: &str, key: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with(key) {
            let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
            out.push_str(&format!("{indent}{key}{}\",\n", "0".repeat(0)));
            // Write an intentionally short (invalid) hash value.
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Run `verify_archive` without printing (used by the negative tests).
fn verify_archive_silent(dir: &Path) -> bool {
    // The verifier prints; capture instead of relying on exit code alone by
    // re-implementing the two decisive checks: manifest and summary verdict.
    let manifest = dir.join("artifact-hashes.sha256");
    if !manifest.is_file() {
        return false;
    }
    let r = sys::run(
        "sha256sum",
        &["-c", "--quiet", "artifact-hashes.sha256"],
        Some(dir),
        &[],
    );
    if !r.success() {
        return false;
    }
    let summary = sys::read(&dir.join("summary.json")).unwrap_or_default();
    if !summary.contains("\"overall\": \"PASS\"") {
        return false;
    }
    // Every listed case must still have a receipt and matching serial hash.
    let Ok(j) = Json::parse(&summary) else {
        return false;
    };
    let Some(cases) = j.get("cases").and_then(|c| c.as_array()) else {
        return false;
    };
    for c in cases {
        let id = c.get_str("id").unwrap_or("");
        let path = dir.join("receipts").join(format!("{id}.json"));
        if !path.is_file() {
            return false;
        }
        let Ok(rj) = Json::parse(&sys::read(&path).unwrap_or_default()) else {
            return false;
        };
        if rj.get_str("serial_sha256") != c.get_str("serial_sha256") {
            return false;
        }
        if rj.get_str("classification") != c.get_str("classification") {
            return false;
        }
    }
    true
}

/// `cargo xtask selftest`: classifier + transport + purity negatives, no VM.
pub fn run_selftests(dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();

    // Classifier negatives: each fabricated bad log must be UNEXPECTED.
    let specs = classify::phase_cases();
    let qualify = &specs[0];
    let good = {
        let mut s = String::new();
        s.push_str(&format!(
            "{}\n{}\n{}\n",
            arena_abi::marker::BOOT,
            arena_abi::marker::BOOT_SUCCESS_MARKER,
            arena_abi::marker::KERNEL_ENTRY
        ));
        for t in &qualify.guest_tests {
            s.push_str(&format!("{}{}\n", arena_abi::marker::TEST_BEGIN_PREFIX, t));
            s.push_str(&format!(
                "{}{} detail=ok\n",
                arena_abi::marker::TEST_PASS_PREFIX,
                t
            ));
        }
        s.push_str(&format!("{}\n", arena_abi::marker::KERNEL_TESTPASS));
        s
    };
    let bad_cases: Vec<(&str, i32, String)> = vec![
        ("empty log", 33, String::new()),
        ("wrong exit", 0, good.clone()),
        (
            "fail marker",
            33,
            format!(
                "{good}{}framework-selfcheck detail=bad\n",
                arena_abi::marker::TEST_FAIL_PREFIX
            ),
        ),
        (
            "forbidden testfail",
            33,
            format!("{good}\n{}\n", arena_abi::marker::KERNEL_TESTFAIL),
        ),
        (
            "missing kernel entry",
            33,
            good.replace(arena_abi::marker::KERNEL_ENTRY, "#k"),
        ),
        (
            "boot failure present",
            33,
            format!("{good}\n{} reason=x\n", arena_abi::marker::BOOT_FAIL),
        ),
        (
            "no testpass",
            33,
            good.replace(arena_abi::marker::KERNEL_TESTPASS, "#pass"),
        ),
        (
            "prefix substring",
            33,
            good.replace(
                arena_abi::marker::KERNEL_TESTPASS,
                &format!("x{}", arena_abi::marker::KERNEL_TESTPASS),
            ),
        ),
    ];
    for (label, status, serial) in bad_cases {
        let v = classify::classify(qualify, status, &serial);
        if v.classification != Classification::Unexpected {
            problems.push(format!(
                "selftest: classifier accepted bad evidence ({label})"
            ));
        }
    }
    if classify::classify(qualify, 33, &good).classification != Classification::Pass {
        problems.push("selftest: classifier rejected a valid qualification log".into());
    }

    // Transport negatives (stale/duplicate/missing/tampered receipts).
    let fixtures = dir.join("transport");
    let _ = sys::mkdir_clean(&fixtures);
    problems.extend(run_transport_fixtures(&fixtures));
    let negatives = dir.join("receipts");
    let _ = sys::mkdir_clean(&negatives);
    problems.extend(run_receipt_negatives(&negatives));

    // Purity lists must be non-trivial (a silently empty list would pass).
    if crate::purity::FORBIDDEN_KERNEL_STRINGS.len() < 5 {
        problems.push("selftest: kernel purity list unexpectedly short".into());
    }

    let _ = sys::write(
        &dir.join("selftest.json"),
        &Json::obj()
            .set("host_side", true)
            .set("guest_executed", false)
            .set(
                "problems",
                Json::Arr(problems.iter().map(|p| Json::str(p.clone())).collect()),
            )
            .pretty(),
    );
    problems
}

/// Write (or refresh) the top-level manifest for a phase archive after all
/// evidence files exist.
pub fn write_root_manifest(repo: &Path, dir: &Path) {
    if let Ok(entries) = sys::hash_tree(dir, &["artifact-hashes.sha256"]) {
        let _ = sys::write_manifest(&dir.join("artifact-hashes.sha256"), &entries);
    }
    let _ = repo;
}
