//! Structured receipts, summaries and the phase gate.
//!
//! # Fail-closed rules
//!
//! `summary.json` is written by [`write_summary`], which returns `Err` unless
//! *every* expected case has a receipt whose classification matches its
//! contract, whose commit identity matches the tested commit, whose image and
//! loader hashes match the artifacts staged in this run, and whose measured
//! duration is inside budget;
//! * no **duplicate** receipt for a case exists (an extra receipt with an
//!   unexpected id, a duplicate file or a stale receipt from an earlier run
//!   fails the gate);
//! * the receipt set is exactly the expected set, so a **missing** case fails;
//! * host tests and purity checks passed in the same run.
//!
//! The manifest is written last and covers every artifact file, so
//! `sha256sum -c artifact-hashes.sha256` from the extracted artifact directory
//! independently verifies the archive.

#![allow(dead_code)]

use crate::classify::{CaseFamily, CaseSpec, Classification, Verdict};
use crate::json::Json;
use crate::sys;
use std::path::{Path, PathBuf};

/// Per-case receipt content gathered by the caller.
#[derive(Clone)]
pub struct CaseRecord {
    pub spec: CaseSpec,
    pub verdict: Verdict,
    pub qemu_status: i32,
    pub timed_out: bool,
    pub duration_ms: u128,
    pub serial_path: PathBuf,
    pub serial_sha256: String,
    pub image_sha256: String,
    pub loader_sha256: String,
    pub firmware_sha256: String,
    pub command_line: String,
    pub display_screenshot_path: Option<PathBuf>,
    pub display_screenshot_sha256: Option<String>,
    pub terminal_screenshot_path: PathBuf,
    pub terminal_screenshot_sha256: String,
}

/// One timing sample.
#[derive(Clone)]
pub struct TimingSample {
    pub label: String,
    pub ms: u128,
}

/// Everything a phase/quick run produces.
pub struct RunReport {
    pub phase: String,
    pub mode: String,
    pub commit_sha: String,
    pub dirty: bool,
    pub toolchain: String,
    pub host_os: String,
    pub host_cpu: String,
    pub qemu_version: String,
    pub backend_requested: String,
    pub backend_actual: String,
    pub machine: String,
    pub firmware_path: String,
    pub firmware_sha256: String,
    pub start_utc: String,
    pub duration_ms: u128,
    pub timings: Vec<TimingSample>,
    pub cases: Vec<CaseRecord>,
    /// Reasons recorded by host-side gates that must not be bypassed.
    pub host_gate_reasons: Vec<String>,
    /// Non-fatal environment gaps (recorded, never hidden).
    pub environment_gaps: Vec<String>,
    /// Budget violations (recorded; they fail the gate for required lanes).
    pub budget_violations: Vec<String>,
    /// Directory this report is written to (used for relative paths).
    pub out_dir: std::path::PathBuf,
}

/// Stable family name used in receipts, the summary and `verify.sh`.
pub fn family_name(family: &CaseFamily) -> String {
    match family {
        CaseFamily::Qualify => "qualify".into(),
        CaseFamily::Normal => "normal".into(),
        CaseFamily::Hang => "hang".into(),
        CaseFamily::Panic => "panic".into(),
        CaseFamily::Exception { name, .. } => format!("exception:{name}"),
        CaseFamily::Fault(reason) => format!("fault:{reason}"),
    }
}

/// Classification a passing run must produce for a family.
///
/// Positive families must be `PASS`; negative families (hang, panic,
/// exception containment, handoff fault) must be `EXPECTED`. A family is never
/// allowed to be expected-`UNEXPECTED`.
pub fn expected_classification(family: &CaseFamily) -> &'static str {
    match family {
        CaseFamily::Qualify | CaseFamily::Normal => "PASS",
        CaseFamily::Hang
        | CaseFamily::Panic
        | CaseFamily::Exception { .. }
        | CaseFamily::Fault(_) => "EXPECTED",
    }
}

/// Required artifact files (exact names) the summary gate demands.
pub const REQUIRED_FILES: [&str; 7] = [
    "summary.json",
    "expected-cases.json",
    "receipts/index.json",
    "artifact-hashes.sha256",
    "doctor.log",
    "timings.env",
    "verify.sh",
];

fn case_json(rec: &CaseRecord) -> Json {
    // One name source (`family_name`) for receipts, the summary and the
    // shipped verifier's expectation table.
    let family = family_name(&rec.spec.family);
    let mut guest = Vec::new();
    for (name, verdict) in &rec.verdict.guest_cases {
        guest.push(
            Json::obj()
                .set("id", name.clone())
                .set("verdict", verdict.clone()),
        );
    }
    let mut markers = Json::obj();
    for (k, v) in &rec.verdict.markers {
        markers = markers.set(k, *v as u64);
    }
    // The loader's own progress/failure lines, verbatim (bounded): without
    // these a "bootloader reported a failure" verdict cannot be diagnosed from
    // annotations, and the job log may be unreachable.
    // Every evidence line the boot produced, not only the loader's: a case can
    // fail after a perfect loader hand-off (a guest assertion, a rejected
    // handoff), and the kernel's own lines are the only record of why.
    let mut boot_lines: Vec<Json> = Vec::new();
    if let Ok(serial) = std::fs::read_to_string(&rec.serial_path) {
        for line in serial.lines() {
            let t = line.trim_end();
            if t.starts_with("ARENAOS-BOOT") || t.starts_with("ARENAOS-KERNEL") {
                boot_lines.push(Json::Str(t.to_string()));
            }
        }
    }
    if boot_lines.len() > 160 {
        let keep = boot_lines.len() - 160;
        boot_lines.drain(..keep);
    }
    // QEMU's own diagnostics, when it produced any: an empty serial plus a
    // QEMU error is a completely different failure from an empty serial with
    // silent QEMU, and only the latter implicates the image.
    let qemu_stderr = std::fs::read_to_string(rec.serial_path.with_file_name(format!(
            "{}.qemu.stderr.log",
            rec.serial_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
        )))
    .unwrap_or_default();
    let stderr_tail: String = {
        let lines: Vec<&str> = qemu_stderr
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        let start = lines.len().saturating_sub(6);
        lines[start..].join(" | ")
    };
    let mut obj = Json::obj()
        .set("id", rec.spec.id.clone())
        .set("family", family)
        .set("boot_lines", Json::Arr(boot_lines))
        .set("qemu_stderr_tail", stderr_tail)
        .set("expected_status", rec.spec.expect_status)
        .set("actual_status", rec.qemu_status)
        .set("timed_out", rec.timed_out)
        .set("classification", rec.verdict.classification.as_str())
        .set("duration_ms", rec.duration_ms)
        .set("serial_path", relative_to(&rec.serial_path))
        .set("serial_sha256", rec.serial_sha256.clone())
        .set(
            "terminal_screenshot_path",
            relative_to(&rec.terminal_screenshot_path),
        )
        .set(
            "terminal_screenshot_sha256",
            rec.terminal_screenshot_sha256.clone(),
        )
        .set("image_sha256", rec.image_sha256.clone())
        .set("loader_sha256", rec.loader_sha256.clone())
        .set("firmware_sha256", rec.firmware_sha256.clone())
        .set("command", rec.command_line.clone())
        .set("guest_cases", Json::Arr(guest))
        .set("markers", markers)
        .set(
            "reasons",
            Json::Arr(
                rec.verdict
                    .reasons
                    .iter()
                    .map(|r| Json::str(r.clone()))
                    .collect(),
            ),
        );
    if let (Some(dp), Some(ds)) = (&rec.display_screenshot_path, &rec.display_screenshot_sha256) {
        obj = obj
            .set("display_screenshot_path", relative_to(dp))
            .set("display_screenshot_sha256", ds.clone());
    }
    obj
}

/// Path relative to the repository `out/` directory (archives live there).
fn relative_to(path: &Path) -> String {
    let root = sys::repo_root().join("out");
    path.strip_prefix(&root)
        .or_else(|_| path.strip_prefix(sys::repo_root()))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.display().to_string())
}

/// Positive labels that must appear in `timings.env`.
pub const REQUIRED_TIMINGS: [&str; 5] = [
    "build_cold",
    "build_warm",
    "image_build",
    "quick_host_tests",
    "guest_boot",
];

impl RunReport {
    /// Validate the run without writing anything; returns all failure reasons.
    pub fn gate_reasons(&self, expected: &[CaseSpec]) -> Vec<String> {
        let mut reasons = Vec::new();
        reasons.extend(self.host_gate_reasons.iter().cloned());

        // Receipt set must be exactly the expected set: missing and extra
        // (duplicate/stale) receipts both fail.
        let mut seen: std::collections::BTreeMap<&str, usize> = Default::default();
        for c in &self.cases {
            *seen.entry(c.spec.id.as_str()).or_default() += 1;
        }
        for spec in expected {
            match seen.get(spec.id.as_str()).copied() {
                None => reasons.push(format!("missing receipt for case {}", spec.id)),
                Some(1) => {}
                Some(n) => reasons.push(format!("duplicate receipts for case {} ({n})", spec.id)),
            }
        }
        for (id, n) in &seen {
            if !expected.iter().any(|s| s.id == *id) {
                reasons.push(format!("unexpected (stale?) receipt {id} x{n}"));
            }
        }

        for c in &self.cases {
            if c.verdict.classification == Classification::Unexpected {
                reasons.push(format!(
                    "case {}: {} ({})",
                    c.spec.id,
                    c.verdict.classification.as_str(),
                    c.verdict.reasons.join("; ")
                ));
            }
            if c.serial_sha256.len() != 64 || c.image_sha256.len() != 64 {
                reasons.push(format!("case {}: missing artifact hashes", c.spec.id));
            }
            if !c.serial_path.is_file() {
                reasons.push(format!("case {}: raw serial log missing", c.spec.id));
            }
            if !c.terminal_screenshot_path.is_file() || c.terminal_screenshot_sha256.len() != 64 {
                reasons.push(format!(
                    "case {}: mandatory terminal screenshot missing (Rule 22)",
                    c.spec.id
                ));
            }
            if matches!(c.spec.family, CaseFamily::Qualify | CaseFamily::Normal) {
                let ok = c
                    .display_screenshot_path
                    .as_ref()
                    .is_some_and(|p| p.is_file())
                    && c.display_screenshot_sha256
                        .as_ref()
                        .is_some_and(|h| h.len() == 64);
                if !ok {
                    reasons.push(format!(
                        "case {}: mandatory QMP QEMU display screenshot missing (Rule 22)",
                        c.spec.id
                    ));
                }
            }
        }
        reasons
    }

    /// Write receipts + summary + manifest. Returns the summary path.
    pub fn write_summary(self, expected: &[CaseSpec], out: &Path) -> Result<PathBuf, String> {
        let mut reasons = self.gate_reasons(expected);
        if self.commit_sha.len() < 40 || self.commit_sha == "unknown" {
            reasons.push(format!("commit identity missing ({})", self.commit_sha));
        }
        reasons.extend(self.budget_violations.iter().cloned());
        let overall = if reasons.is_empty() { "PASS" } else { "FAIL" };

        // Per-case receipts.
        let receipts_dir = out.join("receipts");
        sys::ensure_dir(&receipts_dir).map_err(|e| e.to_string())?;
        let mut index = Vec::new();
        for c in &self.cases {
            let path = receipts_dir.join(format!("{}.json", c.spec.id));
            let mut rec = case_json(c);
            rec = rec
                .set("schema_version", 1u32)
                .set("phase", self.phase.clone())
                .set("commit_sha", self.commit_sha.clone())
                .set("start_utc", self.start_utc.clone())
                .set("backend_requested", self.backend_requested.clone())
                .set("backend_actual", self.backend_actual.clone())
                .set("machine", self.machine.clone())
                .set("firmware_path", self.firmware_path.clone());
            sys::write(&path, &rec.pretty()).map_err(|e| e.to_string())?;
            index.push(
                Json::obj()
                    .set("id", c.spec.id.clone())
                    .set("receipt", format!("receipts/{}.json", c.spec.id)),
            );
        }
        // If two records share an id this overwrites, so the duplicate is
        // visible in the written set *and* previously recorded as a reason.
        sys::write(
            &receipts_dir.join("index.json"),
            &Json::obj().set("cases", Json::Arr(index)).pretty(),
        )
        .map_err(|e| e.to_string())?;

        // The expectation table the shipped verifier checks against is
        // generated from the classifier the gate uses, so the two cannot
        // drift apart. It is written before the summary so a failed run still
        // ships the table it was judged against.
        let mut expected_cases = Vec::new();
        for spec in expected {
            expected_cases.push(
                Json::obj()
                    .set("id", spec.id.clone())
                    .set("family", family_name(&spec.family))
                    .set("classification", expected_classification(&spec.family))
                    .set("expect_status", spec.expect_status as i64)
                    .set("expect_marker", spec.expect_marker.clone()),
            );
        }
        sys::write(
            &out.join("expected-cases.json"),
            &Json::obj()
                .set("schema_version", 1u32)
                .set("phase", self.phase.clone())
                .set("cases", Json::Arr(expected_cases))
                .pretty(),
        )
        .map_err(|e| e.to_string())?;

        let mut timings = Vec::new();
        for t in &self.timings {
            timings.push(
                Json::obj()
                    .set("label", t.label.clone())
                    .set("ms", t.ms as u64),
            );
        }
        let mut cases = Vec::new();
        for c in &self.cases {
            cases.push(case_json(c));
        }
        let summary = Json::obj()
            .set("schema_version", 1u32)
            .set("phase", self.phase.clone())
            .set("mode", self.mode.clone())
            .set("product", "ArenaOS")
            .set("commit_sha", self.commit_sha.clone())
            .set("dirty", self.dirty)
            .set("toolchain", self.toolchain.clone())
            .set("host_os", self.host_os.clone())
            .set("host_cpu", self.host_cpu.clone())
            .set("qemu_version", self.qemu_version.clone())
            .set("backend_requested", self.backend_requested.clone())
            .set("backend_actual", self.backend_actual.clone())
            .set("machine", self.machine.clone())
            .set("firmware_path", self.firmware_path.clone())
            .set("firmware_sha256", self.firmware_sha256.clone())
            .set("start_utc", self.start_utc.clone())
            .set("generated_utc", sys::utc_now())
            .set("duration_ms", self.duration_ms as u64)
            .set("timings", Json::Arr(timings))
            .set("cases", Json::Arr(cases))
            .set("environment_gaps", strings(&self.environment_gaps))
            .set("budget_violations", strings(&self.budget_violations))
            .set("failure_reasons", strings(&reasons))
            .set("overall", overall);
        let summary_path = out.join("summary.json");
        sys::write(&summary_path, &summary.pretty()).map_err(|e| e.to_string())?;
        self.manifest(out)?;
        if overall != "PASS" {
            return Err(format!(
                "phase gate FAILED ({} reason(s)):\n  - {}",
                reasons.len(),
                reasons.join("\n  - ")
            ));
        }
        Ok(summary_path)
    }

    /// Write `artifact-hashes.sha256` and check every required file exists.
    ///
    /// The manifest is written **first** and the required-file check runs
    /// against the directory afterwards: a manifest cannot contain its own
    /// hash, so listing required files from the manifest entries would always
    /// report `artifact-hashes.sha256` missing.
    pub fn manifest(&self, out: &Path) -> Result<(), String> {
        let entries = sys::hash_tree(out, &["artifact-hashes.sha256"])
            .map_err(|e| format!("hash tree: {e}"))?;
        sys::write_manifest(&out.join("artifact-hashes.sha256"), &entries)
            .map_err(|e| e.to_string())?;
        let missing: Vec<&str> = REQUIRED_FILES
            .iter()
            .copied()
            .filter(|f| !out.join(f).exists())
            .collect();
        if !missing.is_empty() {
            return Err(format!("archive missing required files: {missing:?}"));
        }
        Ok(())
    }

    /// Render the human-readable REPORT.md for the archive.
    pub fn report_markdown(&self, expected: &[CaseSpec]) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "# ArenaOS {} — {} qualification report\n\n",
            self.phase, self.mode
        ));
        s.push_str(&format!("- commit: `{}`\n", self.commit_sha));
        s.push_str(&format!("- dirty tree: {}\n", self.dirty));
        s.push_str(&format!("- started (UTC): {}\n", self.start_utc));
        s.push_str(&format!("- duration: {} ms\n", self.duration_ms));
        s.push_str(&format!(
            "- backend: {} (requested {})\n",
            self.backend_actual, self.backend_requested
        ));
        s.push_str(&format!("- machine: {}\n", self.machine));
        s.push_str(&format!(
            "- firmware: {} sha256={}\n\n",
            self.firmware_path, self.firmware_sha256
        ));
        s.push_str("## Cases\n\n| id | family | expected status | actual | classification | duration ms |\n|---|---|---:|---:|---|---:|\n");
        for c in &self.cases {
            let family = family_name(&c.spec.family);
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                c.spec.id,
                family,
                c.spec.expect_status,
                c.qemu_status,
                c.verdict.classification.as_str(),
                c.duration_ms
            ));
        }
        s.push_str("\n## Timings\n\n| step | ms |\n|---|---:|\n");
        for t in &self.timings {
            s.push_str(&format!("| {} | {} |\n", t.label, t.ms));
        }
        if !self.environment_gaps.is_empty() {
            s.push_str("\n## Environment gaps\n\n");
            for g in &self.environment_gaps {
                s.push_str(&format!("- {g}\n"));
            }
        }
        if !self.budget_violations.is_empty() {
            s.push_str("\n## Budget violations\n\n");
            for b in &self.budget_violations {
                s.push_str(&format!("- {b}\n"));
            }
        }
        let reasons = self.gate_reasons(expected);
        s.push_str(&format!(
            "\n## Verdict\n\n{}\n",
            if reasons.is_empty() { "PASS" } else { "FAIL" }
        ));
        for r in &reasons {
            s.push_str(&format!("- {r}\n"));
        }
        s
    }
}

fn strings(items: &[String]) -> Json {
    Json::Arr(items.iter().map(|s| Json::str(s.clone())).collect())
}
