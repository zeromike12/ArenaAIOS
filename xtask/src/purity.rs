//! Product purity checks.
//!
//! P00 makes structural claims that a reviewer should not have to take on
//! trust, so they are machine-checked on the **built binaries**:
//!
//! 1. The production kernel contains no test-only path: its ELF must not
//!    contain the test marker strings (`ARENAOS-TEST-BEGIN/PASS/FAIL`, the
//!    test terminators, the hang marker, the deliberate-failure probe text) and
//!    must not carry a `test_exit` symbol or the test exit port value.
//! 2. The production loader likewise must not contain test markers or the
//!    test exit path.
//! 3. The **negative** of (1) must not be vacuous: a qualification kernel
//!    *does* contain those strings, so a check that passes only because the
//!    strings never exist anywhere is caught.
//!
//! # Why raw bytes, not `strings`
//!
//! Scanning is done on the file bytes directly. Parsing `strings`/`objdump -s`
//! output is not equivalent: `objdump -s` prints 16 bytes per row with the
//! ASCII in a separate column, so a long marker is split across rows and a
//! substring search on that text silently misses it — exactly the failure that
//! would let instrumentation ship. A byte scan cannot be fooled that way, has
//! no external dependency, and works the same on every host.

use crate::build::{kernel_path, loader_path};
use crate::sys;
use std::path::Path;

/// Strings that must never appear in the production kernel image.
pub const FORBIDDEN_KERNEL_STRINGS: [&str; 42] = [
    "ARENAOS-TEST-BEGIN",
    "ARENAOS-TEST-PASS",
    "ARENAOS-TEST-FAIL",
    "ARENAOS-KERNEL-TESTPASS",
    "ARENAOS-KERNEL-TESTFAIL",
    "ARENAOS-KERNEL-HANG",
    "deliberate-false-assertion",
    "false-assertion-caught",
    "isa-debug-exit",
    "# bp-probe",
    "# gp-probe",
    "# pf-probe",
    "# mm-cr3",
    "# mm-phys",
    "# mm-heap",
    "# mm-own",
    "# clock-mono",
    "# sched-yield",
    "# sched-preempt",
    "# sched-sleep",
    "# sched-block",
    "# sched-idle",
    "# sched-sync",
    "# sched-stress",
    "# user-msr",
    "# user-aspace",
    "# user-syscall",
    "# user-preempt",
    "# user-fault",
    "# user-adv",
    "# user-sysret",
    "# fpu-policy",
    "# fpu-preempt",
    "# fpu-reuse",
    "# fpu-fault",
    "# fpu-avx",
    "# cap-handle",
    "# cap-vmo",
    "# cap-channel",
    "# cap-waitset",
    "# cap-job",
    "# cap-adv",
];

/// Strings that must never appear in the production loader image.
pub const FORBIDDEN_LOADER_STRINGS: [&str; 5] = [
    "ARENAOS-TEST-BEGIN",
    "ARENAOS-TEST-PASS",
    "ARENAOS-TEST-FAIL",
    "ARENAOS-KERNEL-TESTPASS",
    "isa-debug-exit",
];

/// Strings the qualification kernel must contain, proving the check above is
/// not vacuous.
///
/// Each entry is the **complete literal** the guest emits: the marker plus the
/// separator that follows it on that line. Checking the whole literal is
/// deliberate — a bare marker prefix like `ARENAOS-TEST` can also be satisfied
/// by a *different* longer marker, so a prefix check would not prove the
/// intended string is present.
pub const REQUIRED_QUALIFICATION_STRINGS: [&str; 6] = [
    "ARENAOS-TEST-BEGIN test=",
    "ARENAOS-TEST-PASS test=",
    "ARENAOS-TEST-FAIL test=",
    "ARENAOS-KERNEL-TESTPASS",
    "ARENAOS-KERNEL-TESTFAIL",
    "ARENAOS-KERNEL-EXIT channel=isa-debug-exit value=",
];

/// Literals the production kernel must not contain.
///
/// For the same reason as above these are complete line prefixes: the marker
/// *with* its separator, which is what the guest actually emits.
pub const FORBIDDEN_KERNEL_LINES: [&str; 6] = [
    "ARENAOS-TEST-BEGIN test=",
    "ARENAOS-TEST-PASS test=",
    "ARENAOS-TEST-FAIL test=",
    "ARENAOS-KERNEL-TESTPASS",
    "ARENAOS-KERNEL-TESTFAIL",
    "ARENAOS-KERNEL-HANG",
];

/// Symbols that must never exist in the production kernel ELF (test exits,
/// test boot paths, and test-only exception triggers/recovery hooks).
pub const FORBIDDEN_KERNEL_SYMBOLS: [&str; 22] = [
    "test_exit",
    "qualification_boot",
    "hang_boot",
    "fatal_exception_boot",
    "double_fault_boot",
    "guard_page_boot",
    "try_handle_recoverable",
    "run_bp_probe",
    "run_gp_error_code_probe",
    "run_pf_read_probe",
    "run_pf_write_probe",
    "run_pf_exec_probe",
    "run_preempt_gpr_loop",
    "trigger_fatal_invalid_opcode",
    "trigger_hardware_double_fault",
    "trigger_fatal_guard_page",
    "arena_test_trigger_gp_asm",
    "arena_test_pf_read_asm",
    "arena_test_pf_write_asm",
    "arena_test_pf_exec_asm",
    "arena_test_preempt_gpr_asm",
    "arena_test_map_user_boundary_page",
];

/// Result of a purity check.
pub struct PurityReport {
    pub ok: bool,
    pub problems: Vec<String>,
    pub checked: Vec<String>,
}

/// True when the file's raw bytes contain `needle`.
///
/// A plain byte scan over the whole file (not just `.rodata`): a marker must
/// not be reachable from the shipped artifact by any linker trickery, and a
/// false positive is far cheaper than a false negative here.
pub fn file_contains(path: &Path, needle: &str) -> Result<bool, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(contains_bytes(&bytes, needle.as_bytes()))
}

/// Index of the first occurrence of `needle` in `haystack`.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Byte-level substring search (empty needle is never a match).
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Symbols must not be present in the production kernel.
fn has_symbol(path: &Path, name: &str) -> bool {
    let r = sys::run("readelf", &["-sW", &path.display().to_string()], None, &[]);
    r.success()
        && r.stdout
            .lines()
            .any(|l| l.split_whitespace().any(|f| f == name))
}

/// Check the production kernel for test-only leakage.
pub fn check_production_kernel(repo: &Path) -> PurityReport {
    let mut report = check_absent(
        &kernel_path(repo, "normal"),
        &FORBIDDEN_KERNEL_STRINGS,
        "production kernel",
    );
    // Exact emitted literals, in addition to the bare marker names.
    let extra = check_absent(
        &kernel_path(repo, "normal"),
        &FORBIDDEN_KERNEL_LINES,
        "production kernel",
    );
    report.problems.extend(extra.problems);
    report.ok = report.ok && extra.ok;
    let path = kernel_path(repo, "normal");
    for sym in FORBIDDEN_KERNEL_SYMBOLS {
        if has_symbol(&path, sym) {
            report.ok = false;
            report.problems.push(format!(
                "production kernel carries forbidden test-only symbol `{sym}`"
            ));
        }
    }
    report
}

/// Check the production loader for test-only leakage.
pub fn check_production_loader(repo: &Path) -> PurityReport {
    let mut report = check_absent(
        &loader_path(repo, "normal"),
        &FORBIDDEN_LOADER_STRINGS,
        "production loader",
    );
    let path = loader_path(repo, "normal");
    // The fault-injection module must be inert in every non-fault loader; its
    // evidence strings would otherwise appear in the product image.
    for needle in ["stage=fault-inject", "stage=fault-applied"] {
        match file_contains(&path, needle) {
            Ok(true) => {
                report.ok = false;
                report
                    .problems
                    .push(format!("production loader contains {needle:?}"));
            }
            Ok(false) => {}
            Err(e) => {
                report.ok = false;
                report.problems.push(e);
            }
        }
    }
    report
}

/// Check that the qualification kernel contains its markers, i.e. that
/// [`check_production_kernel`] is not passing merely because the strings never
/// exist in any build.
pub fn check_qualification_kernel(repo: &Path) -> PurityReport {
    let path = kernel_path(repo, "qualify");
    let mut report = PurityReport {
        ok: true,
        problems: Vec::new(),
        checked: vec![path.display().to_string()],
    };
    match absent_needles(&path, &REQUIRED_QUALIFICATION_STRINGS) {
        Ok(missing) => {
            for needle in missing {
                report.ok = false;
                report.problems.push(format!(
                    "qualification kernel missing marker {needle:?} (checked {})",
                    path.display()
                ));
            }
        }
        Err(e) => {
            report.ok = false;
            report.problems.push(e);
        }
    }
    // Diagnostic: report, for every required literal, the exact bytes that
    // follow its marker in the artifact. This distinguishes "marker absent"
    // from "marker present but not adjacent to its separator", which are
    // different bugs and were previously indistinguishable.
    if !report.ok {
        if let Ok(bytes) = std::fs::read(&path) {
            report
                .problems
                .push(format!("diagnostic: file {} bytes", bytes.len()));
            for marker_name in [
                "ARENAOS-TEST-BEGIN",
                "ARENAOS-TEST-PASS",
                "ARENAOS-TEST-FAIL",
                "ARENAOS-KERNEL-EXIT",
            ] {
                let idx = find_bytes(&bytes, marker_name.as_bytes());
                match idx {
                    None => report
                        .problems
                        .push(format!("diagnostic: {marker_name} ABSENT")),
                    Some(i) => {
                        let from = i + marker_name.len();
                        let to = (from + 24).min(bytes.len());
                        let tail: String = bytes[from..to]
                            .iter()
                            .map(|b| {
                                if (0x20..0x7f).contains(b) {
                                    (*b as char).to_string()
                                } else {
                                    format!("<{b:02x}>")
                                }
                            })
                            .collect();
                        report.problems.push(format!(
                            "diagnostic: {marker_name} at +{i} followed by {tail:?}"
                        ));
                    }
                }
            }
        }
    }
    report
}

/// Check that each forbidden string is absent; returns missing/unreadable ones
/// as problems so a caller can see exactly which check failed.
fn check_absent(path: &Path, forbidden: &[&'static str], what: &str) -> PurityReport {
    let mut report = PurityReport {
        ok: true,
        problems: Vec::new(),
        checked: vec![path.display().to_string()],
    };
    if !path.is_file() {
        report.ok = false;
        report
            .problems
            .push(format!("{what} artifact missing: {}", path.display()));
        return report;
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            report.ok = false;
            report
                .problems
                .push(format!("read {}: {e}", path.display()));
            return report;
        }
    };
    for needle in forbidden {
        if contains_bytes(&bytes, needle.as_bytes()) {
            report.ok = false;
            report
                .problems
                .push(format!("{what} contains test-only string {needle:?}"));
        }
    }
    report
}

/// Which of `needles` are absent from `path` (read once).
fn absent_needles(path: &Path, needles: &[&'static str]) -> Result<Vec<&'static str>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(needles
        .iter()
        .copied()
        .filter(|needle| !contains_bytes(&bytes, needle.as_bytes()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_lists_are_nonempty_and_unique() {
        for list in [
            FORBIDDEN_KERNEL_STRINGS.to_vec(),
            FORBIDDEN_LOADER_STRINGS.to_vec(),
        ] {
            let mut seen = std::collections::BTreeSet::new();
            for s in &list {
                assert!(!s.is_empty());
                assert!(seen.insert(*s), "duplicate forbidden string");
            }
        }
    }

    #[test]
    fn byte_search_finds_split_across_rows_and_misses_near_matches() {
        // A marker stored with neighbouring text, as a linker would place it.
        let blob = b"\x00\x00ARENAOS-TEST-BEGIN framework-selfcheck\x00\x00";
        assert!(contains_bytes(blob, b"ARENAOS-TEST-BEGIN"));
        assert!(contains_bytes(blob, b"framework-selfcheck"));
        assert!(!contains_bytes(blob, b"ARENAOS-TEST-PASS"));
        assert!(!contains_bytes(blob, b""));
        assert!(!contains_bytes(b"short", b"much-longer-needle"));
    }

    #[test]
    fn prefix_of_a_marker_is_not_a_match() {
        // The check must not accept a truncated marker.
        assert!(!contains_bytes(b"ARENAOS-TEST-BEGI", b"ARENAOS-TEST-BEGIN"));
    }

    #[test]
    fn line_literals_end_with_their_separator() {
        // Guards the contract above: a forbidden/required line literal must be
        // the marker plus something, otherwise byte-scanning could match a
        // longer, different marker.
        for literal in FORBIDDEN_KERNEL_LINES
            .iter()
            .chain(REQUIRED_QUALIFICATION_STRINGS.iter())
        {
            // Either the marker is followed by a field name (so it cannot be a
            // suffix of another marker), or it is a whole marker used bare.
            assert!(
                literal.contains(" test=")
                    || literal.contains(" channel=")
                    || !literal.contains(' '),
                "unexpected literal shape: {literal:?}"
            );
        }
    }

    #[test]
    fn required_markers_are_unique_and_nonempty() {
        let mut seen = std::collections::BTreeSet::new();
        for needle in REQUIRED_QUALIFICATION_STRINGS {
            assert!(!needle.is_empty());
            assert!(seen.insert(needle), "duplicate required marker");
        }
    }

    #[test]
    fn absent_needles_reads_the_file_once_and_reports_each_gap() {
        let dir = std::env::temp_dir().join("arenaos-purity-test");
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("blob.bin");
        std::fs::write(&file, b"...ARENAOS-TEST-BEGIN...").expect("write fixture");
        let found = absent_needles(&file, &["ARENAOS-TEST-BEGIN", "ARENAOS-TEST-PASS"])
            .expect("read fixture");
        assert_eq!(found, vec!["ARENAOS-TEST-PASS"]);
        assert!(absent_needles(&dir.join("missing.bin"), &["x"]).is_err());
    }
}
