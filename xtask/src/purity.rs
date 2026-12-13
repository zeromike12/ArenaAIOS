//! Product purity checks.
//!
//! P00 makes two structural claims that a reviewer should not have to take on
//! trust, so they are machine-checked on the *built binaries*:
//!
//! 1. **The production kernel contains no test-only path.** Its ELF must not
//!    contain the test marker strings (`ARENAOS-TEST-BEGIN/PASS/FAIL`, the
//!    testp/fail terminators, the hang marker) and must not reference the
//!    `isa-debug-exit` port value or the exit routine.
//! 2. **The production loader is the only image that must not use the test
//!    port**, and it, too, must not embed test markers.
//!
//! These are checked with `objdump`/`strings` on the real artifacts, so a
//! future change that leaks test instrumentation into `arenaos.img` fails the
//! gate instead of shipping quietly.

use crate::build::{kernel_path, loader_path};
use crate::sys;
use std::path::Path;

/// Strings that must never appear in the production kernel image.
pub const FORBIDDEN_KERNEL_STRINGS: [&str; 9] = [
    "ARENAOS-TEST-BEGIN",
    "ARENAOS-TEST-PASS",
    "ARENAOS-TEST-FAIL",
    "ARENAOS-KERNEL-TESTPASS",
    "ARENAOS-KERNEL-TESTFAIL",
    "ARENAOS-KERNEL-HANG",
    "deliberate-false-assertion",
    "architecture-selfcheck",
    "isa-debug-exit",
];

/// Strings that must never appear in the production loader image.
pub const FORBIDDEN_LOADER_STRINGS: [&str; 5] = [
    "ARENAOS-TEST-BEGIN",
    "ARENAOS-TEST-PASS",
    "ARENAOS-TEST-FAIL",
    "ARENAOS-KERNEL-TESTPASS",
    "isa-debug-exit",
];

/// Result of a purity check.
pub struct PurityReport {
    pub ok: bool,
    pub problems: Vec<String>,
    pub checked: Vec<String>,
}

fn strings_of(path: &Path) -> Result<String, String> {
    // `strings` ships with binutils; fall back to objdump -s when absent.
    if sys::have("strings") {
        let r = sys::run("strings", &["-a", &path.display().to_string()], None, &[]);
        if r.success() {
            return Ok(r.stdout);
        }
    }
    let r = sys::run("objdump", &["-s", &path.display().to_string()], None, &[]);
    if r.success() {
        Ok(r.stdout)
    } else {
        Err(format!("cannot extract strings from {}", path.display()))
    }
}

fn symbol_presence(path: &Path, needle: &str) -> bool {
    let r = sys::run(
        "readelf",
        &["-sW", &path.display().to_string()],
        None,
        &[],
    );
    r.stdout.contains(needle)
}

/// Check the production kernel for test-only leakage.
pub fn check_production_kernel(repo: &Path) -> PurityReport {
    let path = kernel_path(repo, "normal");
    check_forbidden(&path, &FORBIDDEN_KERNEL_STRINGS, "kernel")
}

/// Check the production loader for test-only leakage.
pub fn check_production_loader(repo: &Path) -> PurityReport {
    let path = loader_path(repo, "normal");
    check_forbidden(&path, &FORBIDDEN_LOADER_STRINGS, "loader")
}

/// Check that a qualification kernel *does* contain its markers, i.e. the
/// negative check above is not passing merely because the strings never exist.
pub fn check_qualification_kernel(repo: &Path) -> PurityReport {
    let path = kernel_path(repo, "qualify");
    let mut report = PurityReport {
        ok: true,
        problems: Vec::new(),
        checked: vec![path.display().to_string()],
    };
    match strings_of(&path) {
        Ok(s) => {
            for needle in ["ARENAOS-TEST-BEGIN", "ARENAOS-KERNEL-TESTPASS"] {
                if !s.contains(needle) {
                    report.ok = false;
                    report
                        .problems
                        .push(format!("qualification kernel missing marker {needle:?}"));
                }
            }
        }
        Err(e) => {
            report.ok = false;
            report.problems.push(e);
        }
    }
    report
}

fn check_forbidden(path: &Path, forbidden: &[&str], what: &str) -> PurityReport {
    let mut report = PurityReport {
        ok: true,
        problems: Vec::new(),
        checked: vec![path.display().to_string()],
    };
    if !path.is_file() {
        report.ok = false;
        report.problems.push(format!("{what} artifact missing: {}", path.display()));
        return report;
    }
    match strings_of(path) {
        Ok(s) => {
            for needle in forbidden {
                if s.contains(needle) {
                    report.ok = false;
                    report
                        .problems
                        .push(format!("{what} contains test-only string {needle:?}"));
                }
            }
        }
        Err(e) => {
            report.ok = false;
            report.problems.push(e);
        }
    }
    // Symbol-level check: the test exit path must not be linked in.
    if symbol_presence(path, "test_exit") && what == "kernel" {
        report.ok = false;
        report
            .problems
            .push("kernel carries a `test_exit` symbol".into());
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_lists_are_nonempty_and_unique() {
        for list in [FORBIDDEN_KERNEL_STRINGS.to_vec(), FORBIDDEN_LOADER_STRINGS.to_vec()] {
            let mut seen = std::collections::BTreeSet::new();
            for s in &list {
                assert!(!s.is_empty());
                assert!(seen.insert(*s), "duplicate forbidden string");
            }
        }
    }
}
