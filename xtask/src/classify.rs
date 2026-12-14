//! Guest verdict classification (fail closed).
//!
//! Inputs: the **real QEMU exit status** and the **real raw serial log** of a
//! boot. Nothing here is synthetic at run time; the host tests below exercise
//! the same function with fabricated inputs to prove the negative cases.
//!
//! # Expected case table
//!
//! | Case | Expected serial evidence | Expected QEMU status |
//! | --- | --- | --- |
//! | `qualify` | 13 guest test cases, all PASS, then `ARENAOS-KERNEL-TESTPASS` | 33 |
//! | `normal` | not terminated by the guest; `ARENAOS-KERNEL-IDLE`, no TESTPASS/TESTFAIL/exit markers | 124 (runner stops it) |
//! | `hang` | `ARENAOS-KERNEL-HANG`, deliberately no ending | 124 |
//! | `panic` | `ARENAOS-KERNEL-PANIC`, no TESTPASS | 63 |
//! | `fault:tampered_handoff` | `ARENAOS-KERNEL-REJECT reason=bad-magic`, no TESTPASS | 63 |
//! | `fault:bad-version` | `... reason=bad-version` | 63 |
//! | `fault:bad-size` | `... reason=bad-size` | 63 |
//! | `fault:bad-flags` | `... reason=bad-flags` | 63 |
//! | `fault:behavior_forced_normal` | `... reason=behavior-not-qualify` | 63 |
//!
//! Anything else is `UNEXPECTED` and can never pass. Contradictory markers
//! (for example a TESTPASS *and* a TESTFAIL, or a PASS for a case that also
//! emitted FAIL), duplicate markers, missing markers and wrong exit statuses
//! are all rejected.

use arena_abi::marker;
use std::collections::BTreeMap;

/// Outcome options, in increasing severity for reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Classification {
    /// Expected positive outcome observed.
    Pass,
    /// Expected negative outcome observed (intentional failure, timeout,
    /// panic or rejection).
    Expected,
    /// Evidence does not match the case's contract.
    Unexpected,
}

impl Classification {
    pub fn as_str(&self) -> &'static str {
        match self {
            Classification::Pass => "PASS",
            Classification::Expected => "EXPECTED",
            Classification::Unexpected => "UNEXPECTED",
        }
    }
}

/// One expected case.
#[derive(Debug, Clone)]
pub struct CaseSpec {
    /// Case id used in receipts and the summary.
    pub id: String,
    /// Evidence family.
    pub family: CaseFamily,
    /// Exit status the runner must observe *before* classification.
    pub expect_status: i32,
    /// Marker that must be present as a whole line.
    pub expect_marker: String,
    /// Marker that must NOT be present (contradiction detection).
    pub forbid_markers: Vec<String>,
    /// For `qualify`: the exact guest test set.
    pub guest_tests: Vec<String>,
    /// Guest VM RAM size in MiB (default 256; 512 for `q512`).
    pub mem_mb: u32,
}

/// Evidence family of a case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaseFamily {
    /// Guest qualification image: all tests must pass and the kernel must
    /// report TESTPASS.
    Qualify,
    /// Normal product image: interrupt-driven resident idle with live timer
    /// ticks, kernel-owned CR3, bounded heap, and no test terminators.
    Normal,
    /// Deliberate hang (`IF = 0`).
    Hang,
    /// Explicit panic.
    Panic,
    /// Deliberate unrecoverable CPU exception containment (`x0` fatal `#UD`,
    /// `x1` hardware `#DF` with IST1 stack switch, `x2` stack guard `#PF`).
    Exception {
        /// Expected architectural vector (`6` for `#UD`, `8` for `#DF`, `14` for `#PF`).
        vector: u8,
        /// Stable exception name token (`invalid-opcode`, `double-fault`, `page-fault`).
        name: String,
        /// Require `ist_active=1` proving hardware IST stack switch occurred.
        require_ist: bool,
        /// Optional exact interrupted `rsp` hex string (`0x...`) expected.
        expect_fault_rsp: Option<String>,
        /// Optional exact hardware error-code hex string (`0x...`) expected.
        expect_error: Option<String>,
        /// Require a non-zero hex `cr2` faulting linear address (`#PF`).
        require_nonzero_cr2: bool,
    },
    /// Handoff fault injection with a specific rejection reason.
    Fault(String),
}

/// Result of classifying one boot.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub classification: Classification,
    pub reasons: Vec<String>,
    /// Per guest test case: `Some(PASS|FAIL)` from evidence.
    pub guest_cases: BTreeMap<String, String>,
    pub markers: BTreeMap<String, usize>,
}

/// Normalise a serial log: strip CR, drop empty trailing whitespace.
pub fn normalise(serial: &str) -> Vec<&str> {
    serial
        .split('\n')
        .map(|l| l.trim_end_matches('\r').trim_end_matches(' '))
        .collect()
}

/// Extract the value of a whitespace-delimited `key=value` token from a line.
fn field_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    for tok in line.split_whitespace().skip(1) {
        if let Some(rest) = tok.strip_prefix(key) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val);
            }
        }
    }
    None
}

/// Return all lines whose leading token equals `marker`.
fn marker_lines<'a>(lines: &[&'a str], marker: &str) -> Vec<&'a str> {
    lines
        .iter()
        .copied()
        .filter(|l| {
            *l == marker
                || (l.starts_with(marker)
                    && l.as_bytes()
                        .get(marker.len())
                        .map(|b| *b == b' ')
                        .unwrap_or(false))
        })
        .collect()
}

/// Count whole-line occurrences of `marker` (exact line or line prefix
/// followed by a space, so `... <name> detail` matches `... <name>`).
pub fn count_line(lines: &[&str], marker: &str) -> usize {
    marker_lines(lines, marker).len()
}

/// Parse `ARENAOS-TEST-BEGIN/PASS/FAIL` lines.
///
/// Grammar (strict; anything else is not a test line):
///
/// ```text
/// ARENAOS-TEST-BEGIN test=<name>
/// ARENAOS-TEST-PASS  test=<name> detail=<text>
/// ARENAOS-TEST-FAIL  test=<name> detail=<text>
/// ```
///
/// Returns `(name -> Vec<kind>)` where kind is `"begin"`, `"pass"`, `"fail"`.
/// A line whose marker is present but whose `test=` field is missing or empty
/// is recorded against the name `"<malformed>"`, so it surfaces as unexpected
/// evidence rather than being silently dropped.
pub fn guest_test_lines(lines: &[&str]) -> BTreeMap<String, Vec<&'static str>> {
    const MALFORMED: &str = "<malformed>";
    let mut map: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
    for line in lines {
        // The prefixes are the *same single literals* the guest writes, so the
        // grammar is shared by construction rather than by convention.
        let mut matched = false;
        for (prefix, kind) in [
            (marker::TEST_BEGIN_PREFIX, "begin"),
            (marker::TEST_PASS_PREFIX, "pass"),
            (marker::TEST_FAIL_PREFIX, "fail"),
        ] {
            let Some(rest) = line.strip_prefix(prefix) else {
                continue;
            };
            let name = rest
                .split_whitespace()
                .next()
                .filter(|name| !name.is_empty())
                .unwrap_or(MALFORMED);
            map.entry(name.to_string()).or_default().push(kind);
            matched = true;
            break;
        }
        if matched {
            continue;
        }
        for (bare, kind) in [
            (marker::TEST_BEGIN, "begin"),
            (marker::TEST_PASS, "pass"),
            (marker::TEST_FAIL, "fail"),
        ] {
            if line.starts_with(bare) {
                map.entry(MALFORMED.to_string()).or_default().push(kind);
                break;
            }
        }
    }
    map
}

/// Classify one boot against its expected case.
pub fn classify(spec: &CaseSpec, qemu_status: i32, serial: &str) -> Verdict {
    let lines = normalise(serial);
    let mut reasons = Vec::new();
    let mut markers = BTreeMap::new();
    for m in [
        marker::KERNEL_ENTRY,
        marker::KERNEL_HANDOFF,
        marker::KERNEL_REJECT,
        marker::KERNEL_PANIC,
        marker::KERNEL_EXCEPTION,
        marker::KERNEL_TESTPASS,
        marker::KERNEL_TESTFAIL,
        marker::KERNEL_HANG,
        marker::KERNEL_IDLE,
        marker::KERNEL_HEARTBEAT,
        marker::TEST_BEGIN,
        marker::TEST_PASS,
        marker::TEST_FAIL,
        marker::BOOT_FAIL,
    ] {
        markers.insert(m.to_string(), count_line(&lines, m));
    }
    let guest = guest_test_lines(&lines);
    let mut guest_cases: BTreeMap<String, String> = BTreeMap::new();

    // ---- shared: exit status must match the case contract ---------------
    if qemu_status != spec.expect_status {
        reasons.push(format!(
            "qemu status {qemu_status} != expected {}",
            spec.expect_status
        ));
    }

    // ---- shared: required and forbidden whole-line markers --------------
    if count_line(&lines, &spec.expect_marker) == 0 {
        reasons.push(format!("missing marker {:?}", spec.expect_marker));
    }
    for forbidden in &spec.forbid_markers {
        if count_line(&lines, forbidden) > 0 {
            reasons.push(format!("forbidden marker {forbidden:?} present"));
        }
    }

    // ---- shared: the kernel really ran after ExitBootServices ------------
    if count_line(&lines, marker::KERNEL_ENTRY) != 1 {
        reasons.push("kernel entry marker not observed exactly once".into());
    }
    if count_line(&lines, marker::BOOT_SUCCESS_MARKER) != 1 {
        reasons.push("ExitBootServices success marker not observed exactly once".into());
    }
    if count_line(&lines, marker::BOOT_FAIL) > 0 {
        reasons.push("bootloader reported a failure".into());
    }

    // ---- shared: no contradictory terminators ---------------------------
    let testpass = count_line(&lines, marker::KERNEL_TESTPASS);
    let testfail = count_line(&lines, marker::KERNEL_TESTFAIL);
    if testpass > 1 || testfail > 1 {
        reasons.push("duplicate kernel test terminator".into());
    }
    if testpass > 0 && testfail > 0 {
        reasons.push("contradictory TESTPASS and TESTFAIL markers".into());
    }
    if count_line(&lines, marker::KERNEL_HANG) > 0 && count_line(&lines, marker::KERNEL_IDLE) > 0 {
        reasons.push("contradictory HANG and IDLE markers".into());
    }

    // ---- family-specific rules ------------------------------------------
    match &spec.family {
        CaseFamily::Qualify => {
            if testpass != 1 {
                reasons.push("qualification image did not report exactly one TESTPASS".into());
            }
            if testfail != 0 {
                reasons.push("qualification image reported TESTFAIL".into());
            }
            if count_line(&lines, marker::KERNEL_PANIC) > 0 {
                reasons.push("qualification image panicked".into());
            }
            if count_line(&lines, marker::KERNEL_EXCEPTION) > 0 {
                reasons.push("qualification image hit an unexpected fatal exception".into());
            }
            if count_line(&lines, marker::KERNEL_REJECT) > 0 {
                reasons.push("qualification image rejected the handoff".into());
            }
            // Exactly the planned set, each exactly once, each PASS.
            for name in &spec.guest_tests {
                match guest.get(name) {
                    None => {
                        guest_cases.insert(name.clone(), "MISSING".into());
                        reasons.push(format!("guest test {name} produced no evidence"));
                    }
                    Some(kinds) => {
                        let begins = kinds.iter().filter(|k| **k == "begin").count();
                        let passes = kinds.iter().filter(|k| **k == "pass").count();
                        let fails = kinds.iter().filter(|k| **k == "fail").count();
                        if begins != 1 {
                            reasons.push(format!("guest test {name}: begin count {begins} != 1"));
                        }
                        if passes + fails != 1 {
                            reasons.push(format!(
                                "guest test {name}: terminal count {} != 1",
                                passes + fails
                            ));
                        }
                        if passes > 0 && fails > 0 {
                            reasons.push(format!("guest test {name}: contradictory pass and fail"));
                        }
                        let verdict = if fails > 0 {
                            "FAIL"
                        } else if passes == 1 && begins == 1 {
                            "PASS"
                        } else {
                            "INCOMPLETE"
                        };
                        if verdict != "PASS" {
                            reasons.push(format!("guest test {name} -> {verdict}"));
                        }
                        guest_cases.insert(name.clone(), verdict.into());
                    }
                }
            }
            for name in guest.keys() {
                if !spec.guest_tests.iter().any(|n| n == name) {
                    reasons.push(format!("unexpected guest test evidence: {name}"));
                }
            }
        }
        CaseFamily::Normal => {
            // The product image is never supposed to terminate itself.
            for m in [
                marker::KERNEL_TESTPASS,
                marker::KERNEL_TESTFAIL,
                marker::KERNEL_HANG,
                marker::KERNEL_PANIC,
                marker::KERNEL_EXCEPTION,
                marker::KERNEL_REJECT,
                marker::TEST_BEGIN,
                marker::TEST_PASS,
                marker::TEST_FAIL,
            ] {
                if count_line(&lines, m) > 0 {
                    reasons.push(format!("normal image emitted forbidden marker {m:?}"));
                }
            }
            if !guest.is_empty() {
                reasons.push("normal image emitted guest test evidence".into());
            }
            let idle_lines = marker_lines(&lines, marker::KERNEL_IDLE);
            if idle_lines.len() != 1 {
                reasons.push(
                    "normal image did not report the resident idle state exactly once".into(),
                );
            } else {
                let idle = idle_lines[0];
                if field_value(idle, "if") != Some("1") {
                    reasons.push("normal idle marker missing interrupts-enabled (if=1)".into());
                }
                if field_value(idle, "state") != Some("interrupt-idle") {
                    reasons.push("normal idle marker missing state=interrupt-idle".into());
                }
                match field_value(idle, "cr3") {
                    Some(v) if v.starts_with("0x") && v != "0x0" && v.len() > 2 => {}
                    other => reasons.push(format!(
                        "normal idle marker missing non-zero kernel cr3 (got {other:?})"
                    )),
                }
                match field_value(idle, "heap_bytes").and_then(|v| v.parse::<u64>().ok()) {
                    Some(b) if b > 0 => {}
                    other => reasons.push(format!(
                        "normal idle marker missing positive heap_bytes (got {other:?})"
                    )),
                }
                let idle_ticks = field_value(idle, "ticks").and_then(|v| v.parse::<u64>().ok());
                let idle_mono_ns = field_value(idle, "mono_ns").and_then(|v| v.parse::<u64>().ok());
                let idle_switches =
                    field_value(idle, "switches").and_then(|v| v.parse::<u64>().ok());
                if field_value(idle, "scheduler") != Some("rr-preemptive") {
                    reasons.push("normal idle marker missing scheduler=rr-preemptive".into());
                }
                match field_value(idle, "threads").and_then(|v| v.parse::<u64>().ok()) {
                    Some(n) if n >= 2 => {}
                    other => reasons.push(format!(
                        "normal idle marker missing threads>=2 (got {other:?})"
                    )),
                }
                if !matches!(idle_mono_ns, Some(ns) if ns > 0) {
                    reasons.push("normal idle marker missing positive mono_ns=".into());
                }
                if !matches!(idle_switches, Some(sw) if sw > 0) {
                    reasons.push("normal idle marker missing positive switches=".into());
                }
                match (idle_ticks, idle_mono_ns, idle_switches) {
                    (Some(t0), Some(ns0), Some(sw0)) if t0 > 0 && ns0 > 0 && sw0 > 0 => {
                        let hb_lines = marker_lines(&lines, marker::KERNEL_HEARTBEAT);
                        if hb_lines.is_empty() {
                            reasons.push(
                                "normal image emitted no interrupt-driven heartbeat ticks".into(),
                            );
                        } else {
                            let mut prev_ticks = t0;
                            let mut prev_ns = ns0;
                            let mut prev_sw = sw0;
                            for hb in hb_lines {
                                if field_value(hb, "if") != Some("1") {
                                    reasons.push("normal heartbeat missing if=1".into());
                                }
                                match field_value(hb, "tid").and_then(|v| v.parse::<u64>().ok()) {
                                    Some(tid) if tid > 0 => {}
                                    other => reasons.push(format!(
                                        "normal heartbeat missing positive tid= (got {other:?})"
                                    )),
                                }
                                match field_value(hb, "ticks").and_then(|v| v.parse::<u64>().ok()) {
                                    Some(t) if t > prev_ticks => prev_ticks = t,
                                    Some(t) => reasons.push(format!(
                                        "normal heartbeat tick {t} did not advance past {prev_ticks}"
                                    )),
                                    None => reasons
                                        .push("normal heartbeat missing numeric ticks=".into()),
                                }
                                match field_value(hb, "mono_ns")
                                    .and_then(|v| v.parse::<u64>().ok())
                                {
                                    Some(ns) if ns > prev_ns => prev_ns = ns,
                                    Some(ns) => reasons.push(format!(
                                        "normal heartbeat mono_ns {ns} did not advance past {prev_ns}"
                                    )),
                                    None => reasons
                                        .push("normal heartbeat missing numeric mono_ns=".into()),
                                }
                                match field_value(hb, "switches")
                                    .and_then(|v| v.parse::<u64>().ok())
                                {
                                    Some(sw) if sw > prev_sw => prev_sw = sw,
                                    Some(sw) => reasons.push(format!(
                                        "normal heartbeat switches {sw} did not advance past {prev_sw}"
                                    )),
                                    None => reasons
                                        .push("normal heartbeat missing numeric switches=".into()),
                                }
                            }
                        }
                    }
                    (None, _, _) | (Some(0), _, _) => {
                        reasons.push("normal idle marker missing positive ticks=".into());
                    }
                    _ => {}
                }
            }
        }
        CaseFamily::Hang => {
            if testpass > 0 || testfail > 0 {
                reasons.push("hang image reported a test terminator".into());
            }
            if count_line(&lines, marker::KERNEL_IDLE) > 0 {
                reasons.push("hang image reported the normal idle marker".into());
            }
            if !guest.is_empty() {
                reasons.push("hang image emitted guest test evidence".into());
            }
        }
        CaseFamily::Panic => {
            if testpass > 0 {
                reasons.push("panicking image reported TESTPASS".into());
            }
            if count_line(&lines, marker::KERNEL_HANG) > 0 {
                reasons.push("panicking image reported HANG".into());
            }
        }
        CaseFamily::Exception {
            vector,
            name,
            require_ist,
            expect_fault_rsp,
            expect_error,
            require_nonzero_cr2,
        } => {
            if testpass > 0 || testfail > 0 {
                reasons.push("exception containment image reported a test terminator".into());
            }
            if count_line(&lines, marker::KERNEL_IDLE) > 0
                || count_line(&lines, marker::KERNEL_HANG) > 0
            {
                reasons.push("exception containment image reported idle/hang".into());
            }
            if !guest.is_empty() {
                reasons.push("exception containment image emitted guest test evidence".into());
            }
            let exc_lines = marker_lines(&lines, marker::KERNEL_EXCEPTION);
            if exc_lines.len() != 1 {
                reasons.push(format!(
                    "expected exactly 1 {} line, observed {}",
                    marker::KERNEL_EXCEPTION,
                    exc_lines.len()
                ));
            } else {
                let exc = exc_lines[0];
                let want_vec = vector.to_string();
                if field_value(exc, "vector") != Some(want_vec.as_str()) {
                    reasons.push(format!(
                        "exception vector {:?} != expected {}",
                        field_value(exc, "vector"),
                        vector
                    ));
                }
                if field_value(exc, "name") != Some(name.as_str()) {
                    reasons.push(format!(
                        "exception name {:?} != expected {:?}",
                        field_value(exc, "name"),
                        name
                    ));
                }
                for hex_field in ["error", "rip", "rsp", "rflags", "cr2", "handler_rsp"] {
                    match field_value(exc, hex_field) {
                        Some(v) if v.starts_with("0x") && v.len() > 2 => {}
                        other => reasons.push(format!(
                            "exception diagnostic missing hex field {hex_field} (got {other:?})"
                        )),
                    }
                }
                if *require_ist && field_value(exc, "ist_active") != Some("1") {
                    reasons.push("double-fault did not execute on dedicated IST1 stack".into());
                }
                if let Some(want_rsp) = expect_fault_rsp {
                    if field_value(exc, "rsp") != Some(want_rsp.as_str()) {
                        reasons.push(format!(
                            "double-fault interrupted rsp {:?} != expected {:?}",
                            field_value(exc, "rsp"),
                            want_rsp
                        ));
                    }
                }
                if let Some(want_err) = expect_error {
                    if field_value(exc, "error") != Some(want_err.as_str()) {
                        reasons.push(format!(
                            "exception error {:?} != expected {:?}",
                            field_value(exc, "error"),
                            want_err
                        ));
                    }
                }
                if *require_nonzero_cr2 && matches!(field_value(exc, "cr2"), None | Some("0x0")) {
                    reasons.push(format!(
                        "page-fault diagnostic missing non-zero cr2 (got {:?})",
                        field_value(exc, "cr2")
                    ));
                }
            }
            let panic_lines = marker_lines(&lines, marker::KERNEL_PANIC);
            let want_vec = vector.to_string();
            let panic_matches = panic_lines.iter().any(|l| {
                field_value(l, "source") == Some("exception")
                    && field_value(l, "vector") == Some(want_vec.as_str())
            });
            if !panic_matches {
                reasons.push(format!(
                    "expected {} source=exception vector={vector} not observed",
                    marker::KERNEL_PANIC
                ));
            }
        }
        CaseFamily::Fault(reason) => {
            if testpass > 0 || testfail > 0 {
                reasons.push("fault image ran the qualification suite".into());
            }
            if !guest.is_empty() {
                reasons.push("fault image emitted guest test evidence".into());
            }
            let want = format!("{} reason={}", marker::KERNEL_REJECT, reason);
            let seen = lines.iter().any(|l| {
                // Match the reject line with its reason token; further fields
                // (addresses, version echoes) are allowed after it.
                *l == want
                    || (l.starts_with(&want)
                        && l.as_bytes()
                            .get(want.len())
                            .map(|b| *b == b' ')
                            .unwrap_or(false))
            });
            if !seen {
                reasons.push(format!("expected rejection {want:?} not observed"));
            }
        }
    }

    let classification = if reasons.is_empty() {
        match spec.family {
            CaseFamily::Qualify | CaseFamily::Normal => Classification::Pass,
            _ => Classification::Expected,
        }
    } else {
        Classification::Unexpected
    };

    Verdict {
        classification,
        reasons,
        guest_cases,
        markers,
    }
}

/// Expected case set for the P02 phase gate.
pub fn phase_cases() -> Vec<CaseSpec> {
    let guest_tests: Vec<String> = marker::GUEST_TESTS.iter().map(|s| s.to_string()).collect();
    let qualify_forbid = vec![
        marker::KERNEL_TESTFAIL.into(),
        marker::KERNEL_PANIC.into(),
        marker::KERNEL_EXCEPTION.into(),
        marker::KERNEL_HANG.into(),
        marker::KERNEL_IDLE.into(),
    ];
    let mut cases = vec![
        CaseSpec {
            id: "q".into(),
            family: CaseFamily::Qualify,
            expect_status: 33,
            expect_marker: marker::KERNEL_TESTPASS.into(),
            forbid_markers: qualify_forbid.clone(),
            guest_tests: guest_tests.clone(),
            mem_mb: 256,
        },
        CaseSpec {
            id: "q512".into(),
            family: CaseFamily::Qualify,
            expect_status: 33,
            expect_marker: marker::KERNEL_TESTPASS.into(),
            forbid_markers: qualify_forbid,
            guest_tests,
            mem_mb: 512,
        },
    ];
    cases.push(CaseSpec {
        id: "n".into(),
        family: CaseFamily::Normal,
        expect_status: 124,
        expect_marker: marker::KERNEL_IDLE.into(),
        forbid_markers: vec![
            marker::KERNEL_TESTPASS.into(),
            marker::KERNEL_TESTFAIL.into(),
            marker::KERNEL_EXCEPTION.into(),
        ],
        guest_tests: vec![],
        mem_mb: 256,
    });
    cases.push(CaseSpec {
        id: "h".into(),
        family: CaseFamily::Hang,
        expect_status: 124,
        expect_marker: marker::KERNEL_HANG.into(),
        forbid_markers: vec![marker::KERNEL_TESTPASS.into()],
        guest_tests: vec![],
        mem_mb: 256,
    });
    cases.push(CaseSpec {
        id: "p".into(),
        family: CaseFamily::Panic,
        expect_status: 63,
        expect_marker: marker::KERNEL_PANIC.into(),
        forbid_markers: vec![marker::KERNEL_TESTPASS.into(), marker::KERNEL_HANG.into()],
        guest_tests: vec![],
        mem_mb: 256,
    });
    cases.push(CaseSpec {
        id: "x0".into(),
        family: CaseFamily::Exception {
            vector: 6,
            name: "invalid-opcode".into(),
            require_ist: false,
            expect_fault_rsp: None,
            expect_error: None,
            require_nonzero_cr2: false,
        },
        expect_status: 63,
        expect_marker: marker::KERNEL_EXCEPTION.into(),
        forbid_markers: vec![
            marker::KERNEL_TESTPASS.into(),
            marker::KERNEL_TESTFAIL.into(),
            marker::KERNEL_IDLE.into(),
            marker::KERNEL_HANG.into(),
        ],
        guest_tests: vec![],
        mem_mb: 256,
    });
    cases.push(CaseSpec {
        id: "x1".into(),
        family: CaseFamily::Exception {
            vector: 8,
            name: "double-fault".into(),
            require_ist: true,
            expect_fault_rsp: Some("0x1008000dead0000".into()),
            expect_error: None,
            require_nonzero_cr2: false,
        },
        expect_status: 63,
        expect_marker: marker::KERNEL_EXCEPTION.into(),
        forbid_markers: vec![
            marker::KERNEL_TESTPASS.into(),
            marker::KERNEL_TESTFAIL.into(),
            marker::KERNEL_IDLE.into(),
            marker::KERNEL_HANG.into(),
        ],
        guest_tests: vec![],
        mem_mb: 256,
    });
    cases.push(CaseSpec {
        id: "x2".into(),
        family: CaseFamily::Exception {
            vector: 14,
            name: "page-fault".into(),
            require_ist: false,
            expect_fault_rsp: None,
            expect_error: Some("0x2".into()),
            require_nonzero_cr2: true,
        },
        expect_status: 63,
        expect_marker: marker::KERNEL_EXCEPTION.into(),
        forbid_markers: vec![
            marker::KERNEL_TESTPASS.into(),
            marker::KERNEL_TESTFAIL.into(),
            marker::KERNEL_IDLE.into(),
            marker::KERNEL_HANG.into(),
        ],
        guest_tests: vec![],
        mem_mb: 256,
    });
    for (id, reason) in [
        ("f0", "bad-magic"),
        ("f1", "bad-version"),
        ("f2", "bad-size"),
        ("f3", "bad-flags"),
        ("f4", "behavior-not-qualify"),
    ] {
        cases.push(CaseSpec {
            id: id.into(),
            family: CaseFamily::Fault(reason.into()),
            expect_status: 63,
            expect_marker: marker::KERNEL_REJECT.into(),
            forbid_markers: vec![marker::KERNEL_TESTPASS.into()],
            guest_tests: vec![],
            mem_mb: 256,
        });
    }
    cases
}

/// Quick-lane case set: qualification + panic probe only.
#[cfg(test)]
pub fn quick_cases() -> Vec<CaseSpec> {
    let mut cases = phase_cases();
    cases.retain(|c| c.id == "q" || matches!(c.family, CaseFamily::Panic));
    cases
}

#[cfg(test)]
mod tests {
    use super::*;

    fn qualify_spec() -> CaseSpec {
        phase_cases().into_iter().next().unwrap()
    }

    fn good_serial() -> String {
        let mut s = String::new();
        s.push_str(&format!("{} stage=start image=qualify\n", marker::BOOT));
        s.push_str(&format!(
            "{} map_key=7 backend=exitbootservices\n",
            marker::BOOT_EXITOK
        ));
        s.push_str(&format!(
            "{} handoff=0xc00000 rsp=0xb18000\n",
            marker::KERNEL_ENTRY
        ));
        s.push_str(&format!(
            "{} version=1 size=256 behavior=1\n",
            marker::KERNEL_HANDOFF
        ));
        for t in marker::GUEST_TESTS {
            s.push_str(&format!("{}{}\n", marker::TEST_BEGIN_PREFIX, t));
            s.push_str(&format!("{}{} detail=ok\n", marker::TEST_PASS_PREFIX, t));
        }
        s.push_str(&format!(
            "{} passed=13 failed=0 total=13\n",
            marker::KERNEL_TESTPASS
        ));
        s
    }

    #[test]
    fn accepts_a_good_qualification_boot() {
        let v = classify(&qualify_spec(), 33, &good_serial());
        assert_eq!(v.classification, Classification::Pass, "{:?}", v.reasons);
        assert_eq!(v.guest_cases.len(), marker::GUEST_TESTS.len());
    }

    #[test]
    fn rejects_missing_test() {
        let mut s = good_serial();
        let last = marker::GUEST_TESTS[marker::GUEST_TESTS.len() - 1];
        s = s.replace(&format!("{}{}\n", marker::TEST_BEGIN_PREFIX, last), "");
        s = s.replace(
            &format!("{}{} detail=ok\n", marker::TEST_PASS_PREFIX, last),
            "",
        );
        let v = classify(&qualify_spec(), 33, &s);
        assert_eq!(v.classification, Classification::Unexpected);
        assert!(v.reasons.iter().any(|r| r.contains("no evidence")));
    }

    #[test]
    fn rejects_duplicate_test() {
        let mut s = good_serial();
        s.push_str(&format!(
            "{}framework-selfcheck detail=ok\n",
            marker::TEST_PASS_PREFIX
        ));
        let v = classify(&qualify_spec(), 33, &s);
        assert_eq!(v.classification, Classification::Unexpected);
        assert!(v.reasons.iter().any(|r| r.contains("terminal count")));
    }

    #[test]
    fn rejects_contradictory_test_markers() {
        let mut s = good_serial();
        s.push_str(&format!(
            "{}framework-selfcheck detail=bad\n",
            marker::TEST_FAIL_PREFIX
        ));
        let v = classify(&qualify_spec(), 33, &s);
        assert_eq!(v.classification, Classification::Unexpected);
        assert!(v.reasons.iter().any(|r| r.contains("contradictory")));
    }

    #[test]
    fn rejects_malformed_test_marker_without_test_field() {
        let mut s = good_serial();
        s.push_str(&format!("{} rogue-format\n", marker::TEST_PASS));
        let v = classify(&qualify_spec(), 33, &s);
        assert_eq!(v.classification, Classification::Unexpected);
        assert!(v.reasons.iter().any(|r| r.contains("<malformed>")));
    }

    #[test]
    fn rejects_testpass_and_testfail_together() {
        let mut s = good_serial();
        s.push_str(&format!("{} failed=1\n", marker::KERNEL_TESTFAIL));
        let v = classify(&qualify_spec(), 33, &s);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn rejects_wrong_exit_status() {
        for status in [0, 1, 35, 37, 63, 124] {
            let v = classify(&qualify_spec(), status, &good_serial());
            assert_eq!(
                v.classification,
                Classification::Unexpected,
                "status {status} must not pass"
            );
        }
    }

    #[test]
    fn rejects_firmware_only_output() {
        let serial = "BdsDxe: loading Boot0001\nUEFI Interactive Shell\n";
        let v = classify(&qualify_spec(), 124, serial);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn rejects_name_prefix_substring() {
        let mut s = good_serial();
        // Same marker embedded in a longer line must not count.
        s.push_str(&format!("x{} framework-selfcheck ok\n", marker::TEST_PASS));
        let v = classify(&qualify_spec(), 33, &s);
        assert_eq!(v.classification, Classification::Pass);
    }

    fn case_of(id: &str) -> CaseSpec {
        phase_cases().into_iter().find(|c| c.id == id).unwrap()
    }

    fn normal_serial() -> String {
        format!(
            "{}\n{} map_key=7 backend=exitbootservices\n{} handoff=0xc00000\n{} variant=0 fb=1 acpi=1\n{} variant=0 cr3=0x123000 heap_bytes=2097152 if=1 ticks=5 mono_ns=50000754 scheduler=rr-preemptive threads=3 switches=4 controller=pic8259 timer=pit8254 state=interrupt-idle\n{} ticks=25 mono_ns=250003771 tid=2 switches=6 if=1\n{} ticks=125 mono_ns=1250018857 tid=2 switches=8 if=1\n",
            marker::BOOT,
            marker::BOOT_EXITOK,
            marker::KERNEL_ENTRY,
            marker::KERNEL_HANDOFF,
            marker::KERNEL_IDLE,
            marker::KERNEL_HEARTBEAT,
            marker::KERNEL_HEARTBEAT
        )
    }

    #[test]
    fn accepts_normal_image_stopped_by_runner() {
        let v = classify(&case_of("n"), 124, &normal_serial());
        assert_eq!(v.classification, Classification::Pass, "{:?}", v.reasons);
    }

    #[test]
    fn normal_image_rejects_missing_interrupt_idle_or_heartbeat() {
        let parked_only = format!(
            "{}\n{} map_key=7\n{} handoff=0xc00000\n{} state=resident\n",
            marker::BOOT,
            marker::BOOT_EXITOK,
            marker::KERNEL_ENTRY,
            marker::KERNEL_IDLE
        );
        let v = classify(&case_of("n"), 124, &parked_only);
        assert_eq!(v.classification, Classification::Unexpected);

        let no_heartbeat = format!(
            "{}\n{} map_key=7\n{} handoff=0xc00000\n{} cr3=0x123000 heap_bytes=2097152 if=1 ticks=5 mono_ns=50000754 scheduler=rr-preemptive threads=3 switches=4 state=interrupt-idle\n",
            marker::BOOT,
            marker::BOOT_EXITOK,
            marker::KERNEL_ENTRY,
            marker::KERNEL_IDLE
        );
        let v = classify(&case_of("n"), 124, &no_heartbeat);
        assert_eq!(v.classification, Classification::Unexpected);

        let stuck_ticks = format!(
            "{}\n{} map_key=7\n{} handoff=0xc00000\n{} cr3=0x123000 heap_bytes=2097152 if=1 ticks=5 mono_ns=50000754 scheduler=rr-preemptive threads=3 switches=4 state=interrupt-idle\n{} ticks=5 mono_ns=50000754 tid=2 switches=4 if=1\n",
            marker::BOOT,
            marker::BOOT_EXITOK,
            marker::KERNEL_ENTRY,
            marker::KERNEL_IDLE,
            marker::KERNEL_HEARTBEAT
        );
        let v = classify(&case_of("n"), 124, &stuck_ticks);
        assert_eq!(v.classification, Classification::Unexpected);

        let no_cr3 = normal_serial().replace("cr3=0x123000 ", "");
        let v = classify(&case_of("n"), 124, &no_cr3);
        assert_eq!(v.classification, Classification::Unexpected);

        let no_sched = normal_serial().replace("scheduler=rr-preemptive ", "");
        let v = classify(&case_of("n"), 124, &no_sched);
        assert_eq!(v.classification, Classification::Unexpected);

        let stuck_switches = normal_serial().replace("switches=8", "switches=6");
        let v = classify(&case_of("n"), 124, &stuck_switches);
        assert_eq!(v.classification, Classification::Unexpected);

        let bad_tid = normal_serial().replace("tid=2", "tid=0");
        let v = classify(&case_of("n"), 124, &bad_tid);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn normal_image_must_not_emit_test_markers() {
        let mut s = normal_serial();
        s.push_str(&format!("{} framework-selfcheck\n", marker::TEST_BEGIN));
        let v = classify(&case_of("n"), 124, &s);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn normal_image_exiting_itself_fails() {
        let v = classify(&case_of("n"), 33, &normal_serial());
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn hang_requires_timeout_and_silence_after_marker() {
        let s = format!(
            "{}\n{}\n{} handoff=1\n{} variant=1 action=idle-forever\n",
            marker::BOOT,
            marker::BOOT_SUCCESS_MARKER,
            marker::KERNEL_ENTRY,
            marker::KERNEL_HANG
        );
        let v = classify(&case_of("h"), 124, &s);
        assert_eq!(
            v.classification,
            Classification::Expected,
            "{:?}",
            v.reasons
        );
        let v = classify(&case_of("h"), 0, &s);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn panic_case_requires_panic_marker() {
        let s = format!(
            "{}\n{}\n{} handoff=1\n{} source=kernel\n",
            marker::BOOT,
            marker::BOOT_SUCCESS_MARKER,
            marker::KERNEL_ENTRY,
            marker::KERNEL_PANIC
        );
        let v = classify(&case_of("p"), 63, &s);
        assert_eq!(
            v.classification,
            Classification::Expected,
            "{:?}",
            v.reasons
        );
        let v = classify(
            &case_of("p"),
            63,
            &format!(
                "{}\n{}\n{}\n",
                marker::BOOT,
                marker::BOOT_SUCCESS_MARKER,
                marker::KERNEL_ENTRY
            ),
        );
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn panic_case_rejects_testpass() {
        let s = format!(
            "{}\n{}\n{} handoff=1\n{} source=kernel\n{}\n",
            marker::BOOT,
            marker::BOOT_SUCCESS_MARKER,
            marker::KERNEL_ENTRY,
            marker::KERNEL_PANIC,
            marker::KERNEL_TESTPASS
        );
        let v = classify(&case_of("p"), 63, &s);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn fatal_exception_case_requires_structured_diagnostics_and_containment() {
        let base = format!(
            "{}\n{}\n{} handoff=1\n",
            marker::BOOT,
            marker::BOOT_SUCCESS_MARKER,
            marker::KERNEL_ENTRY
        );
        let good = format!(
            "{base}{} vector=6 name=invalid-opcode error=0x0 rip=0xe4e5120 rsp=0xe4c3f00 rflags=0x2 cs=0x8 ss=0x10 cr2=0x0 handler_rsp=0xe4c3e00 ist_active=0\n{} source=exception vector=6 name=invalid-opcode action=test-exit\n",
            marker::KERNEL_EXCEPTION,
            marker::KERNEL_PANIC
        );
        let v = classify(&case_of("x0"), 63, &good);
        assert_eq!(
            v.classification,
            Classification::Expected,
            "{:?}",
            v.reasons
        );

        // Wrong vector rejected.
        let wrong_vec = good.replace("vector=6", "vector=13");
        assert_eq!(
            classify(&case_of("x0"), 63, &wrong_vec).classification,
            Classification::Unexpected
        );
        // Wrong status (timeout / silent reset) rejected.
        assert_eq!(
            classify(&case_of("x0"), 124, &good).classification,
            Classification::Unexpected
        );
    }

    #[test]
    fn double_fault_case_requires_ist_switch_and_faulting_rsp() {
        let base = format!(
            "{}\n{}\n{} handoff=1\n",
            marker::BOOT,
            marker::BOOT_SUCCESS_MARKER,
            marker::KERNEL_ENTRY
        );
        let good = format!(
            "{base}{} vector=8 name=double-fault error=0x0 rip=0xe4e5150 rsp=0x1008000dead0000 rflags=0x2 cs=0x8 ss=0x10 cr2=0x0 handler_rsp=0xe4f5f00 ist_active=1\n{} source=exception vector=8 name=double-fault action=test-exit\n",
            marker::KERNEL_EXCEPTION,
            marker::KERNEL_PANIC
        );
        let v = classify(&case_of("x1"), 63, &good);
        assert_eq!(
            v.classification,
            Classification::Expected,
            "{:?}",
            v.reasons
        );

        // Software `int 8` / missing IST stack switch (`ist_active=0`) rejected!
        let no_ist = good.replace("ist_active=1", "ist_active=0");
        assert_eq!(
            classify(&case_of("x1"), 63, &no_ist).classification,
            Classification::Unexpected
        );
        // Normal stack rsp (not non-canonical fault rsp) rejected!
        let bad_rsp = good.replace("rsp=0x1008000dead0000", "rsp=0xe4c3f00");
        assert_eq!(
            classify(&case_of("x1"), 63, &bad_rsp).classification,
            Classification::Unexpected
        );
    }

    #[test]
    fn guard_page_fault_case_requires_pf_error_and_nonzero_cr2() {
        let base = format!(
            "{}\n{}\n{} handoff=1\n",
            marker::BOOT,
            marker::BOOT_SUCCESS_MARKER,
            marker::KERNEL_ENTRY
        );
        let good = format!(
            "{base}{} vector=14 name=page-fault error=0x2 rip=0xe4e5200 rsp=0xe4b8f00 rflags=0x2 cs=0x8 ss=0x10 cr2=0xe4a1000 handler_rsp=0xe4b8e00 ist_active=0\n{} source=exception vector=14 name=page-fault action=test-exit\n",
            marker::KERNEL_EXCEPTION,
            marker::KERNEL_PANIC
        );
        let v = classify(&case_of("x2"), 63, &good);
        assert_eq!(
            v.classification,
            Classification::Expected,
            "{:?}",
            v.reasons
        );

        let zero_cr2 = good.replace("cr2=0xe4a1000", "cr2=0x0");
        assert_eq!(
            classify(&case_of("x2"), 63, &zero_cr2).classification,
            Classification::Unexpected
        );
        let wrong_err = good.replace("error=0x2", "error=0x0");
        assert_eq!(
            classify(&case_of("x2"), 63, &wrong_err).classification,
            Classification::Unexpected
        );
    }

    #[test]
    fn fault_case_requires_exact_reason() {
        let base = format!(
            "{}\n{}\n{} handoff=1\n",
            marker::BOOT,
            marker::BOOT_SUCCESS_MARKER,
            marker::KERNEL_ENTRY
        );
        let good = format!(
            "{} reason=bad-magic version_seen=0\n",
            marker::KERNEL_REJECT
        );
        let s = format!("{base}{good}");
        let v = classify(&case_of("f0"), 63, &s);
        assert_eq!(
            v.classification,
            Classification::Expected,
            "{:?}",
            v.reasons
        );

        let wrong_reason = format!("{} reason=bad-size\n", marker::KERNEL_REJECT);
        let v = classify(&case_of("f0"), 63, &format!("{base}{wrong_reason}"));
        assert_eq!(v.classification, Classification::Unexpected);

        // Right reason, wrong case.
        let v = classify(&case_of("f2"), 63, &s);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn fault_case_rejects_suite_execution() {
        let s = format!(
            "{}\n{}\n{} handoff=1\n{} reason=bad-magic\n{}\n",
            marker::BOOT,
            marker::BOOT_SUCCESS_MARKER,
            marker::KERNEL_ENTRY,
            marker::KERNEL_REJECT,
            marker::KERNEL_TESTPASS
        );
        let v = classify(&case_of("f0"), 63, &s);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn boot_failure_marker_never_passes() {
        let mut s = good_serial();
        s.push_str(&format!("{} reason=reserve-failed\n", marker::BOOT_FAIL));
        let v = classify(&qualify_spec(), 33, &s);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn kernel_entry_marker_required_exactly_once() {
        let s = good_serial().replace(&format!("{} handoff", marker::KERNEL_ENTRY), "# handoff");
        let v = classify(&qualify_spec(), 33, &s);
        assert_eq!(v.classification, Classification::Unexpected);
    }

    #[test]
    fn quick_cases_subset_is_consistent() {
        let q = quick_cases();
        assert_eq!(q.len(), 2);
        assert!(q
            .iter()
            .all(|c| matches!(c.family, CaseFamily::Qualify | CaseFamily::Panic)));
    }

    #[test]
    fn phase_case_table_is_complete() {
        let p = phase_cases();
        assert_eq!(p.len(), 13);
        let ids: Vec<&str> = p.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            ["q", "q512", "n", "h", "p", "x0", "x1", "x2", "f0", "f1", "f2", "f3", "f4"]
        );
    }
}
