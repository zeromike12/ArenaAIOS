//! Command implementations: doctor, build, run, test, accept, verify, selftest.
//!
//! # Budgets (P00, from `docs/TESTING.md`)
//!
//! | Step | Budget |
//! | --- | ---: |
//! | quick lane (warm) | 60 s |
//! | guest smoke (warm) | 90 s |
//! | phase lane (`image` mode) | 5 min |
//! | phase lane (`full` mode) | 5 min per shard |
//!
//! Exceeding a budget records a violation and fails the lane; the cause is
//! reported, never hidden.

use crate::build::{self, BuildLog};
use crate::classify::{self, CaseFamily, Classification};
use crate::env;
use crate::json::Json;
use crate::purity;
use crate::report::{CaseRecord, RunReport, TimingSample};
use crate::sys;
use crate::verify;
use crate::vm::{self, BootPlan};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

const OUT: &str = "out";
const BUDGET_QUICK_MS: u128 = 60_000;
const BUDGET_GUEST_MS: u128 = 90_000;
const BUDGET_PHASE_MS: u128 = 5 * 60_000;

fn out_dir(repo: &Path) -> PathBuf {
    repo.join(OUT)
}

fn artifact_dir(repo: &Path, lane: &str) -> PathBuf {
    out_dir(repo).join(lane)
}

fn get_flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn git_sha(repo: &Path) -> String {
    let r = sys::run("git", &["rev-parse", "HEAD"], Some(repo), &[]);
    if r.success() {
        r.stdout.trim().to_string()
    } else {
        "unknown".into()
    }
}

fn git_dirty(repo: &Path) -> bool {
    let r = sys::run("git", &["status", "--porcelain"], Some(repo), &[]);
    !r.stdout.trim().is_empty()
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

pub fn doctor() -> u8 {
    let repo = sys::repo_root();
    let report = env::inspect(&repo);
    let text = report.report();
    print!("{text}");
    let dir = artifact_dir(&repo, "doctor");
    let _ = sys::write(&dir.join("doctor.log"), &text);
    if report.ok {
        println!("doctor: OK — environment can build and boot ArenaOS");
        0
    } else {
        eprintln!("doctor: MISSING -> {}", report.missing.join(" "));
        eprintln!("doctor: provision with tools/bootstrap.sh (CI: see .github/workflows)");
        1
    }
}

// ---------------------------------------------------------------------------
// build
// ---------------------------------------------------------------------------

struct BuildOutput {
    artifacts: build::Artifacts,
    log: BuildLog,
    purity: Vec<String>,
}

fn do_build(
    repo: &Path,
    full: bool,
    timings: &mut Vec<TimingSample>,
) -> Result<BuildOutput, String> {
    let mut log = BuildLog::default();
    let mut purity_notes = Vec::new();

    let start = Instant::now();
    let normal_kernel = build::build_kernel(repo, "normal", &mut log)?;
    let normal_loader = build::build_loader(repo, "normal", &mut log)?;
    timings.push(TimingSample {
        label: "build_cold".into(),
        ms: start.elapsed().as_millis(),
    });

    let mut artifacts = build::Artifacts {
        repo_sha: git_sha(repo),
        kernels: vec![("normal".into(), normal_kernel.clone())],
        loaders: vec![("normal".into(), normal_loader.clone())],
    };

    // Product image (arenaos.img) is part of every build.
    let img_start = Instant::now();
    let image_dir = out_dir(repo).join("images");
    let product_image = image_dir.join("arenaos.img");
    vm::build_image(&normal_loader, &product_image, "ARENAOS")?;
    timings.push(TimingSample {
        label: "image_build".into(),
        ms: img_start.elapsed().as_millis(),
    });

    if full {
        let start = Instant::now();
        for kind in [
            "qualify",
            "hang",
            "panic",
            "fatalexc",
            "doublefault",
            "guardfault",
            "fault",
        ] {
            let k = build::build_kernel(repo, kind, &mut log)?;
            artifacts.kernels.push((kind.into(), k));
        }
        for kind in build::KINDS.iter().filter(|k| **k != "normal") {
            let l = build::build_loader(repo, kind, &mut log)?;
            artifacts.loaders.push(((*kind).into(), l));
        }
        timings.push(TimingSample {
            label: "build_warm".into(),
            ms: start.elapsed().as_millis(),
        });
    } else {
        timings.push(TimingSample {
            label: "build_warm".into(),
            ms: 0,
        });
    }

    // Shape checks on the real artifacts + purity of the production pair.
    let kernel_facts = build::check_kernel_elf(&normal_kernel)?;
    purity_notes.push(format!("kernel-normal: {}", kernel_facts.join(" ")));
    let loader_facts = build::check_loader_pe(&normal_loader)?;
    purity_notes.push(format!("loader-normal: {}", loader_facts.join(" ")));
    let pk = purity::check_production_kernel(repo);
    let pl = purity::check_production_loader(repo);
    // Record *what* was audited, not just the verdict: a passing purity check
    // is only meaningful if it names the file it read.
    purity_notes.push(format!(
        "purity kernel: ok={} files={:?}",
        pk.ok, pk.checked
    ));
    purity_notes.push(format!(
        "purity loader: ok={} files={:?}",
        pl.ok, pl.checked
    ));
    if !pk.ok || !pl.ok {
        return Err(format!(
            "product purity check failed: {:?} {:?}",
            pk.problems, pl.problems
        ));
    }
    if full {
        let qk = purity::check_qualification_kernel(repo);
        purity_notes.push(format!("purity qualify-kernel: ok={}", qk.ok));
        if !qk.ok {
            return Err(format!(
                "qualification kernel purity check failed: {:?}",
                qk.problems
            ));
        }
        for kind in [
            "normal",
            "qualify",
            "hang",
            "panic",
            "fatalexc",
            "doublefault",
            "guardfault",
            "fault",
        ] {
            let k = artifacts.kernel(kind).ok_or_else(|| {
                format!("internal: kernel for kind {kind} missing from the artifact set")
            })?;
            purity_notes.push(format!(
                "kernel-{kind}: {}",
                build::check_kernel_elf(k)?.join(" ")
            ));
        }
        for kind in build::KINDS {
            let l = artifacts.loader(kind).ok_or_else(|| {
                format!("internal: loader for kind {kind} missing from the artifact set")
            })?;
            purity_notes.push(format!(
                "loader-{kind}: {}",
                build::check_loader_pe(l)?.join(" ")
            ));
        }
    }

    Ok(BuildOutput {
        artifacts,
        log,
        purity: purity_notes,
    })
}

pub fn build(args: &[String]) -> u8 {
    let repo = sys::repo_root();
    let full = get_flag(args, "--mode").as_deref() != Some("image");
    let mut timings = Vec::new();
    match do_build(&repo, full, &mut timings) {
        Ok(out) => {
            for n in &out.purity {
                println!("[build] {n}");
            }
            for t in &out.log.timings {
                println!("[build] {}: {} ms (rc {})", t.label, t.ms, t.rc);
            }
            for t in &timings {
                println!("[build] {}: {} ms", t.label, t.ms);
            }
            println!(
                "[build] artifacts: {} kernel(s), {} loader(s); product image {}",
                out.artifacts.kernels.len(),
                out.artifacts.loaders.len(),
                out_dir(&repo).join("images").join("arenaos.img").display()
            );
            0
        }
        Err(e) => {
            eprintln!("[build] FAILED: {e}");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

pub fn run(args: &[String]) -> u8 {
    let repo = sys::repo_root();
    let timeout = get_flag(args, "--timeout")
        .and_then(|t| t.parse::<u64>().ok())
        .unwrap_or(30);
    let image = get_flag(args, "--image").unwrap_or_else(|| "arenaos.img".into());
    let loader = build::loader_path(&repo, "normal");
    if !loader.is_file() {
        eprintln!(
            "run: product loader not built ({}) — run `cargo xtask build`",
            loader.display()
        );
        return 1;
    }
    let dir = artifact_dir(&repo, "run");
    let _ = sys::mkdir_clean(&dir);
    let plan = BootPlan {
        case_id: "run".into(),
        loader,
        image_name: image,
        timeout_s: timeout,
        mem_mb: 256,
    };
    match vm::boot(&plan, &dir) {
        Ok(o) => {
            println!(
                "[run] qemu status {} after {} ms ({})",
                o.qemu_status,
                o.duration_ms,
                if o.timed_out { "timeout" } else { "exited" }
            );
            println!("[run] serial: {}", o.serial_path.display());
            print!("{}", o.serial);
            // A normal product boot is never terminated by the guest: it must
            // be stopped by the runner's deadline.
            let cases = classify::phase_cases();
            let normal_spec = cases
                .iter()
                .find(|c| c.id == "n")
                .expect("normal case missing");
            let verdict = classify::classify(normal_spec, o.qemu_status, &o.serial);
            let term_png = dir.join("screenshots").join("run-terminal.png");
            let _ = crate::screenshot::render_terminal_png(
                "ArenaOS [run] normal product boot",
                &format!(
                    "exit={} | {} ms | {}",
                    o.qemu_status, o.duration_ms, o.machine
                ),
                verdict.classification.as_str(),
                &o.serial,
                &term_png,
            );
            if let Some(ref disp) = o.display_screenshot {
                println!("[run] qemu display screenshot: {}", disp.display());
            }
            if term_png.is_file() {
                println!("[run] terminal screenshot:     {}", term_png.display());
            }
            match verdict.classification {
                Classification::Pass => {
                    println!(
                        "[run] product boot: PASS (resident kernel, test-only markers absent)"
                    );
                    0
                }
                _ => {
                    eprintln!(
                        "[run] product boot: UNEXPECTED: {}",
                        verdict.reasons.join("; ")
                    );
                    1
                }
            }
        }
        Err(e) => {
            eprintln!("[run] FAILED: {e}");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// test lanes
// ---------------------------------------------------------------------------

pub fn test(args: &[String]) -> u8 {
    let repo = sys::repo_root();
    let mode = get_flag(args, "--mode").unwrap_or_else(|| "image".into());
    match get_flag(args, "--lane").as_deref() {
        Some("quick") => lane_quick(&repo),
        Some("guest") => lane_guest(&repo),
        Some("phase") => lane_phase(&repo, &mode),
        Some("release") => {
            eprintln!("test --lane release: not implemented in P04 (no release criteria defined).");
            eprintln!("This is a deliberate failure: a green placeholder would be a false claim.");
            3
        }
        other => {
            eprintln!(
                "test: unknown or missing --lane {other:?}; expected quick|guest|phase|release"
            );
            2
        }
    }
}

fn lane_quick(repo: &Path) -> u8 {
    let start = Instant::now();
    let dir = artifact_dir(repo, "quick");
    let _ = sys::mkdir_clean(&dir);
    let mut timings = Vec::new();
    let mut reasons = Vec::new();

    // 1. Host checks: fmt, clippy, unit tests (incl. classifier negatives).
    let mut log = BuildLog::default();
    let host_start = Instant::now();
    if let Err(e) = build::host_checks(repo, &mut log) {
        reasons.push(e);
    }
    timings.push(TimingSample {
        label: "quick_host_tests".into(),
        ms: host_start.elapsed().as_millis(),
    });

    // 2. Build the production pair and assert purity.
    let mut build_timings = Vec::new();
    match do_build(repo, false, &mut build_timings) {
        Ok(out) => {
            timings.extend(build_timings.clone());
            let doctor = env::inspect(repo);
            let _ = sys::write(&dir.join("doctor.log"), &doctor.report());
            let mut notes = Json::obj();
            for t in &out.log.timings {
                notes = notes.set(&t.label, t.ms as u64);
            }
            let _ = sys::write(&dir.join("build.json"), &notes.pretty());
            let _ = sys::copy(
                &out_dir(repo).join("images").join("arenaos.img"),
                &dir.join("images").join("arenaos.img"),
            );
        }
        Err(e) => reasons.push(e),
    }

    let ms = start.elapsed().as_millis();
    write_timings(&dir, &timings, ms);
    write_verify_script(&dir.join("verify.sh"));
    if ms > BUDGET_QUICK_MS {
        reasons.push(format!(
            "quick lane exceeded {BUDGET_QUICK_MS} ms budget (took {ms} ms)"
        ));
    }
    finish_lane(&dir, "P05", "quick", &reasons, &timings, ms)
}

fn lane_guest(repo: &Path) -> u8 {
    let start = Instant::now();
    let dir = artifact_dir(repo, "guest");
    let _ = sys::mkdir_clean(&dir);
    let mut timings = Vec::new();
    let mut reasons = Vec::new();
    let mut build_timings = Vec::new();
    let build_res = do_build(repo, true, &mut build_timings);
    timings.extend(build_timings);
    let artifacts = match build_res {
        Ok(out) => {
            let doctor = env::inspect(repo);
            let _ = sys::write(&dir.join("doctor.log"), &doctor.report());
            out.artifacts
        }
        Err(e) => return fail_lane(&dir, "guest", vec![e]),
    };
    let specs = classify::phase_cases();
    let spec = match specs.into_iter().next() {
        Some(s) => s,
        None => {
            return fail_lane(
                &dir,
                "guest",
                vec!["no qualification case configured".into()],
            )
        }
    };
    let loader = match artifacts.loader("qualify") {
        Some(l) => l.clone(),
        None => {
            return fail_lane(
                &dir,
                "guest",
                vec!["qualification loader missing from the artifact set".into()],
            )
        }
    };
    let plan = BootPlan {
        case_id: spec.id.clone(),
        loader,
        image_name: "arenaos-qualify.img".into(),
        timeout_s: 60,
        mem_mb: spec.mem_mb,
    };
    let rec = match boot_case(&plan, &spec, &dir) {
        Ok(r) => r,
        Err(e) => return fail_lane(&dir, "guest", vec![e]),
    };
    timings.push(TimingSample {
        label: "guest_boot".into(),
        ms: rec.duration_ms,
    });
    if rec.verdict.classification != Classification::Pass {
        reasons.push(format!(
            "qualification boot: {}",
            rec.verdict.reasons.join("; ")
        ));
    }
    if !rec.terminal_screenshot_path.is_file() {
        reasons.push("guest lane missing mandatory terminal screenshot (Rule 22)".into());
    } else {
        println!(
            "[guest] terminal screenshot:     {}",
            rec.terminal_screenshot_path.display()
        );
    }
    match &rec.display_screenshot_path {
        Some(p) if p.is_file() => {
            println!("[guest] qemu display screenshot: {}", p.display());
        }
        _ => {
            reasons
                .push("guest lane missing mandatory QMP QEMU display screenshot (Rule 22)".into());
        }
    }
    let ms = start.elapsed().as_millis();
    write_timings(&dir, &timings, ms);
    write_verify_script(&dir.join("verify.sh"));
    if ms > BUDGET_GUEST_MS {
        reasons.push(format!(
            "guest lane exceeded {BUDGET_GUEST_MS} ms budget (took {ms} ms)"
        ));
    }
    finish_lane(&dir, "P05", "guest", &reasons, &timings, ms)
}

fn lane_phase(repo: &Path, mode: &str) -> u8 {
    let full = mode == "full";
    let start = Instant::now();
    // The phase lane always writes into the same evidence directory; the
    // `accept` lane builds its archive from it afterwards.
    let dir = artifact_dir(repo, "phase");
    let _ = sys::mkdir_clean(&dir);
    let started_utc = sys::utc_now();
    let commit = git_sha(repo);
    let dirty = git_dirty(repo);
    let mut timings: Vec<TimingSample> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();

    // ---- doctor ---------------------------------------------------------
    let doctor = env::inspect(repo);
    let _ = sys::write(&dir.join("doctor.log"), &doctor.report());
    if !doctor.ok {
        reasons.push(format!("doctor gaps: {}", doctor.missing.join(" ")));
    }
    write_verify_script(&dir.join("verify.sh"));

    // ---- build ----------------------------------------------------------
    let build_start = Instant::now();
    let build_out = match do_build(repo, true, &mut timings) {
        Ok(o) => o,
        Err(e) => return fail_lane(&dir, "phase", vec![e]),
    };
    timings.push(TimingSample {
        label: "build_phase_total".into(),
        ms: build_start.elapsed().as_millis(),
    });
    let artifacts = build_out.artifacts;
    let _ = sys::write(
        &dir.join("build-log.json"),
        &Json::obj()
            .set(
                "steps",
                Json::Arr(
                    build_out
                        .log
                        .timings
                        .iter()
                        .map(|t| {
                            Json::obj()
                                .set("label", t.label.clone())
                                .set("ms", t.ms as u64)
                                .set("rc", t.rc)
                                .set("command", t.command.clone())
                        })
                        .collect(),
                ),
            )
            .set(
                "purity",
                Json::Arr(
                    build_out
                        .purity
                        .iter()
                        .map(|s| Json::str(s.clone()))
                        .collect(),
                ),
            )
            .pretty(),
    );

    // ---- host gates that must pass in the same run ----------------------
    let mut host_log = BuildLog::default();
    let host_start = Instant::now();
    match build::host_checks(repo, &mut host_log) {
        Ok(()) => timings.push(TimingSample {
            label: "quick_host_tests".into(),
            ms: host_start.elapsed().as_millis(),
        }),
        Err(e) => reasons.push(format!("host checks: {e}")),
    }

    // ---- deterministic fixtures / stale-artifact negatives --------------
    let fixture_start = Instant::now();
    let fixture_problems = verify::run_transport_fixtures(&dir);
    timings.push(TimingSample {
        label: "transport_fixtures".into(),
        ms: fixture_start.elapsed().as_millis(),
    });
    reasons.extend(fixture_problems);

    // ---- guest boots ----------------------------------------------------
    let specs = classify::phase_cases();
    let mut records = Vec::new();
    let mut guest_total = 0u128;
    for spec in &specs {
        // One loader per case. A fault or exception case names the loader
        // that was built with *that* probe/corruption compiled in, so no case
        // can pass on an image built for a different condition.
        let loader_kind = match &spec.family {
            CaseFamily::Qualify => "qualify",
            CaseFamily::Normal => "normal",
            CaseFamily::Hang => "hang",
            CaseFamily::Panic => "panic",
            CaseFamily::Exception {
                vector,
                require_ist,
                ..
            } => {
                if *vector == 14 {
                    "guardfault"
                } else if *require_ist {
                    "doublefault"
                } else {
                    "fatalexc"
                }
            }
            CaseFamily::Fault(_) => fault_loader_for(&spec.id),
        };
        let image_name = format!("arenaos-{}.img", case_image_suffix(&spec.id));
        let loader = match artifacts.loader(loader_kind) {
            Some(l) => l.clone(),
            None => {
                reasons.push(format!("missing {loader_kind} loader"));
                continue;
            }
        };
        let timeout = match spec.family {
            CaseFamily::Qualify => 60,
            CaseFamily::Normal => 12,
            CaseFamily::Hang => 15,
            CaseFamily::Panic => 30,
            CaseFamily::Exception { .. } => 30,
            CaseFamily::Fault(_) => 30,
        };
        let plan = BootPlan {
            case_id: spec.id.clone(),
            loader,
            image_name,
            timeout_s: timeout,
            mem_mb: spec.mem_mb,
        };
        match boot_case(&plan, spec, &dir) {
            Ok(rec) => {
                guest_total += rec.duration_ms;
                if rec.verdict.classification == Classification::Unexpected {
                    reasons.push(format!(
                        "case {}: {}",
                        spec.id,
                        rec.verdict.reasons.join("; ")
                    ));
                }
                records.push(rec);
            }
            Err(e) => reasons.push(format!("case {}: boot error: {e}", spec.id)),
        }
    }
    timings.push(TimingSample {
        label: "guest_boot".into(),
        ms: guest_total,
    });

    let ms = start.elapsed().as_millis();
    timings.push(TimingSample {
        label: "phase_total".into(),
        ms,
    });
    write_timings(&dir, &timings, ms);

    // ---- negative evidence tests (host side, explicit and labelled) -----
    let negative_start = Instant::now();
    let negative_problems = verify::run_receipt_negatives(&dir);
    timings.push(TimingSample {
        label: "evidence_negative_tests".into(),
        ms: negative_start.elapsed().as_millis(),
    });
    reasons.extend(negative_problems);

    // ---- stage artifacts and pass the gate ------------------------------
    if let Err(e) = stage_artifacts(&dir, &artifacts) {
        reasons.push(format!("stage artifacts: {e}"));
    }

    if ms > BUDGET_PHASE_MS {
        reasons.push(format!(
            "phase lane exceeded {BUDGET_PHASE_MS} ms (took {ms} ms)"
        ));
    }

    let mut environment_gaps = Vec::new();
    if !Path::new("/dev/kvm").exists() {
        environment_gaps.push(
            "KVM absent on host: TCG evidence only; not hardware proof (accepted for P05)"
                .to_string(),
        );
    }
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        environment_gaps.push("local runner: evidence produced outside CI".to_string());
    }
    let gap_firmware = env::find_ovmf()
        .map(|(c, _)| c.display().to_string())
        .unwrap_or_default();
    let firmware_sha = env::find_ovmf()
        .and_then(|(c, _)| sys::sha256_file(&c).ok())
        .unwrap_or_default();

    let report = RunReport {
        phase: "P05".into(),
        mode: if full { "full".into() } else { "image".into() },
        commit_sha: commit.clone(),
        dirty,
        toolchain: env::rustc_version(repo).unwrap_or_else(|| "unknown".into()),
        host_os: doctor.get("host_os").unwrap_or("unknown").to_string(),
        host_cpu: doctor.get("host_cpu").unwrap_or("unknown").to_string(),
        qemu_version: doctor.get("qemu").unwrap_or("unknown").to_string(),
        backend_requested: "tcg".into(),
        backend_actual: "tcg".into(),
        machine: "pc,accel=tcg,cpu=max,smp=1,mem=256M/512M".into(),
        firmware_path: gap_firmware,
        firmware_sha256: firmware_sha,
        start_utc: started_utc,
        duration_ms: ms,
        timings,
        cases: records,
        host_gate_reasons: reasons,
        environment_gaps,
        budget_violations: Vec::new(),
        out_dir: dir.clone(),
    };
    let md = report.report_markdown(&specs);
    let _ = sys::write(&dir.join("REPORT.md"), &md);
    match report.write_summary(&specs, &dir) {
        Ok(_) => {
            verify::write_root_manifest(repo, &dir);
            println!("[phase] PASS — archive at {}", dir.display());
            println!("{md}");
            0
        }
        Err(e) => {
            verify::write_root_manifest(repo, &dir);
            eprintln!("[phase] FAIL: {e}");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// acceptance (phase lane + archive)
// ---------------------------------------------------------------------------

pub fn accept(args: &[String]) -> u8 {
    let repo = sys::repo_root();
    let mode = get_flag(args, "--mode").unwrap_or_else(|| "full".into());
    let code = lane_phase(&repo, &mode);
    if code != 0 {
        eprintln!("accept: phase gate failed; archive is still written for diagnosis");
        return code;
    }
    // Extra acceptance evidence: exact tested identities.
    let dir = artifact_dir(&repo, "phase");
    let id = Json::obj()
        .set("commit_sha", git_sha(&repo))
        .set("dirty", git_dirty(&repo))
        .set("mode", mode)
        .set("generated_utc", sys::utc_now());
    let _ = sys::write(&dir.join("tested-identity.json"), &id.pretty());
    verify::write_root_manifest(&repo, &dir);
    println!("[accept] READY_FOR_REVIEW — archive: {}", dir.display());
    println!("[accept] verify with: cargo xtask verify {}", dir.display());
    0
}

// ---------------------------------------------------------------------------
// verify / selftest
// ---------------------------------------------------------------------------

pub fn verify_cmd(args: &[String]) -> u8 {
    match args.first() {
        Some(dir) => verify::verify_archive(Path::new(dir)),
        None => {
            eprintln!("verify: usage: cargo xtask verify <archive-dir>");
            2
        }
    }
}

pub fn selftest() -> u8 {
    let repo = sys::repo_root();
    let dir = artifact_dir(&repo, "selftest");
    let _ = sys::mkdir_clean(&dir);
    let problems = verify::run_selftests(&dir);
    if problems.is_empty() {
        println!("selftest: PASS (all negative gates rejected as required)");
        0
    } else {
        for p in &problems {
            eprintln!("selftest: FAIL: {p}");
        }
        1
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

pub const VERIFY_SH: &str = "#!/usr/bin/env bash\n# ArenaOS archive verification (shipped inside every phase archive).\n#\n# Independent check of the archive it lives in:\n#   1. every file matches artifact-hashes.sha256;\n#   2. summary.json says PASS and lists exactly the expected cases;\n#   3. each case's classification equals the expectation encoded in\n#      expected-cases.json, which the runner writes from the same classifier\n#      the gate uses (no hand-maintained table here).\n#\n# It deliberately does not import any arenaos code: a reviewer can run it on\n# any machine with bash, coreutils and python3.\nset -euo pipefail\ncd \"$(dirname \"$0\")\"\n\necho \"[verify] manifest: $(wc -l < artifact-hashes.sha256) entries\"\nsha256sum -c --quiet artifact-hashes.sha256\necho \"[verify] MANIFEST OK\"\n\npython3 - <<'PYEOF'\nimport json, sys\n\ndef fail(msg):\n    print(\"[verify] FAIL:\", msg)\n    sys.exit(1)\n\ndef load(path):\n    try:\n        with open(path) as h:\n            return json.load(h)\n    except OSError as exc:\n        fail(\"cannot read %s: %s\" % (path, exc))\n    except ValueError as exc:\n        fail(\"invalid JSON in %s: %s\" % (path, exc))\n\nsummary = load(\"summary.json\")\nexpected = load(\"expected-cases.json\")\n\nif summary.get(\"overall\") != \"PASS\":\n    print(\"[verify] FAIL: overall =\", summary.get(\"overall\"))\n    for r in summary.get(\"failure_reasons\", []):\n        print(\"  -\", r)\n    sys.exit(1)\n\nif not summary.get(\"commit_sha\") or len(summary[\"commit_sha\"]) < 40:\n    fail(\"summary commit_sha is not a full commit id\")\n\ncases = summary.get(\"cases\", [])\nif not cases:\n    fail(\"no cases in summary\")\n\nobserved = {}\nfor c in cases:\n    cid = c.get(\"id\")\n    if cid in observed:\n        fail(\"duplicate case id in summary: %s\" % cid)\n    observed[cid] = c\n\nwant = {c[\"id\"]: c for c in expected.get(\"cases\", [])}\nif not want:\n    fail(\"expected-cases.json lists no cases\")\n\nfor cid, spec in want.items():\n    if cid not in observed:\n        fail(\"missing case in summary: %s\" % cid)\n    got = observed[cid]\n    if got.get(\"classification\") != spec[\"classification\"]:\n        fail(\"case %s classification %r != expected %r\"\n             % (cid, got.get(\"classification\"), spec[\"classification\"]))\n    if got.get(\"family\") != spec[\"family\"]:\n        fail(\"case %s family %r != expected %r\"\n             % (cid, got.get(\"family\"), spec[\"family\"]))\n    if spec[\"classification\"] == \"UNEXPECTED\":\n        fail(\"expected-cases.json contains an UNEXPECTED case: %s\" % cid)\n\nfor cid in observed:\n    if cid not in want:\n        fail(\"unexpected case in summary: %s\" % cid)\n\nprint(\"[verify] SUMMARY OK: phase=%s commit=%s cases=%d\"\n      % (summary.get(\"phase\"), summary.get(\"commit_sha\")[:12], len(cases)))\nprint(\"[verify] RESULT: archive verified\")\nPYEOF\n";

/// Loader kind that carries the corruption for a fault case id.
///
/// One loader per corruption, so a fault case can only pass on an image that
/// had *that* corruption compiled in.
fn fault_loader_for(case_id: &str) -> &'static str {
    match case_id {
        "f0" => "fault0",
        "f1" => "fault1",
        "f2" => "fault2",
        "f3" => "fault3",
        "f4" => "fault4",
        _ => "fault0",
    }
}

/// File-name fragment for a case's disk image.
fn case_image_suffix(case_id: &str) -> &str {
    match case_id {
        "q" => "qualify",
        "n" => "normal",
        "h" => "hang",
        "p" => "panic",
        other => other,
    }
}

fn boot_case(plan: &BootPlan, spec: &classify::CaseSpec, dir: &Path) -> Result<CaseRecord, String> {
    let outcome = vm::boot(plan, dir)?;
    let serial_sha256 = sys::sha256_bytes(outcome.serial.as_bytes());
    // Preserve the raw serial next to the receipts as its own hashed file.
    let raw_log = dir.join("serial").join(format!("{}.log", spec.id));
    let _ = sys::write(&raw_log, &outcome.serial);
    let verdict = classify::classify(spec, outcome.qemu_status, &outcome.serial);

    // Mandatory rendered terminal screenshot for every case (Rule 22).
    let term_png = dir
        .join("screenshots")
        .join(format!("{}-terminal.png", spec.id));
    let family = crate::report::family_name(&spec.family);
    crate::screenshot::render_terminal_png(
        &format!("ArenaOS [{}] {}", spec.id, family),
        &format!(
            "exit={} (expect {}) | {} ms | {}",
            outcome.qemu_status, spec.expect_status, outcome.duration_ms, outcome.machine
        ),
        verdict.classification.as_str(),
        &outcome.serial,
        &term_png,
    )?;
    let terminal_screenshot_sha256 = sys::sha256_file(&term_png).map_err(|e| e.to_string())?;
    let display_screenshot_sha256 = match &outcome.display_screenshot {
        Some(p) if p.is_file() => Some(sys::sha256_file(p).map_err(|e| e.to_string())?),
        _ => None,
    };

    Ok(CaseRecord {
        spec: spec.clone(),
        verdict,
        qemu_status: outcome.qemu_status,
        timed_out: outcome.timed_out,
        duration_ms: outcome.duration_ms,
        serial_path: raw_log,
        serial_sha256,
        image_sha256: outcome.image_sha256,
        loader_sha256: outcome.loader_sha256,
        firmware_sha256: outcome.firmware_sha256,
        command_line: outcome.command_line,
        display_screenshot_path: outcome.display_screenshot,
        display_screenshot_sha256,
        terminal_screenshot_path: term_png,
        terminal_screenshot_sha256,
    })
}

fn stage_artifacts(dir: &Path, artifacts: &build::Artifacts) -> Result<(), String> {
    let kern = dir.join("kernel");
    let boot = dir.join("boot");
    for (kind, path) in &artifacts.kernels {
        sys::copy(path, &kern.join(format!("arena-kernel-{kind}")))
            .map_err(|e| format!("stage kernel {kind}: {e}"))?;
    }
    for (kind, path) in &artifacts.loaders {
        sys::copy(path, &boot.join(format!("arena-boot-{kind}.efi")))
            .map_err(|e| format!("stage loader {kind}: {e}"))?;
    }
    Ok(())
}

fn write_timings(dir: &Path, timings: &[TimingSample], total_ms: u128) {
    let mut s = String::new();
    for t in timings {
        s.push_str(&format!("{}_ms={}\n", t.label, t.ms));
    }
    s.push_str(&format!("lane_total_ms={total_ms}\n"));
    let _ = sys::write(&dir.join("timings.env"), &s);
}

fn write_verify_script(path: &Path) {
    let _ = sys::write(path, VERIFY_SH);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

fn fail_lane(dir: &Path, lane: &str, reasons: Vec<String>) -> u8 {
    let _ = sys::write(
        &dir.join("summary.json"),
        &Json::obj()
            .set("phase", "P05")
            .set("mode", lane)
            .set("overall", "FAIL")
            .set(
                "failure_reasons",
                Json::Arr(reasons.iter().map(|r| Json::str(r.clone())).collect()),
            )
            .pretty(),
    );
    for r in &reasons {
        eprintln!("[{lane}] FAIL: {r}");
    }
    1
}

fn finish_lane(
    dir: &Path,
    phase: &str,
    mode: &str,
    reasons: &[String],
    timings: &[TimingSample],
    total_ms: u128,
) -> u8 {
    let overall = if reasons.is_empty() { "PASS" } else { "FAIL" };
    let summary = Json::obj()
        .set("schema_version", 1u32)
        .set("phase", phase)
        .set("mode", mode)
        .set("product", "ArenaOS")
        .set("overall", overall)
        .set("duration_ms", total_ms as u64)
        .set(
            "failure_reasons",
            Json::Arr(reasons.iter().map(|r| Json::str(r.clone())).collect()),
        )
        .set(
            "timings",
            Json::Arr(
                timings
                    .iter()
                    .map(|t| {
                        Json::obj()
                            .set("label", t.label.clone())
                            .set("ms", t.ms as u64)
                    })
                    .collect(),
            ),
        );
    let _ = sys::write(&dir.join("summary.json"), &summary.pretty());
    let entries = sys::hash_tree(dir, &["artifact-hashes.sha256"]).unwrap_or_default();
    let _ = sys::write_manifest(&dir.join("artifact-hashes.sha256"), &entries);
    if overall == "PASS" {
        println!("[{mode}] PASS — archive at {}", dir.display());
        0
    } else {
        for r in reasons {
            eprintln!("[{mode}] FAIL: {r}");
        }
        1
    }
}

/// Human-readable mapping for error codes printed by `run`/`test`.
#[allow(dead_code)]
fn _codes<'a>(map: &'a BTreeMap<i32, &'a str>, code: i32) -> &'a str {
    map.get(&code).copied().unwrap_or("unknown")
}
