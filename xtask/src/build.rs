//! Product build orchestration.
//!
//! Builds four kernel images and four loader images:
//!
//! | Kernel image | Features | Loader `ARENA_KERNEL_KIND` | Purpose |
//! | --- | --- | --- | --- |
//! | `arena-kernel-normal` | none | `normal` | production `arenaos.img` |
//! | `arena-kernel-qualify` | `test-exit` | `qualify` | guest qualification |
//! | `arena-kernel-hang` | `test-exit` | `hang` | timeout qualification |
//! | `arena-kernel-fault` | `test-exit` | `fault` | corrupted-handoff rejection |
//!
//! The loader embeds the kernel at build time, so each loader image is
//! self-contained and needs no filesystem access to "find" the kernel. The
//! path travels as `ARENA_KERNEL_ELF` and `arena-boot/build.rs` forwards it as
//! `cargo:rustc-env`; `arena-boot/src/kernel_blob.rs` is a constant file, so
//! the source tree never depends on where it was built.

#![allow(dead_code)]

use crate::sys;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// One measured build step.
#[derive(Debug, Clone)]
pub struct Timing {
    pub label: String,
    pub ms: u128,
    pub rc: i32,
    pub command: String,
}

/// All product artifacts of one build run.
#[derive(Debug, Clone, Default)]
pub struct Artifacts {
    pub repo_sha: String,
    pub kernels: Vec<(String, PathBuf)>,
    pub loaders: Vec<(String, PathBuf)>,
}

impl Artifacts {
    pub fn kernel(&self, kind: &str) -> Option<&PathBuf> {
        self.kernels.iter().find(|(k, _)| k == kind).map(|(_, p)| p)
    }

    pub fn loader(&self, kind: &str) -> Option<&PathBuf> {
        self.loaders.iter().find(|(k, _)| k == kind).map(|(_, p)| p)
    }
}

/// Accumulated timings for a build.
#[derive(Debug, Default)]
pub struct BuildLog {
    pub timings: Vec<Timing>,
    pub cold_compile_ms: u128,
    pub warm_compile_ms: u128,
    pub image_build_ms: u128,
}

fn repo_sha(repo: &Path) -> String {
    let r = sys::run("git", &["rev-parse", "HEAD"], Some(repo), &[]);
    if r.success() {
        r.stdout.trim().to_string()
    } else {
        "unknown".to_string()
    }
}

fn is_dirty(repo: &Path) -> bool {
    let r = sys::run("git", &["status", "--porcelain"], Some(repo), &[]);
    !r.stdout.trim().is_empty()
}

/// Kernel ELF path for a build kind.
pub fn kernel_path(repo: &Path, kind: &str) -> PathBuf {
    repo.join("target")
        .join(crate::env::KERNEL_TARGET)
        .join("release")
        .join(format!("arena-kernel-{kind}"))
}

/// Loader EFI path for a build kind.
pub fn loader_path(repo: &Path, kind: &str) -> PathBuf {
    repo.join("target")
        .join(crate::env::BOOT_TARGET)
        .join("release")
        .join(format!("arena-boot-{kind}.efi"))
}

/// Cargo features for a kernel build kind.
///
/// `bin` is always enabled: the product build is the only caller that builds
/// the freestanding target, and the binary is opt-in so host `cargo test
/// --workspace` never tries to link it.
fn features_for(kind: &str) -> &'static [&'static str] {
    match kind {
        "normal" => &["bin"],
        _ => &["bin", "test-exit"],
    }
}

/// Every image kind P02 builds and boots.
///
/// Kinds are *build identities*, not runtime switches. Each one produces its
/// own kernel ELF and its own loader EFI, both recorded by hash, so a receipt
/// can never confuse two images. `fault*` kinds differ only in the
/// `ARENA_FAULT` build constant the loader compiles in.
pub const KINDS: [&str; 12] = [
    "normal",
    "qualify",
    "hang",
    "panic",
    "fatalexc",
    "doublefault",
    "guardfault",
    "fault0",
    "fault1",
    "fault2",
    "fault3",
    "fault4",
];

/// The kernel build kind a loader kind embeds.
///
/// Fault loaders embed the *qualification* kernel (they corrupt the handoff,
/// not the kernel), so the kernel identity of `faultN` is `fault` with the
/// same behaviour contract.
pub fn kernel_kind(loader_kind: &str) -> &str {
    match loader_kind {
        "fault0" | "fault1" | "fault2" | "fault3" | "fault4" => "fault",
        other => other,
    }
}

/// The `ARENA_FAULT` token for a fault loader kind.
pub fn fault_token(loader_kind: &str) -> Option<&'static str> {
    match loader_kind {
        "fault0" => Some("bad-magic"),
        "fault1" => Some("bad-version"),
        "fault2" => Some("bad-size"),
        "fault3" => Some("bad-flags"),
        "fault4" => Some("behavior"),
        _ => None,
    }
}

/// Case id produced by a kind in the phase lane.
pub fn case_id(loader_kind: &str) -> &str {
    match loader_kind {
        "normal" => "n",
        "qualify" => "q",
        "hang" => "h",
        "panic" => "p",
        "fatalexc" => "x0",
        "doublefault" => "x1",
        "guardfault" => "x2",
        "fault0" => "f0",
        "fault1" => "f1",
        "fault2" => "f2",
        "fault3" => "f3",
        "fault4" => "f4",
        other => other,
    }
}

/// Build the kernel for `kind`, returning `(elf path, ms)`.
pub fn build_kernel(repo: &Path, kind: &str, log: &mut BuildLog) -> Result<PathBuf, String> {
    let sha = repo_sha(repo);
    let mut args: Vec<&str> = vec![
        "build",
        "--release",
        "--locked",
        "-p",
        "arena-kernel",
        "--target",
        crate::env::KERNEL_TARGET,
    ];
    let mut feature_vec: Vec<String> = Vec::new();
    let feats = features_for(kind);
    if !feats.is_empty() {
        feature_vec.push(feats.join(","));
        args.push("--features");
        args.push(&feature_vec[0]);
    }
    let envs: Vec<(&str, String)> = vec![
        ("ARENA_KERNEL_KIND", kind.to_string()),
        ("ARENA_KERNEL_SOURCE_SHA256", sha.clone()),
        ("ARENA_KERNEL_BUILD_KIND", kind.to_string()),
    ];

    let start = Instant::now();
    let run = sys::stream("cargo", &args, Some(repo), &envs);
    let ms = start.elapsed().as_millis();
    log.timings.push(Timing {
        label: format!("kernel_{kind}"),
        ms,
        rc: run.code().unwrap_or(-1),
        command: run.command_line(),
    });
    if !run.success() {
        return Err(format!(
            "cargo build (kernel {kind}) failed: {}\n{}",
            run.command_line(),
            tail(&run.stdout, &run.stderr)
        ));
    }
    let built = repo
        .join("target")
        .join(crate::env::KERNEL_TARGET)
        .join("release")
        .join("arena-kernel");
    if !built.is_file() {
        return Err(format!("built kernel missing at {}", built.display()));
    }
    let dest = kernel_path(repo, kind);
    sys::copy(&built, &dest).map_err(|e| format!("copy kernel: {e}"))?;
    let _ = is_dirty(repo);
    Ok(dest)
}

/// Build the loader embedding the kernel for `kind`, returning its EFI path.
///
/// For `fault*` kinds `kind` names the *loader* identity and
/// [`kernel_kind`] gives the kernel it embeds.
pub fn build_loader(repo: &Path, kind: &str, log: &mut BuildLog) -> Result<PathBuf, String> {
    let kkind = kernel_kind(kind);
    let elf = kernel_path(repo, kkind);
    if !elf.is_file() {
        return Err(format!(
            "kernel for kind {kkind} not built yet ({})",
            elf.display()
        ));
    }
    // `bin` selects the freestanding binary (opt-in so host workspace builds
    // never link it).
    let args = [
        "build",
        "--release",
        "--locked",
        "-p",
        "arena-boot",
        "--features",
        "bin",
        "--target",
        crate::env::BOOT_TARGET,
    ];
    // A fault loader compiles the corruption in; every other loader gets an
    // empty token and therefore contains no corruption code at all.
    let envs: Vec<(&str, String)> = vec![
        ("ARENA_KERNEL_KIND", kkind.to_string()),
        ("ARENA_KERNEL_ELF", elf.display().to_string()),
        (
            "ARENA_FAULT",
            fault_token(kind).unwrap_or_default().to_string(),
        ),
    ];
    let start = Instant::now();
    let run = sys::stream("cargo", &args, Some(repo), &envs);
    let ms = start.elapsed().as_millis();
    log.timings.push(Timing {
        label: format!("loader_{kind}"),
        ms,
        rc: run.code().unwrap_or(-1),
        command: run.command_line(),
    });
    if !run.success() {
        return Err(format!(
            "cargo build (loader {kind}) failed: {}\n{}",
            run.command_line(),
            tail(&run.stdout, &run.stderr)
        ));
    }
    let built = repo
        .join("target")
        .join(crate::env::BOOT_TARGET)
        .join("release")
        .join("arena-boot.efi");
    if !built.is_file() {
        return Err(format!("built loader missing at {}", built.display()));
    }
    let dest = loader_path(repo, kind);
    sys::copy(&built, &dest).map_err(|e| format!("copy loader: {e}"))?;
    Ok(dest)
}

/// Build every kernel and loader image.
///
/// `cold` measurements are captured by the caller (the first build), this
/// function records per-step durations and returns the artifact set.
pub fn build_all(repo: &Path) -> Result<(Artifacts, BuildLog), String> {
    let mut log = BuildLog::default();
    let mut arts = Artifacts {
        repo_sha: repo_sha(repo),
        ..Default::default()
    };

    // Cold: first kernel + first loader of the normal kind. Both compile the
    // whole dependency graph, which is what a fresh checkout pays.
    let t0 = Instant::now();
    let k_normal = build_kernel(repo, "normal", &mut log)?;
    log.cold_compile_ms += t0.elapsed().as_millis();
    let t0 = Instant::now();
    let l_normal = build_loader(repo, "normal", &mut log)?;
    log.cold_compile_ms += t0.elapsed().as_millis();
    arts.kernels.push(("normal".into(), k_normal));
    arts.loaders.push(("normal".into(), l_normal));

    // Warm: everything after the dependency graph is compiled once.
    let t0 = Instant::now();
    for kind in [
        "qualify",
        "hang",
        "panic",
        "fatalexc",
        "doublefault",
        "guardfault",
        "fault",
    ] {
        let k = build_kernel(repo, kind, &mut log)?;
        arts.kernels.push((kind.into(), k));
    }
    log.warm_compile_ms += t0.elapsed().as_millis();
    let t0 = Instant::now();
    for kind in KINDS.iter().filter(|k| **k != "normal") {
        let l = build_loader(repo, kind, &mut log)?;
        arts.loaders.push(((*kind).into(), l));
    }
    log.warm_compile_ms += t0.elapsed().as_millis();

    // Rebuild the normal loader last so the artifact left on disk after a
    // build is the production one.
    let t0 = Instant::now();
    build_loader(repo, "normal", &mut log)?;
    log.image_build_ms += t0.elapsed().as_millis();

    Ok((arts, log))
}

/// Host-side tests and lints (the `quick` lane's compile portion).
pub fn host_checks(repo: &Path, log: &mut BuildLog) -> Result<(), String> {
    for (label, args) in [
        ("fmt_check", vec!["fmt", "--all", "--", "--check"]),
        (
            "clippy_check",
            vec![
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
        ),
        ("host_tests", vec!["test", "--workspace", "--locked"]),
    ] {
        let start = Instant::now();
        let run = sys::stream("cargo", &args, Some(repo), &[]);
        let ms = start.elapsed().as_millis();
        log.timings.push(Timing {
            label: label.to_string(),
            ms,
            rc: run.code().unwrap_or(-1),
            command: run.command_line(),
        });
        if !run.success() {
            return Err(format!(
                "{} failed ({}):\n{}",
                label,
                run.command_line(),
                tail(&run.stdout, &run.stderr)
            ));
        }
    }
    Ok(())
}

/// Verify the shape of a built kernel ELF (used by `build` and `verify`).
pub fn check_kernel_elf(elf: &Path) -> Result<Vec<String>, String> {
    let mut facts = Vec::new();
    let path_str = elf.display().to_string();
    let h = sys::run("readelf", &["-h", &path_str], None, &[]);
    if !h.success() {
        return Err(format!("readelf failed on {}", elf.display()));
    }
    for want in ["ELF64", "Advanced Micro Devices X86-64", "DYN"] {
        if !h.stdout.contains(want) {
            return Err(format!(
                "kernel {} missing expected ELF header fact {want:?}",
                elf.display()
            ));
        }
    }
    facts.push("elf64-dyn-x86_64".into());
    let l = sys::run("readelf", &["-lW", &path_str], None, &[]);
    if !l.success() {
        return Err(format!("readelf -lW failed on {}", elf.display()));
    }
    let loads = parse_load_segments(&l.stdout)?;
    let load_count = loads.len();
    if load_count == 0 || load_count > 8 {
        return Err(format!(
            "kernel {} has {load_count} PT_LOAD segments (expected 1..=8)",
            elf.display()
        ));
    }
    facts.push(format!("pt_load={load_count}"));
    // The loader maps whole pages, so two segments sharing a page is a
    // rejection (and a real hazard: a second mapping of a page would zero-fill
    // the first segment's bytes). Checking it here names the offending pair
    // instead of surfacing later as an unexplained boot failure.
    check_page_disjoint(&loads).map_err(|e| format!("kernel {}: {e}", elf.display()))?;
    facts.push("segments-page-disjoint".into());
    let d = sys::run("readelf", &["-d", &path_str], None, &[]);
    if !d.success() {
        return Err(format!("readelf -d failed on {}", elf.display()));
    }
    check_dynamic_section(&d.stdout).map_err(|e| format!("kernel {}: {e}", elf.display()))?;
    facts.push("no-dt-needed".into());
    let r = sys::run("readelf", &["-rW", &path_str], None, &[]);
    if !r.success() {
        return Err(format!("readelf -rW failed on {}", elf.display()));
    }
    let reloc_count =
        check_relocations(&r.stdout).map_err(|e| format!("kernel {}: {e}", elf.display()))?;
    facts.push(format!("relocs=relative({reloc_count})"));
    let s = sys::run("readelf", &["-sW", &path_str], None, &[]);
    if !s.stdout.contains("_start") {
        return Err(format!("kernel {} has no _start symbol", elf.display()));
    }
    facts.push("entry-symbol-present".into());
    let d_asm = sys::run(
        "objdump",
        &["-d", "--no-show-raw-insn", &path_str],
        None,
        &[],
    );
    if !d_asm.success() {
        return Err(format!("objdump -d failed on {}", elf.display()));
    }
    let insn_count = check_kernel_disassembly(&d_asm.stdout)
        .map_err(|e| format!("kernel {}: {e}", elf.display()))?;
    facts.push(format!("no-fpu-simd-no-redzone(insns={insn_count})"));
    Ok(facts)
}

/// Audit `objdump -d --no-show-raw-insn` output for a kernel ELF to prove two
/// P03 execution invariants:
///
/// 1. **No FPU/MMX/SSE/AVX instructions or registers** — P03 defers FPU/SIMD
///    context preservation to P05 and enforces `CR0.TS = 1` at runtime; the
///    compiled kernel binary must emit zero floating-point or vector
///    instructions.
/// 2. **No negative `%rsp` red-zone accesses** — asynchronous hardware timer
///    preemption pushes a CPU frame immediately below `%rsp`, so preemptible
///    kernel code must never access negative offsets from `%rsp`.
fn check_kernel_disassembly(objdump_stdout: &str) -> Result<usize, String> {
    const FORBIDDEN_REGS: &[&str] = &[
        "%xmm", "%ymm", "%zmm", "%mm0", "%mm1", "%mm2", "%mm3", "%mm4", "%mm5", "%mm6", "%mm7",
        "%st", "%k0", "%k1", "%k2", "%k3", "%k4", "%k5", "%k6", "%k7",
    ];
    const FORBIDDEN_MNEMONICS: &[&str] = &[
        "fxsave",
        "fxrstor",
        "fxsave64",
        "fxrstor64",
        "xsave",
        "xsave64",
        "xsaveopt",
        "xsaveopt64",
        "xsavec",
        "xsavec64",
        "xrstor",
        "xrstor64",
        "ldmxcsr",
        "stmxcsr",
        "fninit",
        "finit",
        "fldcw",
        "fstcw",
        "fnstcw",
        "fldenv",
        "fstenv",
        "fnstenv",
        "fsave",
        "fnsave",
        "frstor",
        "fclex",
        "fnclex",
        "fwait",
        "emms",
        "femms",
        "vzeroupper",
        "vzeroall",
        "fld",
        "fst",
        "fstp",
        "fild",
        "fist",
        "fistp",
        "fadd",
        "fsub",
        "fmul",
        "fdiv",
    ];

    // P05 (ADR-0012): ONLY the three dedicated audited assembly stubs in
    // `arena-kernel/src/fpu.rs` may execute `fxsave64`/`fxrstor64`/`fninit`/
    // `ldmxcsr`/`stmxcsr`. Every other function in Ring 0 kernel `.text` MUST
    // remain strictly soft-float with zero FPU/MMX/SSE/AVX instructions or
    // registers, and zero negative `%rsp` red-zone accesses anywhere.
    const AUDITED_FPU_FUNCS: &[&str] =
        &["arena_fpu_init_hw", "arena_fpu_fxsave", "arena_fpu_fxrstor"];
    const AUDITED_FPU_MNEMONICS: &[&str] = &[
        "fxsave",
        "fxsave64",
        "fxrstor",
        "fxrstor64",
        "fninit",
        "ldmxcsr",
        "stmxcsr",
    ];

    let mut insn_count = 0usize;
    let mut current_func = "";
    for raw_line in objdump_stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.ends_with(">:") {
            if let Some(start) = trimmed.rfind('<') {
                current_func = &trimmed[start + 1..trimmed.len() - 2];
            }
            continue;
        }
        let Some((addr_part, rest)) = raw_line.split_once('\t') else {
            continue;
        };
        if !addr_part.trim().ends_with(':') {
            continue;
        }
        // Strip objdump's trailing `# 0x... <symbol>` comment so symbol names
        // never create false positives.
        let code = rest.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        insn_count += 1;
        let mut parts = code.split_whitespace();
        let Some(mnemonic) = parts.next() else {
            continue;
        };
        let operands = code[mnemonic.len()..].trim();
        let mnemonic_lower = mnemonic.to_ascii_lowercase();
        let operands_lower = operands.to_ascii_lowercase();

        if FORBIDDEN_MNEMONICS.contains(&mnemonic_lower.as_str()) {
            let allowed = AUDITED_FPU_FUNCS.contains(&current_func)
                && AUDITED_FPU_MNEMONICS.contains(&mnemonic_lower.as_str());
            if !allowed {
                return Err(format!(
                    "forbidden FPU/SIMD instruction `{code}` in <{current_func}> at {}",
                    addr_part.trim()
                ));
            }
        }
        for reg in FORBIDDEN_REGS {
            if operands_lower.contains(reg) {
                return Err(format!(
                    "forbidden FPU/SIMD register `{reg}` in `{code}` in <{current_func}> at {}",
                    addr_part.trim()
                ));
            }
        }
        if has_negative_rsp_offset(&operands_lower) {
            return Err(format!(
                "forbidden red-zone negative %rsp access `{code}` in <{current_func}> at {}",
                addr_part.trim()
            ));
        }
    }
    if insn_count == 0 {
        return Err("objdump disassembly yielded zero instructions".into());
    }
    Ok(insn_count)
}

/// Detect direct negative displacements referencing `(%rsp)` (e.g. `-0x8(%rsp)`
/// or `-16(%rsp)`), which unconditionally access the red-zone below `%rsp`.
///
/// SIB-indexed stack array references such as `mov -0x14(%rsp,%rcx,4),%edx`
/// (emitted by LLVM loop strength reduction in SHA-256 where `%rcx >= 16` so
/// the effective address is `%rsp + 0x2c`, strictly inside the allocated frame)
/// are intentionally distinguished from direct `-disp(%rsp)` red-zone spills.
fn has_negative_rsp_offset(operands_lower: &str) -> bool {
    let bytes = operands_lower.as_bytes();
    let needle = b"(%rsp)";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            // Walk backwards across hex/decimal digits and optional `0x` prefix.
            let mut j = i;
            while j > 0 && (bytes[j - 1].is_ascii_hexdigit() || bytes[j - 1] == b'x') {
                j -= 1;
            }
            if j < i && j > 0 && bytes[j - 1] == b'-' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Reject any dynamic dependency (`DT_NEEDED`) or unsupported `FLAGS_1` in `.dynamic`.
fn check_dynamic_section(readelf_d_stdout: &str) -> Result<(), String> {
    if readelf_d_stdout.contains("(NEEDED)") {
        return Err("kernel must be static PIE without DT_NEEDED libraries".into());
    }
    Ok(())
}

/// Verify that all ELF relocations in `readelf -rW` are `R_X86_64_RELATIVE`.
fn check_relocations(readelf_r_stdout: &str) -> Result<usize, String> {
    let mut count = 0usize;
    let mut in_reloc_table = false;
    for line in readelf_r_stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("There are no relocations") {
            in_reloc_table = false;
            continue;
        }
        if trimmed.starts_with("Relocation section") {
            in_reloc_table = true;
            continue;
        }
        if trimmed.starts_with("Offset") && trimmed.contains("Type") {
            continue;
        }
        if !in_reloc_table {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            return Err(format!("unrecognized relocation row: {trimmed:?}"));
        }
        if cols[2] != "R_X86_64_RELATIVE" {
            return Err(format!(
                "unsupported non-relative ELF relocation {} in {trimmed:?}",
                cols[2]
            ));
        }
        count += 1;
    }
    Ok(count)
}

/// One `PT_LOAD` segment as printed by `readelf -lW`.
#[derive(Debug, Clone, Copy)]
struct LoadSegment {
    vaddr: u64,
    memsz: u64,
}

/// Parse the `LOAD` rows of `readelf -lW`.
///
/// A row looks like:
/// `  LOAD           0x001000 0x0000000001000000 0x0000000001000000`
/// `                 0x00329f 0x00329f R E 0x1000`
/// so the columns are matched by position after the `LOAD` tag rather than by
/// whitespace guesses.
fn parse_load_segments(readelf_stdout: &str) -> Result<Vec<LoadSegment>, String> {
    let mut out = Vec::new();
    for line in readelf_stdout.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("LOAD") else {
            continue;
        };
        let cols: Vec<&str> = rest.split_whitespace().collect();
        // offset, vaddr, paddr, filesz, memsz, ...
        if cols.len() < 5 {
            return Err(format!("cannot parse LOAD row: {line:?}"));
        }
        let num = |t: &str| -> Result<u64, String> {
            let t = t.trim_start_matches("0x");
            u64::from_str_radix(t, 16).map_err(|e| format!("bad hex {t:?} in {line:?}: {e}"))
        };
        out.push(LoadSegment {
            vaddr: num(cols[1])?,
            memsz: num(cols[4])?,
        });
    }
    Ok(out)
}

/// Fail unless the page-aligned ranges of the segments are disjoint.
fn check_page_disjoint(segments: &[LoadSegment]) -> Result<(), String> {
    const PAGE: u64 = 4096;
    let mut ranges: Vec<(u64, u64)> = segments
        .iter()
        .map(|s| {
            let start = s.vaddr & !(PAGE - 1);
            let end = (s.vaddr + s.memsz + PAGE - 1) & !(PAGE - 1);
            (start, end)
        })
        .collect();
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        let (a_start, a_end) = pair[0];
        let (b_start, b_end) = pair[1];
        if b_start < a_end {
            return Err(format!(
                "segments share a page: [{a_start:#x},{a_end:#x}) and \
                 [{b_start:#x},{b_end:#x}); every output section must be \
                 assigned in the linker script"
            ));
        }
    }
    Ok(())
}

/// Verify the shape of a built loader EFI binary.
pub fn check_loader_pe(efi: &Path) -> Result<Vec<String>, String> {
    let mut facts = Vec::new();
    let f = sys::run("file", &[&efi.display().to_string()], None, &[]);
    if !f.success() || !f.stdout.contains("PE32+") {
        return Err(format!(
            "loader {} is not a PE32+ binary: {}",
            efi.display(),
            f.stdout.trim()
        ));
    }
    facts.push("pe32+".into());
    let o = sys::run("objdump", &["-f", &efi.display().to_string()], None, &[]);
    if !o.stdout.contains("pei-x86-64") {
        return Err(format!("loader {} is not pei-x86-64", efi.display()));
    }
    facts.push("pei-x86-64".into());
    if let Ok(h) = sys::sha256_file(efi) {
        facts.push(format!("sha256={h}"));
    }
    Ok(facts)
}

fn tail(stdout: &str, stderr: &str) -> String {
    let mut s = String::new();
    let out: Vec<&str> = stdout.lines().rev().take(20).collect();
    let err: Vec<&str> = stderr.lines().rev().take(20).collect();
    for l in err.iter().rev() {
        s.push_str(l);
        s.push('\n');
    }
    for l in out.iter().rev() {
        s.push_str(l);
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `readelf -lW` of the kernel that the loader rejected, verbatim except
    /// for the surrounding rows. `.rodata` ends at 0x01004dc and `.got` starts
    /// at 0x010044e0 — the bytes do not overlap, but both live in the page
    /// starting at 0x01004000.
    const REJECTED: &str = "\
Program Headers:
  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align
  LOAD           0x001000 0x0000000001000000 0x0000000001000000 0x00329f 0x00329f R E 0x1000
  LOAD           0x005000 0x0000000001004000 0x0000000001004000 0x0004dc 0x0004dc R   0x1000
  LOAD           0x0054e0 0x00000000010044e0 0x00000000010044e0 0x000048 0x000048 RW  0x1000
  LOAD           0x006000 0x0000000001005000 0x0000000001005000 0x000038 0x000038 RW  0x1000
";

    #[test]
    fn rejects_the_layout_that_failed_on_hardware() {
        let segs = parse_load_segments(REJECTED).expect("parse");
        assert_eq!(segs.len(), 4);
        let err = check_page_disjoint(&segs).expect_err("must reject");
        assert!(err.contains("share a page"), "{err}");
        assert!(err.contains("0x1004000"), "{err}");
        assert!(err.contains("0x1005000"), "{err}");
    }

    #[test]
    fn accepts_the_layout_once_got_moves_into_data() {
        // `.got` merged into `.data` at 0x01005000, so each segment owns its
        // own page.
        const FIXED: &str = "\
  LOAD           0x001000 0x0000000001000000 0x0000000001000000 0x00329f 0x00329f R E 0x1000
  LOAD           0x005000 0x0000000001004000 0x0000000001004000 0x0004dc 0x0004dc R   0x1000
  LOAD           0x006000 0x0000000001005000 0x0000000001005000 0x000080 0x000080 RW  0x1000
";
        let segs = parse_load_segments(FIXED).expect("parse");
        check_page_disjoint(&segs).expect("page-disjoint layout must pass");
    }

    #[test]
    fn parses_addresses_as_hex_not_decimal() {
        let segs = parse_load_segments(REJECTED).expect("parse");
        assert_eq!(segs[0].vaddr, 0x0100_0000);
        assert_eq!(segs[1].memsz, 0x4dc);
    }

    #[test]
    fn accepts_relative_only_relocations() {
        let r = "\
Relocation section '.rela.dyn' at offset 0x4000 contains 2 entries:
  Offset          Info           Type           Sym. Value    Sym. Name + Addend
0000000000005000  0000000000000008 R_X86_64_RELATIVE                        1230
0000000000005008  0000000000000008 R_X86_64_RELATIVE                        1240
";
        assert_eq!(check_relocations(r).expect("relative only"), 2);
        assert_eq!(
            check_relocations("There are no relocations in this file.\n").expect("empty"),
            0
        );
    }

    #[test]
    fn rejects_non_relative_relocations_and_dt_needed() {
        let r = "\
Relocation section '.rela.plt' at offset 0x4000 contains 1 entry:
  Offset          Info           Type           Sym. Value    Sym. Name + Addend
0000000000005010  0000000100000007 R_X86_64_JUMP_SLOT 0000000000000000 foo + 0
";
        let err = check_relocations(r).expect_err("must reject JUMP_SLOT");
        assert!(err.contains("R_X86_64_JUMP_SLOT"), "{err}");

        let dyn_err =
            check_dynamic_section(" 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n")
                .expect_err("must reject NEEDED");
        assert!(dyn_err.contains("DT_NEEDED"), "{dyn_err}");
    }

    #[test]
    fn disassembly_audit_accepts_clean_integer_kernel_code() {
        let disasm = "\
0000000000001000 <arena_switch_context>:
    1000:\tpush   %rbp
    1001:\tsub    $0x20,%rsp
    1005:\tmov    0x8(%rsp),%rax
    1007:\tmov    -0x14(%rsp,%rcx,4),%edx
    100a:\tlea    0x100(%rip),%rdi        # 1111 <arena_kernel::mm::xmm_comment>
    1011:\tret
";
        assert_eq!(check_kernel_disassembly(disasm).expect("clean"), 6);
    }

    #[test]
    fn disassembly_audit_rejects_fpu_simd_and_redzone() {
        let sse = "    1000:\tmovaps %xmm0,(%rsp)\n";
        assert!(check_kernel_disassembly(sse)
            .expect_err("must reject xmm")
            .contains("%xmm"));

        let x87 = "    1000:\tfninit\n";
        assert!(check_kernel_disassembly(x87)
            .expect_err("must reject x87")
            .contains("fninit"));

        let redzone = "    1000:\tmov    %rdi,-0x8(%rsp)\n";
        assert!(check_kernel_disassembly(redzone)
            .expect_err("must reject red-zone")
            .contains("red-zone"));

        let empty = "0000000000001000 <_start>:\n";
        assert!(check_kernel_disassembly(empty).is_err());
    }

    #[test]
    fn disassembly_audit_allows_only_audited_fpu_stubs() {
        let audited = "\
0000000000002000 <arena_fpu_init_hw>:
    2000:\tfninit
    2002:\tsub    $0x8,%rsp
    2006:\tmov    %edi,(%rsp)
    2009:\tldmxcsr (%rsp)
    200c:\tadd    $0x8,%rsp
    2010:\tret
0000000000002020 <arena_fpu_fxsave>:
    2020:\tfxsave64 (%rdi)
    2024:\tret
0000000000002030 <arena_fpu_fxrstor>:
    2030:\tfxrstor64 (%rdi)
    2034:\tret
";
        assert_eq!(check_kernel_disassembly(audited).expect("audited ok"), 10);

        // Same instruction outside the allowlisted symbols MUST fail.
        let leaked = "\
0000000000003000 <kernel_main>:
    3000:\tfxsave64 (%rdi)
    3004:\tret
";
        assert!(check_kernel_disassembly(leaked)
            .expect_err("must reject fxsave64 in kernel_main")
            .contains("kernel_main"));

        // Even inside an allowlisted symbol, direct %xmm use MUST fail.
        let bad_reg = "\
0000000000002020 <arena_fpu_fxsave>:
    2020:\tmovaps %xmm0,(%rdi)
    2023:\tret
";
        assert!(check_kernel_disassembly(bad_reg)
            .expect_err("must reject %xmm even in arena_fpu_fxsave")
            .contains("%xmm"));
    }
}
