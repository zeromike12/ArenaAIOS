//! Environment inspection (`doctor`) and toolchain discovery.

#![allow(dead_code)]

use crate::sys;
use std::path::{Path, PathBuf};

/// One `key=value` doctor fact, in reporting order.
#[derive(Debug, Clone)]
pub struct Fact {
    pub key: String,
    pub value: String,
}

/// Collected environment facts.
#[derive(Debug, Default)]
pub struct Doctor {
    pub facts: Vec<Fact>,
    pub missing: Vec<String>,
    pub ok: bool,
}

impl Doctor {
    fn fact(&mut self, key: &str, value: impl Into<String>) {
        self.facts.push(Fact {
            key: key.to_string(),
            value: value.into(),
        });
    }

    fn miss(&mut self, what: &str) {
        self.missing.push(what.to_string());
    }

    pub fn report(&self) -> String {
        let mut s = String::new();
        for f in &self.facts {
            s.push_str(&format!("{}={}\n", f.key, f.value));
        }
        if self.missing.is_empty() {
            s.push_str("doctor_result=OK\n");
        } else {
            s.push_str(&format!(
                "doctor_result=MISSING:{}\n",
                self.missing.join(" ")
            ));
        }
        s
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.facts
            .iter()
            .find(|f| f.key == key)
            .map(|f| f.value.as_str())
    }
}

/// Product targets.
pub const KERNEL_TARGET: &str = "x86_64-unknown-none";
pub const BOOT_TARGET: &str = "x86_64-unknown-uefi";

/// OVMF code image search order (matches `infra/run-case.sh`).
pub const OVMF_CODE_CANDIDATES: [&str; 4] = [
    "/usr/share/OVMF/OVMF_CODE.fd",
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/edk2/ovmf/OVMF_CODE.fd",
    "/usr/share/ovmf/OVMF_CODE.fd",
];

/// Locate the OVMF code and vars images.
///
/// Order matters: the runner passes both pflash drives, so a code image
/// without its matching vars template is not usable and the next candidate is
/// tried. (The P00-E history records a run where a missing vars file silently
/// fell back to SeaBIOS — this function refuses to repeat that class of bug.)
pub fn find_ovmf() -> Option<(PathBuf, PathBuf)> {
    for code in OVMF_CODE_CANDIDATES {
        let code = PathBuf::from(code);
        if !code.is_file() {
            continue;
        }
        let name = code.file_name()?.to_string_lossy().replace("CODE", "VARS");
        let vars = code.with_file_name(name);
        if vars.is_file() {
            return Some((code, vars));
        }
    }
    None
}

/// Run `cargo` for the pinned toolchain.
pub fn cargo(args: &[&str], cwd: &Path, envs: &[(&str, String)]) -> sys::Run {
    sys::run("cargo", args, Some(cwd), envs)
}

/// The pinned rustc/cargo versions from `rust-toolchain.toml` as installed.
pub fn rustc_version(repo: &Path) -> Option<String> {
    if !sys::have("cargo") && !Path::new("/root/.cargo/bin/cargo").exists() {
        return None;
    }
    let r = sys::run("cargo", &["-V"], Some(repo), &[]);
    if r.success() {
        Some(r.stdout.trim().to_string())
    } else {
        None
    }
}

/// Inspect the host and fill the doctor report.
pub fn inspect(repo: &Path) -> Doctor {
    let mut d = Doctor::default();
    d.fact("doctor_schema", "2");
    d.fact("phase", "P06");
    d.fact("product", "ArenaOS");
    d.fact("doctor_utc", sys::utc_now());
    let head = sys::run("git", &["rev-parse", "HEAD"], Some(repo), &[]);
    d.fact(
        "repo_commit",
        if head.success() {
            head.stdout.trim().to_string()
        } else {
            "unknown".into()
        },
    );
    let status = sys::run("git", &["status", "--porcelain"], Some(repo), &[]);
    let dirty = !status.stdout.trim().is_empty();
    d.fact("repo_dirty", dirty.to_string());
    d.fact(
        "host_os",
        std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|s| {
                s.lines().find(|l| l.starts_with("PRETTY_NAME=")).map(|l| {
                    l.trim_start_matches("PRETTY_NAME=")
                        .trim_matches('"')
                        .to_string()
                })
            })
            .unwrap_or_else(|| "unknown".into()),
    );
    d.fact("host_arch", std::env::consts::ARCH);
    if let Ok(cpu) = std::fs::read_to_string("/proc/cpuinfo") {
        if let Some(model) = cpu
            .lines()
            .find(|l| l.starts_with("model name"))
            .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
        {
            d.fact("host_cpu", model);
        }
    }
    if let Ok(mem) = std::fs::read_to_string("/proc/meminfo") {
        if let Some(line) = mem.lines().find(|l| l.starts_with("MemTotal:")) {
            d.fact(
                "host_mem",
                line.trim_start_matches("MemTotal:").trim().to_string(),
            );
        }
    }

    // ---- pinned toolchain ------------------------------------------------
    match sys::read(&repo.join("rust-toolchain.toml")) {
        Some(s) => {
            let channel = s
                .lines()
                .find(|l| l.starts_with("channel"))
                .and_then(|l| l.split('=').nth(1))
                .map(|v| v.trim().trim_matches('"').to_string())
                .unwrap_or_else(|| "unknown".into());
            d.fact("toolchain_pin", channel);
        }
        None => {
            d.fact("toolchain_pin", "MISSING");
            d.miss("rust-toolchain.toml");
        }
    }
    match rustc_version(repo) {
        Some(v) => d.fact("cargo", v),
        None => {
            d.fact("cargo", "MISSING");
            d.miss("cargo");
        }
    }
    // The installed rustc may be a rustup proxy for the pinned channel; report
    // both so reviews can see whether the pin was actually honoured.
    if let Some(v) = sys::version_of("rustc", &["--version"]) {
        d.fact("rustc_binary", v);
    }
    if sys::have("rustup") {
        let r = sys::run("rustup", &["toolchain", "list"], Some(repo), &[]);
        d.fact("rustup_toolchains", r.stdout.trim().replace('\n', ","));
    } else {
        d.fact(
            "rustup",
            "not installed (any cargo >= pinned version works)",
        );
    }
    if let Some(v) = sys::version_of("rustc", &["--version"]) {
        d.fact("rustc", v);
    } else {
        d.fact("rustc", "MISSING");
        d.miss("rustc");
    }
    // `cargo --print target-list` lists every target rustc *knows*, not the
    // ones installed, so ask rustc for the target spec directly: it fails
    // loudly when the target's core/alloc artifacts are missing.
    for target in [KERNEL_TARGET, BOOT_TARGET] {
        let r = sys::run(
            "rustc",
            &[
                "--print",
                "target-spec-json",
                "-Z",
                "unstable-options",
                "--target",
                target,
            ],
            None,
            &[],
        );
        // Stable rustc rejects -Z; fall back to a compile probe via cargo.
        let installed = if r.success() {
            true
        } else {
            let probe = sys::run(
                "cargo",
                &["check", "-p", "arena-abi", "--target", target, "-q"],
                Some(repo),
                &[],
            );
            probe.success()
        };
        d.fact(
            &format!("target_{target}"),
            if installed { "installed" } else { "MISSING" },
        );
        if !installed {
            d.miss(&format!("target:{target}"));
        }
    }
    for comp in ["rustfmt", "clippy"] {
        let ok = sys::version_of("cargo", &[comp, "--version"]).is_some();
        d.fact(
            &format!("component_{comp}"),
            if ok { "installed" } else { "MISSING" },
        );
        if !ok {
            d.miss(&format!("component:{comp}"));
        }
    }

    // ---- emulator and firmware -------------------------------------------
    if let Some(v) = sys::version_of("qemu-system-x86_64", &["--version"]) {
        d.fact("qemu", v);
        let accel = sys::run("qemu-system-x86_64", &["-accel", "help"], None, &[]);
        d.fact(
            "qemu_accels",
            accel
                .stdout
                .lines()
                .filter(|l| !l.trim().is_empty())
                .collect::<Vec<_>>()
                .join(","),
        );
    } else {
        d.fact("qemu", "MISSING");
        d.miss("qemu");
    }
    match find_ovmf() {
        Some((code, vars)) => {
            d.fact("firmware_code", code.display().to_string());
            d.fact("firmware_vars", vars.display().to_string());
            if let Ok(h) = sys::sha256_file(&code) {
                d.fact("firmware_code_sha256", h);
            }
        }
        None => {
            d.fact("firmware_code", "MISSING");
            d.miss("ovmf");
        }
    }
    d.fact(
        "kvm",
        if Path::new("/dev/kvm").exists() {
            "/dev/kvm present (not used in P01; TCG selected)"
        } else {
            "absent"
        },
    );
    d.fact("backend_selected", "tcg");

    // ---- image tools ------------------------------------------------------
    for (tool, pkg) in [("mkfs.vfat", "dosfstools"), ("mcopy", "mtools")] {
        if sys::have(tool) {
            d.fact(&format!("tool_{tool}"), "installed");
        } else {
            d.fact(&format!("tool_{tool}"), "MISSING");
            d.miss(pkg);
        }
    }
    for tool in ["readelf", "objdump", "file", "python3", "sha256sum", "git"] {
        match sys::version_of(tool, &["--version"]) {
            Some(v) => d.fact(&format!("tool_{tool}"), v),
            None => {
                d.fact(&format!("tool_{tool}"), "MISSING");
                d.miss(tool);
            }
        }
    }

    // ---- installed package versions (Debian/Ubuntu) ----------------------
    for pkg in [
        "qemu-system-x86",
        "ovmf",
        "mtools",
        "dosfstools",
        "binutils",
        "file",
    ] {
        let r = sys::run("dpkg-query", &["-W", "-f=${Version}", pkg], None, &[]);
        let key = format!("pkg_{}", pkg.replace('-', "_"));
        if r.success() && !r.stdout.trim().is_empty() {
            d.fact(&key, r.stdout.trim().to_string());
        } else {
            d.fact(&key, "not-installed");
        }
    }

    d.ok = d.missing.is_empty();
    d
}
