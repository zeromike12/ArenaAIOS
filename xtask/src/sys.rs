//! Host process, filesystem and hashing helpers for `xtask`.
//!
//! No external crates: the runner must build on a freshly provisioned host
//! with no network access, using only `std`.

#![allow(dead_code)]

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

/// Result of one executed process.
pub struct Run {
    pub program: String,
    pub args: Vec<String>,
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
    pub duration: Duration,
}

impl Run {
    pub fn success(&self) -> bool {
        self.status.success()
    }

    pub fn code(&self) -> Option<i32> {
        self.status.code()
    }

    /// One-line command rendering for receipts.
    pub fn command_line(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            if a.contains(' ') {
                s.push('\'');
                s.push_str(a);
                s.push('\'');
            } else {
                s.push_str(a);
            }
        }
        s
    }
}

/// Execute a program, capture output, never inherit the terminal.
pub fn run(program: &str, args: &[&str], cwd: Option<&Path>, envs: &[(&str, String)]) -> Run {
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output();
    let duration = start.elapsed();
    match out {
        Ok(o) => Run {
            program: program.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            status: o.status,
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            duration,
        },
        Err(e) => Run {
            program: program.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            status: failed_status(),
            stdout: String::new(),
            stderr: format!("spawn failed: {e}"),
            duration,
        },
    }
}

fn failed_status() -> ExitStatus {
    use std::os::unix::process::ExitStatusExt;
    ExitStatus::from_raw(127 << 8)
}

/// Run and stream output to stdout/stderr (for long builds in CI logs).
pub fn stream(program: &str, args: &[&str], cwd: Option<&Path>, envs: &[(&str, String)]) -> Run {
    let mut r = run(program, args, cwd, envs);
    print!("{}", r.stdout);
    eprint!("{}", r.stderr);
    // Keep memory bounded for very chatty steps.
    if r.stdout.len() > 64 * 1024 {
        r.stdout.truncate(64 * 1024);
    }
    if r.stderr.len() > 64 * 1024 {
        r.stderr.truncate(64 * 1024);
    }
    r
}

/// Whether a program is on PATH (or is an absolute path that exists).
pub fn have(program: &str) -> bool {
    if program.contains('/') {
        return Path::new(program).is_file();
    }
    match std::env::var_os("PATH") {
        Some(paths) => std::env::split_paths(&paths).any(|p| p.join(program).is_file()),
        None => false,
    }
}

/// First line of `<program> --version` style output, if the program exists.
pub fn version_of(program: &str, args: &[&str]) -> Option<String> {
    if !have(program) {
        return None;
    }
    let r = run(program, args, None, &[]);
    if r.success() {
        r.stdout
            .lines()
            .chain(r.stderr.lines())
            .find(|l| !l.trim().is_empty())
            .map(|l| l.trim().to_string())
    } else {
        Some(format!(
            "present (exit {}): {}",
            r.code().unwrap_or(-1),
            r.stderr.trim()
        ))
    }
}

pub fn read(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}

pub fn write(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)
}

pub fn ensure_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)
}

pub fn exists(path: &Path) -> bool {
    path.exists()
}

pub fn mkdir_clean(path: &Path) -> std::io::Result<()> {
    if path.exists() {
        fs::remove_dir_all(path)?;
    }
    fs::create_dir_all(path)
}

pub fn copy(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(src, dst).map(|_| ())
}

/// SHA-256 of a file, streamed.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut h = crate::sha::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = crate::sha::Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

pub fn hex(d: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(d.len() * 2);
    for b in d {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Recursively hash a directory into `(relative path, sha256)` pairs.
pub fn hash_tree(root: &Path, skip: &[&str]) -> std::io::Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    fn walk(
        root: &Path,
        dir: &Path,
        skip: &[&str],
        out: &mut Vec<(String, String)>,
    ) -> std::io::Result<()> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        entries.sort();
        for path in entries {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            if skip.iter().any(|s| rel == *s) {
                continue;
            }
            if path.is_dir() {
                walk(root, &path, skip, out)?;
            } else {
                let digest = sha256_file(&path)?;
                out.push((rel, digest));
            }
        }
        Ok(())
    }
    walk(root, root, skip, &mut out)?;
    Ok(out)
}

/// Write a `sha256sum`-compatible manifest.
pub fn write_manifest(path: &Path, entries: &[(String, String)]) -> std::io::Result<()> {
    let mut s = String::new();
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (rel, digest) in sorted {
        s.push_str(&format!("{digest}  {rel}\n"));
    }
    write(path, &s)
}

/// Current UTC timestamp (RFC 3339, seconds resolution).
pub fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_rfc3339(secs)
}

/// Minimal, dependency-free UTC formatter (civil-from-days algorithm).
pub fn format_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant's algorithm, returns proleptic Gregorian date.
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Append to a file.
pub fn append(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

/// Copy a file into `dst_dir` preserving the name.
pub fn stage(src: &Path, dst_dir: &Path) -> std::io::Result<PathBuf> {
    let name = src
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no filename"))?;
    let dst = dst_dir.join(name);
    copy(src, &dst)?;
    Ok(dst)
}

/// Repository root (the workspace root = parent of xtask/).
pub fn repo_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest.parent().expect("xtask has a parent").to_path_buf()
}

/// Percent-encode for GitHub Actions annotations.
pub fn gh_encode(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Emit a `::notice::`/`::error::` annotation when running in CI.
pub fn annotate(kind: &str, msg: &str) {
    if std::env::var_os("GITHUB_ACTIONS").is_some() {
        println!("::{kind}::{}", gh_encode(msg));
    }
}
