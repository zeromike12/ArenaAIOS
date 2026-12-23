//! Disk image construction and bounded QEMU execution.
//!
//! # Fixed VM specification (P00)
//!
//! ```text
//! machine      pc,accel=tcg            (TCG by explicit selection; see ADR-0003)
//! cpu          max
//! smp          1
//! memory       256 MiB
//! display      none                    (GOP metadata is captured, no pixels written)
//! serial       file:<case>.log         (raw evidence, never host-synthesised)
//! debugcon     file:<case>.debugcon    (OVMF debug output for failure diagnosis)
//! storage      raw FAT superfloppy, if=ide
//! exit device  isa-debug-exit,iobase=0xf4,iosize=0x04
//! network      none
//! reboot       disabled (-no-reboot)
//! firmware     OVMF code+vars as two pflash drives (both required)
//! ```
//!
//! # Bounded execution
//!
//! Every boot runs under a *host-side* deadline (`std::process::Child` +
//! poll). On expiry the child is killed and the attempt is reported as
//! `timeout = true` with the real signal/death status, so a hang can never be
//! mistaken for a normal return and no fixed `sleep` is used for readiness.

#![allow(dead_code)]

use crate::env;
use crate::screenshot;
use crate::sys;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Exit status the runner reports for a boot it had to stop.
///
/// GNU `timeout` uses 124; matching it keeps the classifier table honest and
/// independent of how the child was killed (SIGTERM vs SIGKILL).
pub const RUNNER_TIMEOUT_STATUS: i32 = 124;

/// One image to build and boot.
pub struct BootPlan {
    /// Case id (`q`, `q512`, `n`, `h`, `p`, `x0`, `x1`, `x2`, `f0`..).
    pub case_id: String,
    /// Loader EFI to put in the image.
    pub loader: PathBuf,
    /// Image file name (`arenaos.img`, `arenaos-qualify.img`, ...).
    pub image_name: String,
    /// Deadline for the boot, seconds.
    pub timeout_s: u64,
    /// Guest VM RAM size in MiB (default 256; also tested at 512 in P02).
    pub mem_mb: u32,
}

/// Result of a bounded boot.
#[derive(Debug, Clone)]
pub struct BootOutcome {
    pub qemu_status: i32,
    /// Status as reported by the OS, before timeout normalisation.
    pub raw_qemu_status: i32,
    pub timed_out: bool,
    pub duration_ms: u128,
    pub serial: String,
    pub serial_path: PathBuf,
    pub qemu_stderr: String,
    pub image_sha256: String,
    pub loader_sha256: String,
    pub firmware_sha256: String,
    pub command_line: String,
    pub machine: String,
    /// Live QEMU framebuffer screenshot captured over QMP (`*-qemu-display.png`).
    pub display_screenshot: Option<PathBuf>,
}

/// Build a FAT superfloppy image containing `\EFI\BOOT\BOOTX64.EFI`.
pub fn build_image(loader: &Path, out: &Path, sha_tag: &str) -> Result<(), String> {
    if !loader.is_file() {
        return Err(format!("loader missing: {}", loader.display()));
    }
    sys::ensure_dir(out.parent().unwrap_or(Path::new("."))).map_err(|e| e.to_string())?;
    if out.exists() {
        std::fs::remove_file(out).map_err(|e| e.to_string())?;
    }
    const SIZE_MB: u64 = 64;
    let f = std::fs::File::create(out).map_err(|e| format!("create image: {e}"))?;
    f.set_len(SIZE_MB * 1024 * 1024)
        .map_err(|e| format!("size image: {e}"))?;
    drop(f);
    let r = sys::run(
        "mkfs.vfat",
        &["-n", sha_tag, &out.display().to_string()],
        None,
        &[],
    );
    if !r.success() {
        return Err(format!(
            "mkfs.vfat failed: {}\n{}",
            r.command_line(),
            r.stderr
        ));
    }
    for dir in ["::/EFI", "::/EFI/BOOT"] {
        let r = sys::run("mmd", &["-i", &out.display().to_string(), dir], None, &[]);
        if !r.success() {
            return Err(format!("mmd {dir} failed: {}", r.stderr));
        }
    }
    let r = sys::run(
        "mcopy",
        &[
            "-i",
            &out.display().to_string(),
            &loader.display().to_string(),
            "::/EFI/BOOT/BOOTX64.EFI",
        ],
        None,
        &[],
    );
    if !r.success() {
        return Err(format!("mcopy failed: {}", r.stderr));
    }
    Ok(())
}

/// Boot one image under QEMU/OVMF with a hard host-side deadline and live QMP
/// framebuffer capture (Rule 22).
pub fn boot(plan: &BootPlan, art_dir: &Path) -> Result<BootOutcome, String> {
    let (code, vars) = env::find_ovmf().ok_or_else(|| {
        "OVMF firmware not found (install 'ovmf' or set OVMF_CODE/OVMF_VARS)".to_string()
    })?;
    let base = plan.case_id.clone();
    let image = art_dir.join("images").join(&plan.image_name);
    build_image(&plan.loader, &image, "ARENAOS")?;
    let image_sha256 = sys::sha256_file(&image).map_err(|e| e.to_string())?;
    let loader_sha256 = sys::sha256_file(&plan.loader).map_err(|e| e.to_string())?;
    let firmware_sha256 = sys::sha256_file(&code).map_err(|e| e.to_string())?;

    // Per-boot firmware vars copy: never modify the system image, never share
    // state between cases.
    let vars_copy = art_dir.join("images").join(format!("OVMF_VARS-{base}.fd"));
    sys::copy(&vars, &vars_copy).map_err(|e| format!("copy OVMF vars: {e}"))?;

    sys::ensure_dir(&art_dir.join("serial")).map_err(|e| format!("create serial dir: {e}"))?;
    sys::ensure_dir(&art_dir.join("screenshots"))
        .map_err(|e| format!("create screenshots dir: {e}"))?;
    let serial_path = art_dir.join("serial").join(format!("{base}.log"));
    let debugcon = art_dir.join("serial").join(format!("{base}.debugcon.log"));
    let stderr_path = art_dir
        .join("serial")
        .join(format!("{base}.qemu.stderr.log"));
    let display_png_path = art_dir
        .join("screenshots")
        .join(format!("{base}-qemu-display.png"));
    // Short /tmp Unix socket path avoids Linux's 108-byte sun_path limit.
    let qmp_sock =
        std::env::temp_dir().join(format!("arenaos-qmp-{}-{base}.sock", std::process::id()));
    for p in [
        &serial_path,
        &debugcon,
        &stderr_path,
        &display_png_path,
        &qmp_sock,
    ] {
        let _ = std::fs::remove_file(p);
    }

    let mem_arg = format!("{}M", plan.mem_mb);
    let machine = format!("pc,accel=tcg,cpu=max,smp=1,mem={mem_arg}");
    let args: Vec<String> = vec![
        "-machine".into(),
        "pc,accel=tcg".into(),
        "-cpu".into(),
        "max".into(),
        "-smp".into(),
        "1".into(),
        "-m".into(),
        mem_arg,
        "-display".into(),
        "none".into(),
        "-qmp".into(),
        format!("unix:{},server=on,wait=off", qmp_sock.display()),
        "-drive".into(),
        format!("if=pflash,format=raw,readonly=on,file={}", code.display()),
        "-drive".into(),
        format!("if=pflash,format=raw,file={}", vars_copy.display()),
        "-serial".into(),
        format!("file:{}", serial_path.display()),
        "-debugcon".into(),
        format!("file:{}", debugcon.display()),
        "-global".into(),
        "isa-debugcon.iobase=0x402".into(),
        "-drive".into(),
        format!("format=raw,file={},if=ide", image.display()),
        "-device".into(),
        "isa-debug-exit,iobase=0xf4,iosize=0x04".into(),
        "-net".into(),
        "none".into(),
        "-no-reboot".into(),
    ];
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push("qemu-system-x86_64".to_string());
    full_args.extend(args.clone());

    let start = Instant::now();
    let stderr_file = std::fs::File::create(&stderr_path).map_err(|e| e.to_string())?;
    let mut child = Command::new("qemu-system-x86_64")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .map_err(|e| format!("spawn qemu: {e}"))?;

    let deadline = Duration::from_secs(plan.timeout_s);
    let mut timed_out = false;
    let mut display_captured = false;
    let is_long_resident = base == "n" || base == "run";
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let elapsed = start.elapsed();
                if !display_captured && qmp_sock.exists() {
                    let serial_now = std::fs::read_to_string(&serial_path).unwrap_or_default();
                    let ready = if is_long_resident {
                        serial_now.contains("ARENAOS-KERNEL-HEARTBEAT")
                            || serial_now.contains("ARENAOS-KERNEL-IDLE")
                            || elapsed >= Duration::from_secs(6)
                    } else {
                        serial_now.contains("ARENAOS-KERNEL-HANDOFF")
                            || serial_now.contains("ARENAOS-KERNEL-ENTRY")
                            || serial_now.contains("ARENAOS-BOOT-EXITOK")
                            || serial_now.contains("ARENAOS-BOOT stage=framebuffer")
                    };
                    if ready
                        && screenshot::capture_qmp_display_png(&qmp_sock, &display_png_path).is_ok()
                    {
                        display_captured = true;
                    }
                }
                if elapsed > deadline {
                    if !display_captured
                        && qmp_sock.exists()
                        && screenshot::capture_qmp_display_png(&qmp_sock, &display_png_path).is_ok()
                    {
                        display_captured = true;
                    }
                    timed_out = true;
                    let _ = child.kill();
                    let reaped = child.wait().map_err(|e| format!("wait after kill: {e}"))?;
                    break reaped;
                }
                std::thread::sleep(Duration::from_millis(if display_captured {
                    20
                } else {
                    10
                }));
            }
            Err(e) => {
                let _ = std::fs::remove_file(&qmp_sock);
                return Err(format!("wait for qemu: {e}"));
            }
        }
    };
    let _ = std::fs::remove_file(&qmp_sock);
    let duration_ms = start.elapsed().as_millis();
    // A killed child yields SIGKILL (137 via the 128+signal convention). The
    // classifier's contract for every timeout case is 124, which is also what
    // GNU `timeout` reports, so `timed_out` is the single source of truth and
    // the raw status is recorded separately for diagnosis.
    let raw_status = status.code().unwrap_or_else(|| {
        use std::os::unix::process::ExitStatusExt;
        128 + status.signal().unwrap_or(0)
    });
    let qemu_status = if timed_out {
        RUNNER_TIMEOUT_STATUS
    } else {
        raw_status
    };
    let serial = sys::read(&serial_path).unwrap_or_default();
    let qemu_stderr = sys::read(&stderr_path).unwrap_or_default();
    let display_screenshot = if display_captured && display_png_path.is_file() {
        Some(display_png_path)
    } else {
        None
    };

    Ok(BootOutcome {
        qemu_status,
        raw_qemu_status: raw_status,
        timed_out,
        duration_ms,
        serial,
        serial_path,
        qemu_stderr,
        image_sha256,
        loader_sha256,
        firmware_sha256,
        command_line: full_args.join(" "),
        machine: machine.to_string(),
        display_screenshot,
    })
}
