//! Build script for `arena-kernel`.
//!
//! Supplies the linker script and the flags that keep the produced ELF
//! compatible with the ArenaOS loader contract (see `kernel.ld` and
//! `docs/BOOT-ABI.md`):
//!
//! * `-T kernel.ld` — clean 3-segment PIE layout from base 0x0;
//! * `-pie` + `--no-dynamic-linker` — relocatable static PIE (`ET_DYN`), so
//!   the loader can place the kernel in UEFI `AllocateAnyPages` memory;
//! * `-z noseparate-code` — clean page separation per `PHDRS`;
//! * `--build-id=none` — no nondeterministic build-id section;
//! * `--gc-sections` — drop unused sections before layout.
//!
//! `ARENA_KERNEL_KIND` and `ARENA_KERNEL_SOURCE_SHA256` are forwarded with
//! `cargo:rustc-env`. Cargo treats a changed `rustc-env` value as a change to
//! the crate, so switching image kind reliably recompiles the kernel (no stale
//! binary can be shipped under a new kind).
//!
//! The link arguments are skipped for the host (test) build: the kernel
//! linker script addresses freestanding x86-64 only, and the host build exists
//! solely to run the crate's pure-module unit tests.

use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let script = manifest.join("kernel.ld");
    if !script.exists() {
        panic!("kernel.ld missing at {}", script.display());
    }
    println!("cargo:rerun-if-changed=kernel.ld");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=ARENA_KERNEL_KIND");
    println!("cargo:rerun-if-env-changed=ARENA_KERNEL_SOURCE_SHA256");

    let kind = std::env::var("ARENA_KERNEL_KIND").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=ARENA_KERNEL_KIND={kind}");
    if let Ok(sha) = std::env::var("ARENA_KERNEL_SOURCE_SHA256") {
        if !sha.is_empty() {
            println!("cargo:rustc-env=ARENA_KERNEL_SOURCE_SHA256={sha}");
        }
    }

    let target = std::env::var("TARGET").unwrap_or_default();
    let host = std::env::var("HOST").unwrap_or_default();
    if target == host || target.is_empty() {
        // Host build: unit tests for pure modules only.
        return;
    }

    println!("cargo:rustc-link-arg=-T{}", script.display());
    println!("cargo:rustc-link-arg=-pie");
    println!("cargo:rustc-link-arg=--no-dynamic-linker");
    println!("cargo:rustc-link-arg=-z");
    println!("cargo:rustc-link-arg=noseparate-code");
    println!("cargo:rustc-link-arg=--build-id=none");
    println!("cargo:rustc-link-arg=--gc-sections");
}
