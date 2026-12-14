//! Build script for `arena-boot`.
//!
//! The loader embeds the kernel ELF with `include_bytes!`, but the path to
//! that ELF depends on the machine and the build kind, so it cannot be a
//! literal in the source tree: a committed literal would be wrong everywhere
//! else, and a *generated* literal changes on every machine.
//!
//! Generating the source file was the original approach and it made the tree
//! impossible to keep formatted: `xtask` rewrote `kernel_blob.rs` with an
//! absolute host path on every product build, so `cargo fmt --check` compared
//! a checkout-specific `include_bytes!(r"/home/runner/...")` against a
//! placeholder and always failed.
//!
//! Instead the path arrives as `ARENA_KERNEL_ELF` — the same variable `xtask`
//! already exports for the loader build — and is forwarded here as
//! `cargo:rustc-env`. `kernel_blob.rs` then reads it with `env!`, so the file
//! is constant and only the variable changes.
//!
//! When the variable is absent (a plain `cargo build` of the workspace, or a
//! host test run) the placeholder path is used: it does not exist, so the
//! embed fails closed at *link* time for the binary only — which is correct,
//! because a loader without a kernel is not a product artifact. The library
//! target never includes the blob, so host tests are unaffected.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=ARENA_KERNEL_ELF");

    let path = std::env::var("ARENA_KERNEL_ELF")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| {
            // Deliberately a path that cannot exist: embedding it must fail
            // loudly rather than silently produce a loader with no kernel.
            let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
            manifest
                .join("..")
                .join("target")
                .join("ARENA_KERNEL_ELF-not-set")
                .display()
                .to_string()
        });

    if std::path::Path::new(&path).exists() {
        println!("cargo:rerun-if-changed={path}");
    }
    println!("cargo:rustc-env=ARENA_KERNEL_ELF={path}");
}
