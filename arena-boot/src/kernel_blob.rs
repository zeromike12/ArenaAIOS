//! Build-time-embedded kernel ELF bytes.
//!
//! The loader contains the exact bytes it loads, so it needs no filesystem
//! protocol at all: the only boot medium is the firmware image itself.
//!
//! # Why the path is an environment variable
//!
//! The path to the built kernel depends on the machine and the kernel kind.
//! Embedding a literal here (or generating this file with a literal) makes the
//! source tree depend on where it was built, which breaks reproducible checks
//! like `cargo fmt --check` — the generated literal was a host absolute path,
//! so it could never match what was committed.
//!
//! `arena-boot/build.rs` forwards `ARENA_KERNEL_ELF` (set by `xtask` for every
//! product build) as `cargo:rustc-env`, and this file reads it at compile time.
//! The file itself is therefore constant, and the variable is what varies.
//!
//! When the variable is absent the build script substitutes a path that cannot
//! exist, so a `cargo build -p arena-boot --features bin` without a kernel
//! fails at link time instead of silently producing a kernel-less loader. The
//! library target does not include the blob, so host tests are unaffected.

/// Embedded kernel ELF bytes, from `$ARENA_KERNEL_ELF`.
pub static KERNEL_ELF: &[u8] = include_bytes!(env!("ARENA_KERNEL_ELF"));
