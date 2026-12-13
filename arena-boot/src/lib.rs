//! Pure loader logic, host-testable.
//!
//! The loader binary only links for `x86_64-unknown-uefi` (it defines
//! `efi_main`, has no `main`, and owns the `panic_handler`). The modules that
//! do not touch firmware live here so host tests can run:
//!
//! * [`sha256`] — the digest that proves the loaded image window matches the
//!   validated ELF bytes, with FIPS 180-4 vectors as host tests;
//! * [`kernel_image`] — the parser that applies [`arena_abi::elf`] policy to the
//!   embedded kernel, including the reject paths.
//!
//! ```text
//! cargo test  -p arena-boot --lib                      # host
//! cargo build -p arena-boot --target x86_64-unknown-uefi   # real loader
//! ```

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod kernel_image;
pub mod sha256;
