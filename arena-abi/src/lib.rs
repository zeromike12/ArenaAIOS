//! ArenaOS shared boot ABI (`arena-abi`).
//!
//! This crate is the single source of truth for everything that crosses the
//! boundary between the ArenaOS UEFI bootloader (`arena-boot`) and the
//! freestanding ArenaOS kernel (`arena-kernel`):
//!
//! * the versioned [`handoff::BootInfo`] structure and its documented layout,
//! * the [`elf::LoaderPolicy`] the loader applies to the kernel image,
//! * the [`validate`] rules the kernel applies to the handoff it receives,
//! * the [`ports`] the product binary uses for serial evidence and the
//!   machine-verifiable guest exit,
//! * the [`marker`] and [`panic_marker`] text formats used in qualification
//!   evidence (shared with host tooling so the two can never drift).
//!
//! It is `no_std`, has no dependencies, and contains no I/O: every function is
//! pure so the *same* rules execute in the loader (producer), in the kernel
//! (consumer) and in host unit tests.
//!
//! # ABI evolution rules
//!
//! * [`handoff::ABI_VERSION`] changes only for incompatible layout changes.
//! * Adding optional, documented fields *within* a version is represented by
//!   bit flags in [`handoff::BootInfo::flags`]; the kernel must ignore unknown
//!   flags only where the field they describe carries its own size/validity
//!   information.
//! * [`handoff::MIN_ACCEPTED_VERSION`] ..= [`handoff::ABI_VERSION`] is the
//!   accepted ABI range. A loader and kernel that disagree must fail closed.

#![no_std]
// Every module is safe code except `validate`, which must read handoff-owned
// descriptors and segment records through raw pointers (they are physical
// addresses in identity-mapped memory, not Rust references). That single
// module declaration is exempted below and every unsafe block in it states its
// precondition; the rest of the crate forbids `unsafe` outright.
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]

pub mod elf;
pub mod handoff;
pub mod marker;
pub mod ports;
pub mod syscall;

// `validate` is the only module permitted to use `unsafe` (raw reads of the
// handoff's descriptor arrays, which are physical addresses). The attribute is
// applied to that one module declaration, so a new `unsafe` block anywhere
// else in the crate fails to compile. `forbid` would override the `allow`, so
// the crate denies `unsafe_code` and exempts this module explicitly.
#[allow(unsafe_code)]
pub mod validate;

/// Variant identifier used in serial evidence: the normal (non-test) product.
pub const BOOT_VARIANT_NORMAL: u32 = 0;
/// Variant identifier used in serial evidence: the P00 guest qualification image.
pub const BOOT_VARIANT_TEST: u32 = 1;
