//! Pure kernel logic, host-testable.
//!
//! The kernel ships as a freestanding binary that only links for
//! `x86_64-unknown-none`: it defines `_start`, has no `main`, and owns the
//! `panic_handler`. None of that can be linked on the host, which is why the
//! logic that does not touch hardware lives here as a library target:
//!
//! * [`sha256`] — the digest used to prove the loaded image matches the
//!   validated image, with FIPS 180-4 vectors as host tests;
//! * [`variant`] — the build-kind/behaviour matrix, including the full
//!   fail-closed table as host tests.
//!
//! Everything that needs ports, inline assembly or the linker script
//! (`entry`, `arch`, `serial`, `runtime`, `guest`) stays in the binary. This
//! crate contains no I/O and no `unsafe`.
//!
//! ```text
//! cargo test  -p arena-kernel --lib                    # host, pure logic
//! cargo build -p arena-kernel --target x86_64-unknown-none   # real kernel
//! ```

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

pub mod cap_model;
pub mod clock;
pub mod cpu;
pub mod fpu_model;
pub mod heap;
pub mod idt;
pub mod paging;
pub mod phys;
pub mod pic_pit;
pub mod sched_core;
pub mod sha256;
pub mod stack;
pub mod sync_model;
pub mod variant;
