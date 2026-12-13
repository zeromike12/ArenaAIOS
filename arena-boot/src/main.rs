//! ArenaOS bootloader (UEFI, `x86_64-unknown-uefi`).
//!
//! # Responsibilities (P00)
//!
//! 1. Run as a genuine UEFI application (`efi_main`).
//! 2. Locate and validate the embedded kernel ELF using [`arena_abi::elf`]'s
//!    rules (the *same* rules the kernel applies to the handoff and host tests
//!    apply to the loader).
//! 3. Reserve conventional memory for the image, the initial stack, the
//!    handoff and a fixed scratch arena; zero it all before handing it over.
//! 4. Copy the PT_LOAD segments, zero-fill `p_memsz > p_filesz`, and compute
//!    the SHA-256 of the exact kernel bytes.
//! 5. Capture the UEFI memory map, GOP framebuffer metadata and ACPI RSDP.
//! 6. Fill and self-validate the versioned [`arena_abi::handoff::BootInfo`].
//! 7. Call `ExitBootServices`, retrying on `EFI_INVALID_PARAMETER` with a
//!    refreshed map ("stale memory map retry").
//! 8. Jump to the kernel entry with the handoff pointer in `rdi`, a 16-byte
//!    aligned stack and interrupts disabled.
//!
//! The loader performs no work after a successful `ExitBootServices` other
//! than the documented jump; it holds no boot-service function pointers and
//! uses a fixed arena instead of allocator calls after exit.
//!
//! # Scope
//!
//! Deliberately *not* here: an allocator, page tables, PCIe, block I/O, any
//! user-visible loader UI, or a kernel that runs multiple cores. See
//! `docs/BOOT-ABI.md` and `docs/LIMITATIONS.md`.
//!
//! # Host testing
//!
//! This binary only links for `x86_64-unknown-uefi`. The pure modules are
//! compiled from the `lib` target of this crate and tested on the host with
//! `cargo test -p arena-boot --lib`.

#![no_std]
#![no_main]
#![deny(missing_docs)]

mod arch;
mod efivar;
mod fault;
mod kernel_blob;
mod loader;
mod serial;

// Pure modules live in the library target of this crate so host tests can
// reach them without linking a UEFI binary.
pub use arena_boot::{kernel_image, sha256};

use arena_abi::marker;

/// Kernel image code name, supplied by the build (`ARENA_KERNEL_KIND`).
pub(crate) fn image_kind() -> &'static str {
    match option_env!("ARENA_KERNEL_KIND") {
        Some(k) => k,
        None => "unknown",
    }
}

/// Kernel ELF bytes embedded at build time (see `kernel_blob.rs`).
///
/// `xtask` rewrites `kernel_blob.rs` with `include_bytes!` pointing at the
/// built kernel; the committed placeholder is empty and fails closed at boot.
pub(crate) fn embedded_kernel() -> &'static [u8] {
    kernel_blob::KERNEL_ELF
}

/// UEFI entry point.
///
/// # Safety
///
/// Called by firmware with a valid image handle and system table pointer.
#[no_mangle]
pub extern "efiapi" fn efi_main(
    image_handle: *mut core::ffi::c_void,
    system_table: *mut core::ffi::c_void,
) -> usize {
    serial::init();

    let failure = |reason: &str| -> usize {
        serial::print(marker::BOOT_FAIL);
        serial::print(" reason=");
        serial::print(reason);
        serial::print("\n");
        // Give firmware a defined failure status without pretending success.
        1
    };

    if system_table.is_null() || image_handle.is_null() {
        return failure("null-system-table");
    }

    // SAFETY: firmware passes a valid EFI_SYSTEM_TABLE; the loader only reads
    // the fields it needs and never stores boot-service pointers for use after
    // ExitBootServices.
    let st = unsafe { &*(system_table as *const efivar::SystemTable) };
    // SAFETY: same contract as above; the signature is checked first.
    let sig = st.hdr.signature;
    if sig != efivar::SYSTEM_TABLE_SIGNATURE {
        return failure("bad-system-table-signature");
    }

    let blob = embedded_kernel();
    if blob.is_empty() {
        return failure("kernel-not-embedded");
    }

    // SAFETY: signature validated above; calls follow the UEFI protocol.
    match unsafe { loader::run(image_handle, st, blob, image_kind()) } {
        loader::Outcome::KernelStarted => {
            // Unreachable in a correct boot: the kernel never returns.
            failure("kernel-returned")
        }
        loader::Outcome::Failed(reason) => failure(reason),
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    serial::print(marker::KERNEL_PANIC);
    serial::print(" source=bootloader\n");
    // Halt instead of returning a bogus status to firmware.
    loop {
        arch::halt();
    }
}
