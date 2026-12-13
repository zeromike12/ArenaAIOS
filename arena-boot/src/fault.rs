//! Handoff fault injection for qualification images.
//!
//! The kernel's rejection path is a security boundary, so it is proven on the
//! real guest rather than trusted from host tests. The kernel refuses to accept
//! a malformed handoff, but the *loader* pre-validates the handoff it produces
//! (`write_handoff` runs the same rules), so a fault cannot be introduced
//! before validation without the loader aborting first.
//!
//! Therefore: the fault image corrupts the handoff **after**
//! `ExitBootServices` succeeds and **after** pre-flight validation, immediately
//! before the jump. That is exactly the threat model the kernel defends
//! against (a handoff corrupted between producer validation and consumer
//! use), and it is why the fault images exist as separate artifacts with
//! separate hashes.
//!
//! The fault identifier is a **build-time constant** (`ARENA_FAULT`), never a
//! runtime input: a product image cannot be told to corrupt itself, and the
//! production loader contains no reference to this module's corruption code
//! path (it is compiled only when `ARENA_FAULT` is set; `xtask` asserts the
//! production loader's behaviour by building and booting it).

/// Supported corruptions, in build order.
pub const FAULTS: [&str; 5] = [
    "bad-magic",
    "bad-version",
    "bad-size",
    "bad-flags",
    "behavior",
];

/// Build-time fault selection (`ARENA_FAULT`), or `None` for every other
/// image kind. `xtask` sets this only for `fault*` loads.
pub const FAULT: Option<&str> = option_env!("ARENA_FAULT");

/// True when this loader build carries a fault injection.
pub fn active() -> bool {
    matches!(FAULT, Some(f) if !f.is_empty())
}

/// Human-readable identity for serial evidence.
pub fn label() -> &'static str {
    match FAULT {
        Some(f) if !f.is_empty() => f,
        _ => "none",
    }
}

/// Apply the configured corruption to a writable handoff.
///
/// Returns the descriptive token written to serial evidence, or `None` when no
/// fault is configured (production, normal, qualify, hang, panic loaders).
///
/// # Safety
///
/// `info` must point at the reserved, writable `BootInfo` page, and the caller
/// must already have completed `ExitBootServices` (nothing here may touch a
/// boot service). Called only from the fault build path.
pub unsafe fn corrupt(info: *mut arena_abi::handoff::BootInfo) -> Option<&'static str> {
    let fault = FAULT?;
    match fault {
        "bad-magic" => {
            // SAFETY: caller guarantees a writable, mapped handoff page.
            unsafe { (*info).magic ^= 0xffff_ffff };
            Some("magic-corrupted")
        }
        "bad-version" => {
            // SAFETY: as above.
            unsafe { (*info).abi_version = arena_abi::handoff::ABI_VERSION + 1 };
            Some("version-corrupted")
        }
        "bad-size" => {
            // SAFETY: as above.
            unsafe { (*info).size = 0x88 };
            Some("size-corrupted")
        }
        "bad-flags" => {
            // SAFETY: as above.
            unsafe { (*info).flags |= 0x8000_0000 };
            Some("flags-corrupted")
        }
        "behavior" => {
            // Force the *normal* behaviour on a qualification kernel build,
            // which `variant::cross_check` must refuse ("behavior-not-qualify").
            // SAFETY: as above.
            unsafe { (*info).test_behavior = 0 };
            Some("behavior-forced-normal")
        }
        _ => None,
    }
}
