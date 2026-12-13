//! Build identity of this kernel binary.
//!
//! The loader records the requested behaviour in the handoff; this module
//! records what the binary was actually built for. Both must agree, and the
//! agreement is checked before any behaviour runs (see `cross_check`), so a
//! test-only path cannot silently execute in the product image.

use arena_abi::validate::TestBehavior;

/// Build kind: `normal`, `qualify`, `hang`, `panic` or `fault`.
pub const KIND: &str = match option_env!("ARENA_KERNEL_KIND") {
    Some(k) => k,
    None => "unknown",
};

/// Embedded source SHA-256 recorded at build time.
pub const SOURCE: &str = match option_env!("ARENA_KERNEL_SOURCE_SHA256") {
    Some(s) => s,
    None => "unknown",
};

/// True when the test-only exit channel was compiled in.
pub const HAS_TEST_EXIT: bool = cfg!(feature = "test-exit");

/// Check that the handoff's requested behaviour is legal for this build.
///
/// Rules:
/// * `normal` build accepts only [`TestBehavior::Normal`];
/// * `qualify`/`fault` builds require the test-exit channel and accept
///   [`TestBehavior::Qualify`];
/// * `hang` builds require the test-exit channel (the image is test-only) and
///   accept [`TestBehavior::Hang`];
/// * `panic` builds require the test-exit channel and accept only
///   [`TestBehavior::PanicProbe`];
/// * an unknown build kind accepts nothing.
pub fn cross_check(behavior: TestBehavior) -> Result<(), &'static str> {
    match (KIND, behavior) {
        ("normal", TestBehavior::Normal) => Ok(()),
        ("normal", _) => Err("behavior-not-normal"),
        ("qualify", TestBehavior::Qualify) if HAS_TEST_EXIT => Ok(()),
        ("fault", TestBehavior::Qualify) if HAS_TEST_EXIT => Ok(()),
        ("hang", TestBehavior::Hang) if HAS_TEST_EXIT => Ok(()),
        ("panic", TestBehavior::PanicProbe) if HAS_TEST_EXIT => Ok(()),
        ("qualify", _) | ("fault", _) | ("hang", _) | ("panic", _) if !HAS_TEST_EXIT => {
            Err("test-exit-not-compiled")
        }
        ("qualify", _) | ("fault", _) => Err("behavior-not-qualify"),
        ("hang", _) => Err("behavior-not-hang"),
        ("panic", _) => Err("behavior-not-panic-probe"),
        _ => Err("unknown-build-kind"),
    }
}

/// What a given build kind must accept. Pure so host tests can cover the
/// full table without linking a freestanding binary.
pub fn required_behavior(kind: &str) -> Result<TestBehavior, &'static str> {
    match kind {
        "normal" => Ok(TestBehavior::Normal),
        "qualify" | "fault" => Ok(TestBehavior::Qualify),
        "hang" => Ok(TestBehavior::Hang),
        "panic" => Ok(TestBehavior::PanicProbe),
        _ => Err("unknown-build-kind"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_kind_has_one_required_behavior() {
        for kind in ["normal", "qualify", "hang", "panic", "fault"] {
            assert!(required_behavior(kind).is_ok(), "{kind}");
        }
        assert_eq!(required_behavior("normal"), Ok(TestBehavior::Normal));
        assert_eq!(required_behavior("qualify"), Ok(TestBehavior::Qualify));
        assert_eq!(required_behavior("fault"), Ok(TestBehavior::Qualify));
        assert_eq!(required_behavior("hang"), Ok(TestBehavior::Hang));
        assert_eq!(required_behavior("panic"), Ok(TestBehavior::PanicProbe));
        assert!(required_behavior("").is_err());
    }

    #[test]
    fn cross_check_matrix_is_fail_closed() {
        // The host build has no `test-exit` feature, so only the production
        // behaviour may ever be accepted here.
        if !HAS_TEST_EXIT {
            assert!(cross_check(TestBehavior::Normal).is_ok());
            assert!(cross_check(TestBehavior::Qualify).is_err());
            assert!(cross_check(TestBehavior::Hang).is_err());
            assert!(cross_check(TestBehavior::PanicProbe).is_err());
        }
    }
}
