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
    cross_check_for(KIND, HAS_TEST_EXIT, behavior)
}

/// Pure variant/feature cross-check so host tests cover the complete matrix.
pub fn cross_check_for(
    kind: &str,
    has_test_exit: bool,
    behavior: TestBehavior,
) -> Result<(), &'static str> {
    match (kind, behavior) {
        ("normal", TestBehavior::Normal) => Ok(()),
        ("normal", _) => Err("behavior-not-normal"),
        ("qualify", TestBehavior::Qualify) if has_test_exit => Ok(()),
        ("fault", TestBehavior::Qualify) if has_test_exit => Ok(()),
        ("hang", TestBehavior::Hang) if has_test_exit => Ok(()),
        ("panic", TestBehavior::PanicProbe) if has_test_exit => Ok(()),
        ("fatalexc", TestBehavior::FatalExceptionProbe) if has_test_exit => Ok(()),
        ("doublefault", TestBehavior::DoubleFaultProbe) if has_test_exit => Ok(()),
        ("guardfault", TestBehavior::GuardPageProbe) if has_test_exit => Ok(()),
        ("qualify", _)
        | ("fault", _)
        | ("hang", _)
        | ("panic", _)
        | ("fatalexc", _)
        | ("doublefault", _)
        | ("guardfault", _)
            if !has_test_exit =>
        {
            Err("test-exit-not-compiled")
        }
        ("qualify", _) | ("fault", _) => Err("behavior-not-qualify"),
        ("hang", _) => Err("behavior-not-hang"),
        ("panic", _) => Err("behavior-not-panic-probe"),
        ("fatalexc", _) => Err("behavior-not-fatal-exception-probe"),
        ("doublefault", _) => Err("behavior-not-double-fault-probe"),
        ("guardfault", _) => Err("behavior-not-guard-page-probe"),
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
        "fatalexc" => Ok(TestBehavior::FatalExceptionProbe),
        "doublefault" => Ok(TestBehavior::DoubleFaultProbe),
        "guardfault" => Ok(TestBehavior::GuardPageProbe),
        _ => Err("unknown-build-kind"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_kind_has_one_required_behavior() {
        for kind in [
            "normal",
            "qualify",
            "hang",
            "panic",
            "fault",
            "fatalexc",
            "doublefault",
            "guardfault",
        ] {
            assert!(required_behavior(kind).is_ok(), "{kind}");
        }
        assert_eq!(required_behavior("normal"), Ok(TestBehavior::Normal));
        assert_eq!(required_behavior("qualify"), Ok(TestBehavior::Qualify));
        assert_eq!(required_behavior("fault"), Ok(TestBehavior::Qualify));
        assert_eq!(required_behavior("hang"), Ok(TestBehavior::Hang));
        assert_eq!(required_behavior("panic"), Ok(TestBehavior::PanicProbe));
        assert_eq!(
            required_behavior("fatalexc"),
            Ok(TestBehavior::FatalExceptionProbe)
        );
        assert_eq!(
            required_behavior("doublefault"),
            Ok(TestBehavior::DoubleFaultProbe)
        );
        assert_eq!(
            required_behavior("guardfault"),
            Ok(TestBehavior::GuardPageProbe)
        );
        assert!(required_behavior("").is_err());
    }

    #[test]
    fn cross_check_matrix_is_fail_closed() {
        // Without ARENA_KERNEL_KIND, the host library target defaults to
        // KIND = "unknown" and rejects every behaviour.
        assert_eq!(cross_check(TestBehavior::Normal), Err("unknown-build-kind"));
        assert_eq!(
            cross_check(TestBehavior::Qualify),
            Err("unknown-build-kind")
        );

        // Normal build accepts only Normal, regardless of test-exit.
        assert_eq!(
            cross_check_for("normal", false, TestBehavior::Normal),
            Ok(())
        );
        assert_eq!(
            cross_check_for("normal", false, TestBehavior::Qualify),
            Err("behavior-not-normal")
        );
        assert_eq!(
            cross_check_for("normal", false, TestBehavior::FatalExceptionProbe),
            Err("behavior-not-normal")
        );
        assert_eq!(
            cross_check_for("normal", false, TestBehavior::DoubleFaultProbe),
            Err("behavior-not-normal")
        );
        assert_eq!(
            cross_check_for("normal", false, TestBehavior::GuardPageProbe),
            Err("behavior-not-normal")
        );
        // Test-only builds require test-exit and their exact behaviour.
        assert_eq!(
            cross_check_for("qualify", false, TestBehavior::Qualify),
            Err("test-exit-not-compiled")
        );
        assert_eq!(
            cross_check_for("qualify", true, TestBehavior::Qualify),
            Ok(())
        );
        assert_eq!(
            cross_check_for("fault", true, TestBehavior::Normal),
            Err("behavior-not-qualify")
        );
        assert_eq!(cross_check_for("hang", true, TestBehavior::Hang), Ok(()));
        assert_eq!(
            cross_check_for("panic", true, TestBehavior::PanicProbe),
            Ok(())
        );
        assert_eq!(
            cross_check_for("fatalexc", false, TestBehavior::FatalExceptionProbe),
            Err("test-exit-not-compiled")
        );
        assert_eq!(
            cross_check_for("fatalexc", true, TestBehavior::FatalExceptionProbe),
            Ok(())
        );
        assert_eq!(
            cross_check_for("fatalexc", true, TestBehavior::Qualify),
            Err("behavior-not-fatal-exception-probe")
        );
        assert_eq!(
            cross_check_for("doublefault", false, TestBehavior::DoubleFaultProbe),
            Err("test-exit-not-compiled")
        );
        assert_eq!(
            cross_check_for("doublefault", true, TestBehavior::DoubleFaultProbe),
            Ok(())
        );
        assert_eq!(
            cross_check_for("doublefault", true, TestBehavior::FatalExceptionProbe),
            Err("behavior-not-double-fault-probe")
        );
        assert_eq!(
            cross_check_for("guardfault", false, TestBehavior::GuardPageProbe),
            Err("test-exit-not-compiled")
        );
        assert_eq!(
            cross_check_for("guardfault", true, TestBehavior::GuardPageProbe),
            Ok(())
        );
        assert_eq!(
            cross_check_for("guardfault", true, TestBehavior::Qualify),
            Err("behavior-not-guard-page-probe")
        );
    }
}
