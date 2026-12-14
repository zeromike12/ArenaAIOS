//! Pure kernel monotonic clock arithmetic, tick-to-duration conversion, and
//! deadline comparison semantics (host-testable, `#![forbid(unsafe_code)]`).
//!
//! # Hardware timing contract (8254 PIT Channel 0, ADR-0007 / ADR-0009)
//!
//! * Input oscillator frequency: `PIT_BASE_HZ = 1_193_182 Hz`.
//! * Nominal periodic rate: `TIMER_HZ = 100 Hz`.
//! * Actual programmed 16-bit Mode 2 divisor: `ACTUAL_PIT_DIVISOR = 11_932`.
//! * Exact hardware tick frequency:
//!   `1_193_182 / 11_932 ≈ 99.99849145 Hz`.
//! * Exact tick period:
//!   `11_932 / 1_193_182 s ≈ 10_000_150.857 ns` (~10.000151 ms).
//! * **Resolution & quantization:** Monotonic time advances strictly in whole
//!   PIT IRQ 0 tick steps (~10 ms quantization). Durations are represented in
//!   nanoseconds for a stable, forward-compatible kernel interface, **not** as
//!   a claim of nanosecond precision or wall-clock accuracy.
//! * **TCG scheduling limitations:** Under QEMU TCG (`-machine pc,accel=tcg`),
//!   host CPU scheduling jitter can delay individual timer interrupts; tests
//!   verify monotonic progression and non-premature sleep expiration rather
//!   than hard real-time sub-millisecond latency.
//! * **Overflow & wraparound:**
//!   - At ~100 Hz, the 64-bit tick counter does not wrap for ~5.84 billion
//!     years (`2^64 / 100 s`).
//!   - Nanosecond conversions saturate cleanly at `u64::MAX` (~584.9 years)
//!     instead of wrapping backwards.
//!   - [`wrapping_deadline_reached`] is also provided for wrap-safe modular
//!     tick comparisons across a `u64::MAX -> 0` boundary.

use crate::pic_pit::{pit_divisor, PIT_BASE_HZ, TIMER_HZ};

/// Nanoseconds per second (`10^9`).
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Nanoseconds per millisecond (`10^6`).
pub const NS_PER_MS: u64 = 1_000_000;

/// Nanoseconds per microsecond (`10^3`).
pub const NS_PER_US: u64 = 1_000;

/// 8254 PIT input oscillator frequency in Hz as `u64`.
pub const PIT_INPUT_HZ: u64 = PIT_BASE_HZ as u64;

/// Nominal configured tick frequency in Hz (`100 Hz`).
pub const NOMINAL_TICK_HZ: u64 = TIMER_HZ as u64;

/// Actual 16-bit Mode 2 divisor programmed into 8254 PIT Channel 0 (`11_932`).
pub const ACTUAL_PIT_DIVISOR: u64 = match pit_divisor(TIMER_HZ) {
    Some(d) => d as u64,
    None => 11_932,
};

/// Floor of one exact PIT tick period in nanoseconds (`10_000_150 ns`).
pub const EXACT_TICK_NS_FLOOR: u64 =
    ((ACTUAL_PIT_DIVISOR as u128 * NS_PER_SEC as u128) / PIT_INPUT_HZ as u128) as u64;

const _: () = assert!(ACTUAL_PIT_DIVISOR == 11_932);
const _: () = assert!(EXACT_TICK_NS_FLOOR == 10_000_150);

/// Monotonic timestamp expressed in hardware PIT ticks since timer init.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonotonicInstant(pub u64);

impl MonotonicInstant {
    /// Zero epoch (timer initialization).
    pub const ZERO: Self = Self(0);

    /// Raw monotonic tick count.
    pub const fn as_ticks(self) -> u64 {
        self.0
    }

    /// Monotonic elapsed nanoseconds since timer init (quantized to PIT ticks;
    /// saturates at `u64::MAX`).
    pub const fn as_nanos(self) -> u64 {
        ticks_to_ns(self.0)
    }

    /// Saturating tick delta `self - earlier` (`0` if `earlier > self`).
    pub const fn saturating_ticks_since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    /// Saturating nanosecond delta `self - earlier` (`0` if `earlier > self`).
    pub const fn saturating_nanos_since(self, earlier: Self) -> u64 {
        ticks_to_ns(self.saturating_ticks_since(earlier))
    }

    /// Compute a deadline `ticks` in the future (saturating at `u64::MAX`).
    pub const fn checked_add_ticks(self, ticks: u64) -> Option<Self> {
        match self.0.checked_add(ticks) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// Convert `ticks` into exact floored nanoseconds using rational `u128`
/// arithmetic (`floor(ticks * ACTUAL_PIT_DIVISOR * 10^9 / PIT_INPUT_HZ)`),
/// saturating at `u64::MAX` on overflow.
///
/// Using exact rational arithmetic avoids cumulative rounding drift over long
/// uptimes compared to multiplying by a truncated per-tick constant.
pub const fn ticks_to_ns(ticks: u64) -> u64 {
    let numer = (ticks as u128) * (ACTUAL_PIT_DIVISOR as u128) * (NS_PER_SEC as u128);
    let ns = numer / (PIT_INPUT_HZ as u128);
    if ns > u64::MAX as u128 {
        u64::MAX
    } else {
        ns as u64
    }
}

/// Convert a duration in nanoseconds to the minimum whole number of PIT ticks
/// covering at least `ns` nanoseconds (ceiling division), saturating at
/// `u64::MAX`.
pub const fn ns_to_ticks_ceil(ns: u64) -> u64 {
    if ns == 0 {
        return 0;
    }
    let denom = (ACTUAL_PIT_DIVISOR as u128) * (NS_PER_SEC as u128);
    let numer = (ns as u128) * (PIT_INPUT_HZ as u128);
    let ticks = numer.div_ceil(denom);
    if ticks > u64::MAX as u128 {
        u64::MAX
    } else {
        ticks as u64
    }
}

/// Convert a duration in milliseconds to the minimum whole number of PIT ticks
/// covering at least `ms` milliseconds (ceiling division).
pub const fn ms_to_ticks_ceil(ms: u64) -> u64 {
    ns_to_ticks_ceil(ms.saturating_mul(NS_PER_MS))
}

/// Compute a sleep deadline in ticks from `now_ticks` for an exact tick delay
/// (`wait_ticks`), saturating at `u64::MAX`.
pub const fn sleep_deadline_ticks(now_ticks: u64, wait_ticks: u64) -> u64 {
    now_ticks.saturating_add(wait_ticks)
}

/// Compute a non-premature sleep deadline in ticks from `now_ticks` for a
/// nanosecond duration `duration_ns`.
///
/// * If `duration_ns == 0`, returns `now_ticks` (immediate).
/// * If `duration_ns > 0`, adds `ns_to_ticks_ceil(duration_ns)` **plus 1
///   quantization guard tick** so that even if sleep begins immediately before
///   the next PIT tick edge, at least `duration_ns` of real tick time elapses
///   before wakeup (`now_ns - start_ns >= duration_ns`).
pub const fn sleep_deadline_ns(now_ticks: u64, duration_ns: u64) -> u64 {
    if duration_ns == 0 {
        return now_ticks;
    }
    let min_ticks = ns_to_ticks_ceil(duration_ns);
    now_ticks.saturating_add(min_ticks).saturating_add(1)
}

/// Saturating monotonic deadline check (`now_ticks >= deadline_ticks`).
///
/// Safe for the entire ~5.84-billion-year non-wrapping `u64` tick domain.
pub const fn deadline_reached(now_ticks: u64, deadline_ticks: u64) -> bool {
    now_ticks >= deadline_ticks
}

/// Wrap-safe modular deadline check using signed 64-bit difference
/// (`(now.wrapping_sub(deadline) as i64) >= 0`).
///
/// Valid whenever the true separation between `now` and `deadline` is strictly
/// less than `2^63` ticks (~2.92 billion years at 100 Hz).
pub const fn wrapping_deadline_reached(now_ticks: u64, deadline_ticks: u64) -> bool {
    (now_ticks.wrapping_sub(deadline_ticks) as i64) >= 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticks_to_ns_matches_exact_pit_divisor_and_saturates() {
        assert_eq!(ticks_to_ns(0), 0);
        assert_eq!(ticks_to_ns(1), 10_000_150);
        // 100 ticks is slightly above 1 second because 11932 / 1193182 > 0.01.
        assert_eq!(ticks_to_ns(100), 1_000_015_085);
        // Rational conversion stays strictly monotonic.
        let mut prev = 0;
        for t in 1..=1000 {
            let ns = ticks_to_ns(t);
            assert!(ns > prev);
            prev = ns;
        }
        // Saturation at u64::MAX (~584.9 years) never wraps backwards.
        assert_eq!(ticks_to_ns(u64::MAX), u64::MAX);
        assert_eq!(ticks_to_ns(u64::MAX / 2), u64::MAX);
    }

    #[test]
    fn ns_to_ticks_ceil_rounds_up_and_handles_boundaries() {
        assert_eq!(ns_to_ticks_ceil(0), 0);
        assert_eq!(ns_to_ticks_ceil(1), 1);
        assert_eq!(ns_to_ticks_ceil(EXACT_TICK_NS_FLOOR), 1);
        // 10_000_151 ns exceeds 1 exact tick (10_000_150.857 ns), so rounds to 2.
        assert_eq!(ns_to_ticks_ceil(EXACT_TICK_NS_FLOOR + 1), 2);
        assert_eq!(ms_to_ticks_ceil(0), 0);
        assert_eq!(ms_to_ticks_ceil(1), 1);
        assert_eq!(ms_to_ticks_ceil(10), 1);
        assert_eq!(ms_to_ticks_ceil(11), 2);
        assert_eq!(ms_to_ticks_ceil(100), 10);
        assert_eq!(ms_to_ticks_ceil(1_000), 100);
        // u64::MAX nanoseconds converts cleanly without overflow.
        let max_ticks = ns_to_ticks_ceil(u64::MAX);
        assert!(max_ticks > 1_800_000_000_000);
    }

    #[test]
    fn sleep_deadlines_never_wake_prematurely_and_saturate_safely() {
        assert_eq!(sleep_deadline_ticks(10, 0), 10);
        assert_eq!(sleep_deadline_ticks(10, 5), 15);
        assert_eq!(sleep_deadline_ticks(u64::MAX - 2, 10), u64::MAX);

        // Zero-duration ns sleep is immediate.
        assert_eq!(sleep_deadline_ns(42, 0), 42);

        // Non-zero ns sleep includes +1 quantization guard tick so even an
        // almost-immediate first tick edge still leaves >= requested duration.
        for req_ms in [1u64, 10, 15, 30, 50, 100, 250] {
            let req_ns = req_ms * NS_PER_MS;
            let start = 100u64;
            let deadline = sleep_deadline_ns(start, req_ns);
            // Worst case: first tick arrives immediately (0 ns elapsed), so the
            // remaining (deadline - start - 1) full ticks must cover req_ns!
            let worst_case_full_ticks = deadline - start - 1;
            assert!(
                ticks_to_ns(worst_case_full_ticks) + 1 >= req_ns,
                "req_ms={req_ms} deadline={deadline} full_ticks={worst_case_full_ticks}"
            );
            assert!(!deadline_reached(deadline - 1, deadline));
            assert!(deadline_reached(deadline, deadline));
            assert!(deadline_reached(deadline + 1, deadline));
        }

        // Near-MAX saturation.
        assert_eq!(sleep_deadline_ns(u64::MAX - 1, 50 * NS_PER_MS), u64::MAX);
    }

    #[test]
    fn wrapping_deadline_handles_u64_wraparound_boundary() {
        let near_max = u64::MAX - 5;
        let wrapped_deadline = near_max.wrapping_add(10); // 4
        assert!(!wrapping_deadline_reached(near_max, wrapped_deadline));
        assert!(!wrapping_deadline_reached(u64::MAX, wrapped_deadline));
        assert!(!wrapping_deadline_reached(0, wrapped_deadline));
        assert!(!wrapping_deadline_reached(3, wrapped_deadline));
        assert!(wrapping_deadline_reached(4, wrapped_deadline));
        assert!(wrapping_deadline_reached(5, wrapped_deadline));
        assert!(wrapping_deadline_reached(100, wrapped_deadline));
    }

    #[test]
    fn monotonic_instant_deltas_are_saturating() {
        let a = MonotonicInstant(10);
        let b = MonotonicInstant(25);
        assert_eq!(b.saturating_ticks_since(a), 15);
        assert_eq!(a.saturating_ticks_since(b), 0);
        assert_eq!(b.saturating_nanos_since(a), ticks_to_ns(15));
        assert_eq!(a.checked_add_ticks(5), Some(MonotonicInstant(15)));
        assert_eq!(MonotonicInstant(u64::MAX).checked_add_ticks(1), None);
    }
}
