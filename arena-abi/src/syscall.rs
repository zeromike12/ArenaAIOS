//! Multi-personality Ring 3 <-> Ring 0 syscall ABI contract (`arena-abi`).
//!
//! Pure `no_std`, zero-dependency, `#![forbid(unsafe_code)]` definitions shared
//! between the kernel syscall dispatcher, user-memory boundary validation, and
//! host unit tests (ADR-0011).
//!
//! # x86-64 `SYSCALL`/`SYSRETQ` Register Contract
//!
//! * Inputs:
//!   - `rax`: syscall number
//!   - `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`: arguments `0..=5`
//! * Clobbered by hardware `SYSCALL`:
//!   - `rcx`: saved user return `RIP`
//!   - `r11`: saved user `RFLAGS`
//! * Output:
//!   - `rax`: non-negative result value (`>= 0` as `i64`) or explicit negative
//!     error code (`ERR_* < 0`).
//! * Preserved across non-exiting syscalls:
//!   - User `rsp` and callee-saved GPRs (`rbx`, `rbp`, `r12`..`r15`).

#![forbid(unsafe_code)]

/// Current Native ArenaOS syscall ABI version (P04 baseline).
pub const SYSCALL_ABI_VERSION: u64 = 1;

/// Lowest permitted ordinary user-space virtual address (null page forbidden).
pub const USER_VA_MIN: u64 = 0x0000_0000_0000_1000;

/// Exclusive upper bound for ordinary user-space virtual addresses.
///
/// The top canonical lower-half page (`0x0000_7FFF_FFFF_F000..0x0000_8000_0000_0000`)
/// is permanently reserved as a guard against boundary-straddling user memory
/// accesses and non-canonical `SYSRETQ` return `RIP` (CVE-2014-4699).
pub const USER_VA_MAX: u64 = 0x0000_7FFF_FFFF_F000;

/// Maximum byte length accepted by [`SYS_DEBUG_LOG`].
pub const DEBUG_LOG_MAX_LEN: usize = 256;

/// Native syscall `0`: return [`SYSCALL_ABI_VERSION`].
pub const SYS_ABI_VERSION: u64 = 0;
/// Native syscall `1`: terminate the calling user thread with exit code `rdi`.
pub const SYS_EXIT: u64 = 1;
/// Native syscall `2`: cooperatively yield the CPU; returns `0`.
pub const SYS_YIELD: u64 = 2;
/// Native syscall `3`: return monotonic elapsed nanoseconds since timer init.
pub const SYS_CLOCK_MONOTONIC: u64 = 3;
/// Native syscall `4`: sleep for at least `rdi` nanoseconds; returns `0`.
pub const SYS_SLEEP_NS: u64 = 4;
/// Native syscall `5`: log `rsi` bytes (`<= DEBUG_LOG_MAX_LEN`) from user pointer `rdi`.
pub const SYS_DEBUG_LOG: u64 = 5;

/// Operation not permitted.
pub const ERR_EPERM: i64 = -1;
/// Resource temporarily unavailable / try again.
pub const ERR_EAGAIN: i64 = -11;
/// Bad user-space address or page fault during user-memory access.
pub const ERR_EFAULT: i64 = -14;
/// Invalid syscall argument.
pub const ERR_EINVAL: i64 = -22;
/// Syscall number or personality not implemented.
pub const ERR_ENOSYS: i64 = -38;

/// Initial `RFLAGS` for Ring 3 execution (`IF = 1`, architectural reserved bit 1 = 1,
/// `IOPL = 0`, `TF = 0`, `DF = 0`, `NT = 0`, `VM = 0`, `AC = 0`).
pub const USER_RFLAGS_INIT: u64 = 0x0000_0202;

/// User-modifiable `RFLAGS` bits preserved across `SYSRETQ` return:
/// `CF(0) | PF(2) | AF(4) | ZF(6) | SF(7) | DF(10) | OF(11) | ID(21)`.
pub const USER_RFLAGS_PRESERVE_MASK: u64 = 0x0020_0CD5;

/// `IA32_FMASK` bitmask cleared atomically by hardware on `SYSCALL` entry:
/// `TF(8) | IF(9) | DF(10) | AC(18)` = `0x0004_0700`.
pub const SYSCALL_FMASK_VALUE: u64 = 0x0004_0700;

/// Explicit ABI personality bound to each user process/thread (ADR-0010, ADR-0011).
///
/// Syscall dispatch branches on personality first; `Linux` and `WindowsNt`
/// exist as structural multi-personality hooks and fail closed with
/// [`ERR_ENOSYS`] until their respective roadmap phases (P17 / P24).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessPersonality {
    /// ArenaOS native ABI (`SYSCALL_ABI_VERSION`).
    Native = 0,
    /// Linux x86-64 ABI personality (deferred to P17; fails closed with `ERR_ENOSYS` in P04).
    Linux = 1,
    /// Windows NT / PE64 ABI personality (deferred to P24; fails closed with `ERR_ENOSYS` in P04).
    WindowsNt = 2,
}

impl ProcessPersonality {
    /// Decode a raw `u32` personality discriminant, returning `None` for unknown values.
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Native),
            1 => Some(Self::Linux),
            2 => Some(Self::WindowsNt),
            _ => None,
        }
    }

    /// Stable lowercase diagnostic name for this personality.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Linux => "linux",
            Self::WindowsNt => "windows-nt",
        }
    }
}

/// True when `addr` is a canonical 48-bit x86-64 linear address
/// (bits `63..47` all zero or all one).
pub const fn is_canonical_addr(addr: u64) -> bool {
    let top = addr >> 47;
    top == 0 || top == 0x1_FFFF
}

/// True when `rip` is a canonical lower-half x86-64 user address
/// (bits `63..47` all zero, preventing non-canonical `SYSRETQ` `#GP` in Ring 0).
pub const fn is_canonical_user_rip(rip: u64) -> bool {
    (rip >> 47) == 0
}

/// Validate that the user-space byte range `[addr, addr + len)` lies strictly
/// inside `[USER_VA_MIN, USER_VA_MAX]` without integer overflow.
///
/// For `len == 0`, requires `USER_VA_MIN <= addr < USER_VA_MAX` so null-page,
/// guard-page, non-canonical, and higher-half pointers are rejected fail-closed.
pub const fn validate_user_range(addr: u64, len: usize) -> bool {
    if len == 0 {
        return addr >= USER_VA_MIN && addr < USER_VA_MAX;
    }
    if addr < USER_VA_MIN {
        return false;
    }
    match addr.checked_add(len as u64) {
        Some(end) => end <= USER_VA_MAX,
        None => false,
    }
}

/// Sanitize user-supplied `RFLAGS` before returning to Ring 3 via `SYSRETQ`:
/// retains only [`USER_RFLAGS_PRESERVE_MASK`] bits and forces [`USER_RFLAGS_INIT`]
/// (`IF = 1`, reserved bit 1 = 1), clearing `IOPL`, `TF`, `NT`, `RF`, `VM`, `AC`,
/// and all reserved/privileged flags.
pub const fn sanitize_user_rflags(rflags: u64) -> u64 {
    (rflags & USER_RFLAGS_PRESERVE_MASK) | USER_RFLAGS_INIT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_address_and_user_rip_boundaries() {
        // Lower canonical half: 0 ..= 0x0000_7FFF_FFFF_FFFF
        assert!(is_canonical_addr(0));
        assert!(is_canonical_addr(USER_VA_MIN));
        assert!(is_canonical_addr(USER_VA_MAX));
        assert!(is_canonical_addr(0x0000_7FFF_FFFF_FFFF));
        assert!(is_canonical_user_rip(0));
        assert!(is_canonical_user_rip(USER_VA_MIN));
        assert!(is_canonical_user_rip(USER_VA_MAX));
        assert!(is_canonical_user_rip(0x0000_7FFF_FFFF_FFFF));

        // Non-canonical hole: 0x0000_8000_0000_0000 ..= 0xFFFF_7FFF_FFFF_FFFF
        assert!(!is_canonical_addr(0x0000_8000_0000_0000));
        assert!(!is_canonical_addr(0x0000_8000_0000_0001));
        assert!(!is_canonical_addr(0x8000_0000_0000_0000));
        assert!(!is_canonical_addr(0xFFFF_7FFF_FFFF_FFFF));
        assert!(!is_canonical_user_rip(0x0000_8000_0000_0000));
        assert!(!is_canonical_user_rip(0xFFFF_7FFF_FFFF_FFFF));

        // Higher canonical half: 0xFFFF_8000_0000_0000 ..= u64::MAX
        assert!(is_canonical_addr(0xFFFF_8000_0000_0000));
        assert!(is_canonical_addr(0xFFFF_FFFF_8000_0000));
        assert!(is_canonical_addr(u64::MAX));
        assert!(!is_canonical_user_rip(0xFFFF_8000_0000_0000));
        assert!(!is_canonical_user_rip(0xFFFF_FFFF_8000_0000));
        assert!(!is_canonical_user_rip(u64::MAX));
    }

    #[test]
    fn validate_user_range_enforces_null_guard_upper_guard_and_overflow() {
        // Null page rejected (both zero-len and non-zero-len).
        assert!(!validate_user_range(0, 0));
        assert!(!validate_user_range(0, 1));
        assert!(!validate_user_range(0x0FFF, 0));
        assert!(!validate_user_range(0x0FFF, 1));
        assert!(!validate_user_range(0x0FFF, 16));

        // Lower boundary USER_VA_MIN (0x1000) accepted.
        assert!(validate_user_range(USER_VA_MIN, 0));
        assert!(validate_user_range(USER_VA_MIN, 1));
        assert!(validate_user_range(USER_VA_MIN, 4096));

        // Upper boundary USER_VA_MAX (0x0000_7FFF_FFFF_F000).
        assert!(validate_user_range(USER_VA_MAX - 1, 0));
        assert!(validate_user_range(USER_VA_MAX - 1, 1));
        assert!(!validate_user_range(USER_VA_MAX - 1, 2));
        assert!(validate_user_range(USER_VA_MAX - 256, 256));
        assert!(!validate_user_range(USER_VA_MAX - 256, 257));
        assert!(!validate_user_range(USER_VA_MAX, 0));
        assert!(!validate_user_range(USER_VA_MAX, 1));

        // Non-canonical and higher-half kernel addresses rejected.
        assert!(!validate_user_range(0x0000_8000_0000_0000, 0));
        assert!(!validate_user_range(0x0000_8000_0000_0000, 8));
        assert!(!validate_user_range(0xFFFF_8000_0000_0000, 8));
        assert!(!validate_user_range(0xFFFF_FFFF_8000_0000, 16));

        // Integer wraparound rejected.
        assert!(!validate_user_range(USER_VA_MIN, usize::MAX));
        assert!(!validate_user_range(u64::MAX - 7, 16));
        assert!(!validate_user_range(u64::MAX, 1));
    }

    #[test]
    fn sanitize_user_rflags_clears_privileged_bits_and_forces_if() {
        // Zero input yields USER_RFLAGS_INIT (IF=1, reserved bit 1=1).
        assert_eq!(sanitize_user_rflags(0), USER_RFLAGS_INIT);
        assert_eq!(sanitize_user_rflags(0) & (1 << 9), 1 << 9);
        assert_eq!(sanitize_user_rflags(0) & (1 << 1), 1 << 1);

        // Attempt to set IOPL(12..=13), TF(8), NT(14), RF(16), VM(17), AC(18), VIF(19), VIP(20).
        let malicious = (3u64 << 12)
            | (1 << 8)
            | (1 << 14)
            | (1 << 16)
            | (1 << 17)
            | (1 << 18)
            | (1 << 19)
            | (1 << 20);
        let cleaned = sanitize_user_rflags(malicious);
        assert_eq!(cleaned, USER_RFLAGS_INIT);
        assert_eq!(cleaned & (3 << 12), 0, "IOPL must be cleared");
        assert_eq!(cleaned & (1 << 8), 0, "TF must be cleared");
        assert_eq!(cleaned & (1 << 14), 0, "NT must be cleared");
        assert_eq!(cleaned & (1 << 17), 0, "VM must be cleared");
        assert_eq!(cleaned & (1 << 18), 0, "AC must be cleared");
        assert_eq!(cleaned & (1 << 9), 1 << 9, "IF must be forced on");

        // All bits set retains only USER_RFLAGS_PRESERVE_MASK | USER_RFLAGS_INIT.
        let all = sanitize_user_rflags(u64::MAX);
        assert_eq!(all, USER_RFLAGS_PRESERVE_MASK | USER_RFLAGS_INIT);

        // User arithmetic/DF/ID bits pass through intact.
        let arith = (1 << 0) | (1 << 6) | (1 << 7) | (1 << 10) | (1 << 11) | (1 << 21);
        assert_eq!(sanitize_user_rflags(arith), arith | USER_RFLAGS_INIT);

        // Verify FMASK clears TF | IF | DF | AC.
        assert_eq!(
            SYSCALL_FMASK_VALUE,
            (1 << 8) | (1 << 9) | (1 << 10) | (1 << 18)
        );
    }

    #[test]
    fn process_personality_round_trips_and_rejects_unknown() {
        assert_eq!(
            ProcessPersonality::from_u32(0),
            Some(ProcessPersonality::Native)
        );
        assert_eq!(
            ProcessPersonality::from_u32(1),
            Some(ProcessPersonality::Linux)
        );
        assert_eq!(
            ProcessPersonality::from_u32(2),
            Some(ProcessPersonality::WindowsNt)
        );
        assert_eq!(ProcessPersonality::from_u32(3), None);
        assert_eq!(ProcessPersonality::from_u32(u32::MAX), None);

        assert_eq!(ProcessPersonality::Native.as_str(), "native");
        assert_eq!(ProcessPersonality::Linux.as_str(), "linux");
        assert_eq!(ProcessPersonality::WindowsNt.as_str(), "windows-nt");
        assert_eq!(ProcessPersonality::Native as u32, 0);
        assert_eq!(ProcessPersonality::Linux as u32, 1);
        assert_eq!(ProcessPersonality::WindowsNt as u32, 2);
    }

    #[test]
    fn syscall_numbers_and_errors_are_distinct_and_negative() {
        let syscalls = [
            SYS_ABI_VERSION,
            SYS_EXIT,
            SYS_YIELD,
            SYS_CLOCK_MONOTONIC,
            SYS_SLEEP_NS,
            SYS_DEBUG_LOG,
        ];
        for (i, &num) in syscalls.iter().enumerate() {
            assert_eq!(num, i as u64);
        }

        let errs = [ERR_EPERM, ERR_EAGAIN, ERR_EFAULT, ERR_EINVAL, ERR_ENOSYS];
        for (i, &a) in errs.iter().enumerate() {
            assert!(a < 0);
            for &b in &errs[(i + 1)..] {
                assert_ne!(a, b);
            }
        }
    }
}
