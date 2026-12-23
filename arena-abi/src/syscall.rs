//! Multi-personality Ring 3 <-> Ring 0 syscall ABI contract (`arena-abi`).
//!
//! Pure `no_std`, zero-dependency, `#![forbid(unsafe_code)]` definitions shared
//! between the kernel syscall dispatcher, user-memory boundary validation,
//! native capability/IPC objects (P06, ADR-0013), and host unit tests.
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

/// Current Native ArenaOS syscall ABI version (P06 capability & IPC expansion;
/// backwards-compatible with P04 syscalls `0..=5`).
pub const SYSCALL_ABI_VERSION: u64 = 2;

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

/// Opaque sentinel representing an invalid / null capability handle.
pub const INVALID_HANDLE: u64 = 0;

/// Maximum payload bytes in one [`SYS_CHANNEL_SEND`] / [`SYS_CHANNEL_RECV`] message.
pub const CHANNEL_MAX_BYTES: usize = 1024;

/// Maximum capability handles transferred in one channel message.
pub const CHANNEL_MAX_HANDLES: usize = 4;

/// Maximum queued unread messages per channel endpoint direction.
pub const CHANNEL_MAX_MESSAGES: usize = 16;

/// Maximum 4 KiB pages per single `Vmo` in P06 (`256 KiB`).
pub const VMO_MAX_PAGES: usize = 64;

/// Maximum entries registered concurrently in one `WaitSet`.
pub const WAITSET_MAX_ENTRIES: usize = 32;

/// Infinite wait sentinel for `timeout_ns` in [`SYS_WAITSET_WAIT`].
pub const WAIT_INFINITE: u64 = u64::MAX;

// ---- Native syscall numbers (0..=23) ---------------------------------------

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
/// Native syscall `6`: close capability handle `rdi`; returns `0` or `ERR_EBADF`.
pub const SYS_HANDLE_CLOSE: u64 = 6;
/// Native syscall `7`: duplicate handle `rdi` with monotonically attenuated rights `rsi`;
/// returns new handle (`> 0`) or negative error (`ERR_EBADF` / `ERR_EACCES` / `ERR_EMFILE`).
pub const SYS_HANDLE_DUPLICATE: u64 = 7;
/// Native syscall `8`: create a zeroed `Vmo` of `rdi` bytes (`flags = rsi`); returns handle.
pub const SYS_VMO_CREATE: u64 = 8;
/// Native syscall `9`: read `r10` bytes from `Vmo` handle `rdi` at byte `offset = rsi`
/// into user buffer `rdx`; returns bytes read.
pub const SYS_VMO_READ: u64 = 9;
/// Native syscall `10`: write `r10` bytes into `Vmo` handle `rdi` at byte `offset = rsi`
/// from user buffer `rdx`; returns bytes written.
pub const SYS_VMO_WRITE: u64 = 10;
/// Native syscall `11`: map `Vmo` handle `rdi` at page-aligned user VA `rsi` with
/// `prot_flags = rdx` (`PROT_READ | PROT_WRITE | PROT_EXEC`, strict W^X); returns mapped VA.
pub const SYS_VMO_MAP: u64 = 11;
/// Native syscall `12`: unmap a `Vmo` mapping previously mapped at `vaddr = rdi`
/// (`page_count = rsi`); returns `0`.
pub const SYS_VMO_UNMAP: u64 = 12;
/// Native syscall `13`: create a bidirectional `Channel` pair and write `[h0, h1]`
/// (`[u64; 2]`) to user pointer `rdi`; returns `0`.
pub const SYS_CHANNEL_CREATE: u64 = 13;
/// Native syscall `14`: send a bounded message (`rsi` ptr, `rdx` len) and optional
/// transferred handles (`r10` ptr, `r8` count) on channel handle `rdi`; returns `0`.
pub const SYS_CHANNEL_SEND: u64 = 14;
/// Native syscall `15`: receive the next message from channel handle `rdi` using a
/// [`ChannelRecvArgs`] struct at user pointer `rsi`; returns `0`, `ERR_EAGAIN`, or `ERR_EPIPE`.
pub const SYS_CHANNEL_RECV: u64 = 15;
/// Native syscall `16`: create a kernel `Event` object (`flags = rdi`); returns handle.
pub const SYS_EVENT_CREATE: u64 = 16;
/// Native syscall `17`: clear bits `rsi` then set bits `rdx` on `Event` handle `rdi`; returns `0`.
pub const SYS_EVENT_SIGNAL: u64 = 17;
/// Native syscall `18`: create a kernel `WaitSet` (`flags = rdi`); returns handle.
pub const SYS_WAITSET_CREATE: u64 = 18;
/// Native syscall `19`: register `(target_handle = rsi, watch_signals = rdx, user_key = r10)`
/// on `WaitSet` handle `rdi`; returns `0`.
pub const SYS_WAITSET_ADD: u64 = 19;
/// Native syscall `20`: unregister `target_handle = rsi` from `WaitSet` handle `rdi`; returns `0`.
pub const SYS_WAITSET_REMOVE: u64 = 20;
/// Native syscall `21`: wait on `WaitSet` handle `rdi` up to `timeout_ns = rdx`
/// (`0` = poll, `WAIT_INFINITE` = unbounded), writing [`WaitEventRecord`] to `rsi`; returns `0`.
pub const SYS_WAITSET_WAIT: u64 = 21;
/// Native syscall `22`: terminate `Job` handle `rdi` and reclaim all member processes/resources
/// (requires `RIGHT_MANAGE`); returns `0`.
pub const SYS_JOB_KILL: u64 = 22;
/// Native syscall `23`: write [`ObjectInfo`] for capability handle `rdi` to user pointer `rsi`;
/// returns `0`.
pub const SYS_OBJECT_INFO: u64 = 23;

// ---- Explicit negative syscall error codes ---------------------------------

/// Operation not permitted.
pub const ERR_EPERM: i64 = -1;
/// Object or entry not found.
pub const ERR_ENOENT: i64 = -2;
/// Bad, stale, forged, or closed capability handle.
pub const ERR_EBADF: i64 = -9;
/// Resource temporarily unavailable / queue full or empty.
pub const ERR_EAGAIN: i64 = -11;
/// Out of memory or job resource quota exceeded.
pub const ERR_ENOMEM: i64 = -12;
/// Access denied (missing required capability right or rights escalation).
pub const ERR_EACCES: i64 = -13;
/// Bad user-space address or page fault during user-memory access.
pub const ERR_EFAULT: i64 = -14;
/// Object, mapping, or waitset registration already exists.
pub const ERR_EEXIST: i64 = -17;
/// Invalid syscall argument.
pub const ERR_EINVAL: i64 = -22;
/// Per-process handle table or job handle quota full.
pub const ERR_EMFILE: i64 = -24;
/// Channel peer endpoint closed (`PEER_CLOSED`).
pub const ERR_EPIPE: i64 = -32;
/// Syscall number or personality not implemented.
pub const ERR_ENOSYS: i64 = -38;
/// Blocking wait deadline expired without matching signals.
pub const ERR_ETIMEDOUT: i64 = -110;
/// Wait operation cancelled because the waitset or target object closed.
pub const ERR_ECANCELED: i64 = -125;

// ---- Capability Rights bitmask (`u32`) -------------------------------------

/// Right to read data or receive messages from the object.
pub const RIGHT_READ: u32 = 1 << 0;
/// Right to write data or send messages to the object.
pub const RIGHT_WRITE: u32 = 1 << 1;
/// Right to map a `Vmo` as executable (`PROT_EXEC`, mutually exclusive with `PROT_WRITE`).
pub const RIGHT_EXECUTE: u32 = 1 << 2;
/// Right to map a `Vmo` into a process address space.
pub const RIGHT_MAP: u32 = 1 << 3;
/// Right to duplicate a capability handle (with equal or strictly narrower rights).
pub const RIGHT_DUPLICATE: u32 = 1 << 4;
/// Right to transfer a capability handle across a `Channel`.
pub const RIGHT_TRANSFER: u32 = 1 << 5;
/// Right to observe/wait on object signals via a `WaitSet`.
pub const RIGHT_WAIT: u32 = 1 << 6;
/// Right to assert or clear signals on an `Event`.
pub const RIGHT_SIGNAL: u32 = 1 << 7;
/// Right to manage/terminate a `Job` or `Process`.
pub const RIGHT_MANAGE: u32 = 1 << 8;

/// Mask of all defined capability rights bits (`0x1FF`).
pub const RIGHTS_ALL_MASK: u32 = RIGHT_READ
    | RIGHT_WRITE
    | RIGHT_EXECUTE
    | RIGHT_MAP
    | RIGHT_DUPLICATE
    | RIGHT_TRANSFER
    | RIGHT_WAIT
    | RIGHT_SIGNAL
    | RIGHT_MANAGE;

/// Default rights granted on a freshly created `Vmo`.
pub const RIGHTS_DEFAULT_VMO: u32 =
    RIGHT_READ | RIGHT_WRITE | RIGHT_EXECUTE | RIGHT_MAP | RIGHT_DUPLICATE | RIGHT_TRANSFER;

/// Default rights granted on each endpoint of a freshly created `Channel`.
pub const RIGHTS_DEFAULT_CHANNEL: u32 =
    RIGHT_READ | RIGHT_WRITE | RIGHT_TRANSFER | RIGHT_WAIT | RIGHT_DUPLICATE;

/// Default rights granted on a freshly created `Event`.
pub const RIGHTS_DEFAULT_EVENT: u32 = RIGHT_WAIT | RIGHT_SIGNAL | RIGHT_DUPLICATE | RIGHT_TRANSFER;

/// Default rights granted on a freshly created `WaitSet`.
pub const RIGHTS_DEFAULT_WAITSET: u32 = RIGHT_READ | RIGHT_WRITE | RIGHT_WAIT | RIGHT_DUPLICATE;

/// Default rights granted on a freshly created `Job`.
pub const RIGHTS_DEFAULT_JOB: u32 =
    RIGHT_READ | RIGHT_WAIT | RIGHT_MANAGE | RIGHT_DUPLICATE | RIGHT_TRANSFER;

/// Default rights granted on a freshly created `Process`.
pub const RIGHTS_DEFAULT_PROCESS: u32 =
    RIGHT_READ | RIGHT_WAIT | RIGHT_MANAGE | RIGHT_DUPLICATE | RIGHT_TRANSFER;

// ---- VMO mapping protection flags (`u32`) ----------------------------------

/// Map VMO readable in Ring 3.
pub const PROT_READ: u32 = 1 << 0;
/// Map VMO writable in Ring 3 (forbidden with [`PROT_EXEC`]).
pub const PROT_WRITE: u32 = 1 << 1;
/// Map VMO executable in Ring 3 (forbidden with [`PROT_WRITE`]).
pub const PROT_EXEC: u32 = 1 << 2;
/// Mask of all valid `PROT_*` bits.
pub const PROT_VALID_MASK: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

// ---- Observable object signals (`u32`) -------------------------------------

/// Object has queued readable data (`Channel` non-empty).
pub const SIG_READABLE: u32 = 1 << 0;
/// Object can accept writes without blocking (`Channel` queue not full and peer open).
pub const SIG_WRITABLE: u32 = 1 << 1;
/// Peer endpoint has been closed (`Channel`).
pub const SIG_PEER_CLOSED: u32 = 1 << 2;
/// Generic user-asserted signal bit (`Event`).
pub const SIG_SIGNALED: u32 = 1 << 3;
/// `Process` or `Job` has terminated.
pub const SIG_TERMINATED: u32 = 1 << 4;
/// Target handle was closed while registered in a `WaitSet`.
pub const SIG_CANCELED: u32 = 1 << 5;

/// Mask of all valid waitable object signals.
pub const SIG_ALL_MASK: u32 =
    SIG_READABLE | SIG_WRITABLE | SIG_PEER_CLOSED | SIG_SIGNALED | SIG_TERMINATED | SIG_CANCELED;

/// Stable discriminant for every typed ArenaOS kernel object (ADR-0013).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// Virtual Memory Object (ref-counted kernel physical pages).
    Vmo = 1,
    /// Bidirectional bounded message + capability transfer endpoint.
    Channel = 2,
    /// User-signalable waitable event.
    Event = 3,
    /// Multiplexed signal wait container.
    WaitSet = 4,
    /// Resource-quota & workspace-scoped process group root.
    Job = 5,
    /// Isolated Ring 3 address-space and handle-table container.
    Process = 6,
}

impl ObjectKind {
    /// Decode a raw `u32` object kind discriminant.
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Vmo),
            2 => Some(Self::Channel),
            3 => Some(Self::Event),
            4 => Some(Self::WaitSet),
            5 => Some(Self::Job),
            6 => Some(Self::Process),
            _ => None,
        }
    }
}

/// Stable `#[repr(C)]` parameter block passed by pointer to [`SYS_CHANNEL_RECV`].
///
/// Kernel reads the buffer pointers and capacities (`bytes_ptr`, `bytes_cap`,
/// `handles_ptr`, `handles_cap`) via `usermem::copy_from_user`, delivers the
/// message payload and transferred handles, and writes back `actual_bytes` and
/// `actual_handles` via `usermem::copy_to_user`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelRecvArgs {
    /// User-space destination buffer for message bytes (`0` allowed if `bytes_cap == 0`).
    pub bytes_ptr: u64,
    /// Capacity of `bytes_ptr` in bytes (`<= CHANNEL_MAX_BYTES`).
    pub bytes_cap: u64,
    /// User-space destination array (`[u64; handles_cap]`) for received handles.
    pub handles_ptr: u64,
    /// Capacity of `handles_ptr` in handle slots (`<= CHANNEL_MAX_HANDLES`).
    pub handles_cap: u64,
    /// Output: actual number of message bytes written.
    pub actual_bytes: u64,
    /// Output: actual number of capability handles installed into receiver's table.
    pub actual_handles: u64,
}

const _: () = assert!(core::mem::size_of::<ChannelRecvArgs>() == 48);
const _: () = assert!(core::mem::offset_of!(ChannelRecvArgs, bytes_ptr) == 0);
const _: () = assert!(core::mem::offset_of!(ChannelRecvArgs, bytes_cap) == 8);
const _: () = assert!(core::mem::offset_of!(ChannelRecvArgs, handles_ptr) == 16);
const _: () = assert!(core::mem::offset_of!(ChannelRecvArgs, handles_cap) == 24);
const _: () = assert!(core::mem::offset_of!(ChannelRecvArgs, actual_bytes) == 32);
const _: () = assert!(core::mem::offset_of!(ChannelRecvArgs, actual_handles) == 40);

/// Stable `#[repr(C)]` event notification written by [`SYS_WAITSET_WAIT`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitEventRecord {
    /// Caller-supplied correlation key registered via [`SYS_WAITSET_ADD`].
    pub user_key: u64,
    /// Capability handle whose signal triggered the wakeup.
    pub handle: u64,
    /// Bitmask of currently observed active signals (`SIG_*`).
    pub observed_signals: u32,
    /// Reserved for ABI alignment (always `0`).
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<WaitEventRecord>() == 24);
const _: () = assert!(core::mem::offset_of!(WaitEventRecord, user_key) == 0);
const _: () = assert!(core::mem::offset_of!(WaitEventRecord, handle) == 8);
const _: () = assert!(core::mem::offset_of!(WaitEventRecord, observed_signals) == 16);
const _: () = assert!(core::mem::offset_of!(WaitEventRecord, reserved) == 20);

/// Stable `#[repr(C)]` capability/object metadata written by [`SYS_OBJECT_INFO`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectInfo {
    /// Typed [`ObjectKind`] discriminant (`1..=6`).
    pub kind: u32,
    /// Effective [`RIGHT_*`] bitmask held by this handle.
    pub rights: u32,
    /// Live [`SIG_*`] bitmask observed on the referenced object.
    pub signals: u32,
    /// Owning `WorkspaceId` (for `Job`/`Process` or current process workspace).
    pub workspace_id: u32,
    /// Object size in bytes (`Vmo` byte length, queued message count for `Channel`, or `0`).
    pub aux_value: u64,
}

const _: () = assert!(core::mem::size_of::<ObjectInfo>() == 24);
const _: () = assert!(core::mem::offset_of!(ObjectInfo, kind) == 0);
const _: () = assert!(core::mem::offset_of!(ObjectInfo, rights) == 4);
const _: () = assert!(core::mem::offset_of!(ObjectInfo, signals) == 8);
const _: () = assert!(core::mem::offset_of!(ObjectInfo, workspace_id) == 12);
const _: () = assert!(core::mem::offset_of!(ObjectInfo, aux_value) == 16);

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
    /// Linux x86-64 ABI personality (deferred to P17; fails closed with `ERR_ENOSYS`).
    Linux = 1,
    /// Windows NT / PE64 ABI personality (deferred to P24; fails closed with `ERR_ENOSYS`).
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

/// True when `requested` is a valid subset of `held` rights (monotonic attenuation,
/// zero undefined bits).
pub const fn rights_attenuation_valid(held: u32, requested: u32) -> bool {
    (requested & !RIGHTS_ALL_MASK) == 0 && (requested & !held) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_address_and_user_rip_boundaries() {
        assert!(is_canonical_addr(0));
        assert!(is_canonical_addr(USER_VA_MIN));
        assert!(is_canonical_addr(USER_VA_MAX));
        assert!(is_canonical_addr(0x0000_7FFF_FFFF_FFFF));
        assert!(is_canonical_user_rip(0));
        assert!(is_canonical_user_rip(USER_VA_MIN));
        assert!(is_canonical_user_rip(USER_VA_MAX));
        assert!(is_canonical_user_rip(0x0000_7FFF_FFFF_FFFF));

        assert!(!is_canonical_addr(0x0000_8000_0000_0000));
        assert!(!is_canonical_addr(0x0000_8000_0000_0001));
        assert!(!is_canonical_addr(0x8000_0000_0000_0000));
        assert!(!is_canonical_addr(0xFFFF_7FFF_FFFF_FFFF));
        assert!(!is_canonical_user_rip(0x0000_8000_0000_0000));
        assert!(!is_canonical_user_rip(0xFFFF_7FFF_FFFF_FFFF));

        assert!(is_canonical_addr(0xFFFF_8000_0000_0000));
        assert!(is_canonical_addr(0xFFFF_FFFF_8000_0000));
        assert!(is_canonical_addr(u64::MAX));
        assert!(!is_canonical_user_rip(0xFFFF_8000_0000_0000));
        assert!(!is_canonical_user_rip(0xFFFF_FFFF_8000_0000));
        assert!(!is_canonical_user_rip(u64::MAX));
    }

    #[test]
    fn validate_user_range_enforces_null_guard_upper_guard_and_overflow() {
        assert!(!validate_user_range(0, 0));
        assert!(!validate_user_range(0, 1));
        assert!(!validate_user_range(0x0FFF, 0));
        assert!(!validate_user_range(0x0FFF, 1));
        assert!(!validate_user_range(0x0FFF, 16));

        assert!(validate_user_range(USER_VA_MIN, 0));
        assert!(validate_user_range(USER_VA_MIN, 1));
        assert!(validate_user_range(USER_VA_MIN, 4096));

        assert!(validate_user_range(USER_VA_MAX - 1, 0));
        assert!(validate_user_range(USER_VA_MAX - 1, 1));
        assert!(!validate_user_range(USER_VA_MAX - 1, 2));
        assert!(validate_user_range(USER_VA_MAX - 256, 256));
        assert!(!validate_user_range(USER_VA_MAX - 256, 257));
        assert!(!validate_user_range(USER_VA_MAX, 0));
        assert!(!validate_user_range(USER_VA_MAX, 1));

        assert!(!validate_user_range(0x0000_8000_0000_0000, 0));
        assert!(!validate_user_range(0x0000_8000_0000_0000, 8));
        assert!(!validate_user_range(0xFFFF_8000_0000_0000, 8));
        assert!(!validate_user_range(0xFFFF_FFFF_8000_0000, 16));

        assert!(!validate_user_range(USER_VA_MIN, usize::MAX));
        assert!(!validate_user_range(u64::MAX - 7, 16));
        assert!(!validate_user_range(u64::MAX, 1));
    }

    #[test]
    fn sanitize_user_rflags_clears_privileged_bits_and_forces_if() {
        assert_eq!(sanitize_user_rflags(0), USER_RFLAGS_INIT);
        assert_eq!(sanitize_user_rflags(0) & (1 << 9), 1 << 9);
        assert_eq!(sanitize_user_rflags(0) & (1 << 1), 1 << 1);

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

        let all = sanitize_user_rflags(u64::MAX);
        assert_eq!(all, USER_RFLAGS_PRESERVE_MASK | USER_RFLAGS_INIT);

        let arith = (1 << 0) | (1 << 6) | (1 << 7) | (1 << 10) | (1 << 11) | (1 << 21);
        assert_eq!(sanitize_user_rflags(arith), arith | USER_RFLAGS_INIT);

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
    }

    #[test]
    fn syscall_numbers_errors_and_capability_rights_are_well_formed() {
        let syscalls = [
            SYS_ABI_VERSION,
            SYS_EXIT,
            SYS_YIELD,
            SYS_CLOCK_MONOTONIC,
            SYS_SLEEP_NS,
            SYS_DEBUG_LOG,
            SYS_HANDLE_CLOSE,
            SYS_HANDLE_DUPLICATE,
            SYS_VMO_CREATE,
            SYS_VMO_READ,
            SYS_VMO_WRITE,
            SYS_VMO_MAP,
            SYS_VMO_UNMAP,
            SYS_CHANNEL_CREATE,
            SYS_CHANNEL_SEND,
            SYS_CHANNEL_RECV,
            SYS_EVENT_CREATE,
            SYS_EVENT_SIGNAL,
            SYS_WAITSET_CREATE,
            SYS_WAITSET_ADD,
            SYS_WAITSET_REMOVE,
            SYS_WAITSET_WAIT,
            SYS_JOB_KILL,
            SYS_OBJECT_INFO,
        ];
        for (i, &num) in syscalls.iter().enumerate() {
            assert_eq!(num, i as u64);
        }

        let errs = [
            ERR_EPERM,
            ERR_ENOENT,
            ERR_EBADF,
            ERR_EAGAIN,
            ERR_ENOMEM,
            ERR_EACCES,
            ERR_EFAULT,
            ERR_EEXIST,
            ERR_EINVAL,
            ERR_EMFILE,
            ERR_EPIPE,
            ERR_ENOSYS,
            ERR_ETIMEDOUT,
            ERR_ECANCELED,
        ];
        for (i, &a) in errs.iter().enumerate() {
            assert!(a < 0);
            for &b in &errs[(i + 1)..] {
                assert_ne!(a, b);
            }
        }

        assert!(rights_attenuation_valid(
            RIGHTS_DEFAULT_VMO,
            RIGHT_READ | RIGHT_MAP
        ));
        assert!(rights_attenuation_valid(RIGHT_READ, 0));
        assert!(!rights_attenuation_valid(RIGHT_READ, RIGHT_WRITE));
        assert!(!rights_attenuation_valid(RIGHTS_ALL_MASK, 1 << 31));

        for d in 1..=6u32 {
            assert!(ObjectKind::from_u32(d).is_some());
        }
        assert!(ObjectKind::from_u32(0).is_none());
        assert!(ObjectKind::from_u32(7).is_none());
    }
}
