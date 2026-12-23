//! Audited x86-64 `SYSCALL`/`SYSRETQ` + `SWAPGS` entry/exit and multi-personality
//! Ring 3 syscall dispatcher (ADR-0011).
//!
//! # Security & ABI Invariants
//!
//! 1. **MSR setup (`init`):** enables `IA32_EFER.SCE`, programs `IA32_STAR`
//!    (`KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`, `USER_DS = 0x1B`, `USER_CS = 0x23`),
//!    `IA32_LSTAR` (RIP-relative `arena_syscall_entry`, zero dynamic relocations),
//!    `IA32_CSTAR = 0`, `IA32_FMASK = SYSCALL_FMASK_VALUE` (clears `IF`, `DF`,
//!    `TF`, `AC` atomically on entry), and initializes hardware `SMEP`/`SMAP`.
//! 2. **Strict `SWAPGS` discipline:** `SYSCALL` enters exclusively from Ring 3
//!    with `IF = 0`. Entry immediately executes `swapgs`, saves user `RSP` to
//!    `gs:[8]` (`PerCpuData::user_rsp_scratch`), switches to `gs:[0]`
//!    (`PerCpuData::kernel_rsp0`), and saves the full 16-qword [`SyscallFrame`]
//!    on the thread's own guarded kernel stack before any Rust code or
//!    interrupt-enabling syscall runs.
//! 3. **CVE-2014-4699 elimination:** before restoring user `RSP` or executing
//!    `swapgs`/`sysretq`, the exit path validates that saved `RCX` lies in the
//!    canonical lower half (`(rcx >> 47) == 0`). Non-canonical or higher-half
//!    return `RIP` values NEVER reach `sysretq`; instead the thread is contained
//!    via [`arena_syscall_bad_return_rip`] while safely on the kernel stack with
//!    `GS_BASE = &PER_CPU` and `IF = 0`.
//! 4. **RFLAGS sanitization:** saved `R11` is masked to
//!    `USER_RFLAGS_PRESERVE_MASK | USER_RFLAGS_INIT` (`IF = 1`, `IOPL = 0`,
//!    `TF = 0`, `NT = 0`, `VM = 0`, `AC = 0`).
//! 5. **Multi-personality dispatch:** branches on the calling thread's
//!    [`ProcessPersonality`] first; `Linux` and `WindowsNt` fail closed with
//!    `ERR_ENOSYS` in P04.

use crate::arch;
use crate::cpu::{PerCpuData, STAR_VALUE};
use crate::idt::VEC_GP;
use crate::objects;
use crate::paging::MSR_IA32_EFER;
use crate::runtime;
use crate::sched;
use crate::sched_core::{ThreadExitStatus, UserFaultInfo};
use crate::serial;
use crate::timer;
use crate::usermem;
use arena_abi::syscall::{
    ProcessPersonality, DEBUG_LOG_MAX_LEN, ERR_EINVAL, ERR_ENOSYS, SYSCALL_ABI_VERSION,
    SYSCALL_FMASK_VALUE, SYS_ABI_VERSION, SYS_CHANNEL_CREATE, SYS_CHANNEL_RECV, SYS_CHANNEL_SEND,
    SYS_CLOCK_MONOTONIC, SYS_DEBUG_LOG, SYS_EVENT_CREATE, SYS_EVENT_SIGNAL, SYS_EXIT,
    SYS_HANDLE_CLOSE, SYS_HANDLE_DUPLICATE, SYS_JOB_KILL, SYS_OBJECT_INFO, SYS_SLEEP_NS,
    SYS_VMO_CREATE, SYS_VMO_MAP, SYS_VMO_READ, SYS_VMO_UNMAP, SYS_VMO_WRITE, SYS_WAITSET_ADD,
    SYS_WAITSET_CREATE, SYS_WAITSET_REMOVE, SYS_WAITSET_WAIT, SYS_YIELD, USER_RFLAGS_INIT,
    USER_RFLAGS_PRESERVE_MASK,
};

/// Saved user-mode register frame constructed on the kernel stack by
/// `arena_syscall_entry` (16 qwords = 128 bytes, 16-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyscallFrame {
    /// Saved `r15` (`+0x00`).
    pub r15: u64,
    /// Saved `r14` (`+0x08`).
    pub r14: u64,
    /// Saved `r13` (`+0x10`).
    pub r13: u64,
    /// Saved `r12` (`+0x18`).
    pub r12: u64,
    /// Saved `rbp` (`+0x20`).
    pub rbp: u64,
    /// Saved `rbx` (`+0x28`).
    pub rbx: u64,
    /// Saved `r9` — syscall argument 5 (`+0x30`).
    pub r9: u64,
    /// Saved `r8` — syscall argument 4 (`+0x38`).
    pub r8: u64,
    /// Saved `r10` — syscall argument 3 (`+0x40`).
    pub r10: u64,
    /// Saved `rdx` — syscall argument 2 (`+0x48`).
    pub rdx: u64,
    /// Saved `rsi` — syscall argument 1 (`+0x50`).
    pub rsi: u64,
    /// Saved `rdi` — syscall argument 0 (`+0x58`).
    pub rdi: u64,
    /// Syscall number on entry / signed return value on exit (`+0x60`).
    pub rax: u64,
    /// Saved user `RFLAGS` captured in `r11` by `SYSCALL` (`+0x68`).
    pub r11: u64,
    /// Saved user `RIP` captured in `rcx` by `SYSCALL` (`+0x70`).
    pub rcx: u64,
    /// Saved user `RSP` captured via `PerCpuData::user_rsp_scratch` (`+0x78`).
    pub user_rsp: u64,
}

// Compile-time ABI layout pinning matching `arena_syscall_entry` byte-for-byte.
const _: () = assert!(core::mem::size_of::<SyscallFrame>() == 128);
const _: () = assert!(core::mem::size_of::<SyscallFrame>().is_multiple_of(16));
const _: () = assert!(core::mem::offset_of!(SyscallFrame, r15) == 0x00);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, r14) == 0x08);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, r13) == 0x10);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, r12) == 0x18);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, rbp) == 0x20);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, rbx) == 0x28);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, r9) == 0x30);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, r8) == 0x38);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, r10) == 0x40);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, rdx) == 0x48);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, rsi) == 0x50);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, rdi) == 0x58);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, rax) == 0x60);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, r11) == 0x68);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, rcx) == 0x70);
const _: () = assert!(core::mem::offset_of!(SyscallFrame, user_rsp) == 0x78);
const _: () = assert!(core::mem::offset_of!(PerCpuData, kernel_rsp0) == 0x00);
const _: () = assert!(core::mem::offset_of!(PerCpuData, user_rsp_scratch) == 0x08);
const _: () = assert!(USER_RFLAGS_PRESERVE_MASK == 0x0020_0CD5);
const _: () = assert!(USER_RFLAGS_INIT == 0x0000_0202);

/// Snapshot of live hardware `SYSCALL`/`SYSRETQ` MSRs and `SMEP`/`SMAP` status.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyscallState {
    /// True when `IA32_EFER.SCE` is enabled.
    pub sce_enabled: bool,
    /// Live `IA32_STAR` MSR value.
    pub star: u64,
    /// Live `IA32_LSTAR` MSR value.
    pub lstar: u64,
    /// Live `IA32_FMASK` MSR value.
    pub fmask: u64,
    /// True when `CR4.SMEP` is enabled.
    pub smep: bool,
    /// True when `CR4.SMAP` is enabled.
    pub smap: bool,
}

core::arch::global_asm!(
    r#"
    .section .text.syscall, "ax", @progbits

    .balign 16
    .global arena_syscall_entry
    .hidden arena_syscall_entry
    .type arena_syscall_entry, @function
arena_syscall_entry:
    # Entered strictly from Ring 3 via `SYSCALL` with IF=0, DF=0, TF=0, AC=0.
    # Swap user GS_BASE <-> kernel &PER_CPU, save user RSP, and pivot to the
    # active thread's 16-byte-aligned guarded kernel stack.
    swapgs
    mov qword ptr gs:[8], rsp
    mov rsp, qword ptr gs:[0]

    # Push 16 qwords (128 bytes, preserving 16-byte stack alignment).
    push qword ptr gs:[8]   # +0x78: user_rsp
    push rcx                # +0x70: user_rip
    push r11                # +0x68: user_rflags
    push rax                # +0x60: syscall_nr / return value
    push rdi                # +0x58: arg0
    push rsi                # +0x50: arg1
    push rdx                # +0x48: arg2
    push r10                # +0x40: arg3
    push r8                 # +0x38: arg4
    push r9                 # +0x30: arg5
    push rbx                # +0x28
    push rbp                # +0x20
    push r12                # +0x18
    push r13                # +0x10
    push r14                # +0x08
    push r15                # +0x00

    cld
    mov rdi, rsp
    call arena_syscall_dispatch
    cli

    # CVE-2014-4699 guard: validate canonical lower-half return RIP (`rcx`)
    # BEFORE restoring user RSP or executing `swapgs`/`sysretq`.
    mov rcx, qword ptr [rsp + 0x70]
    mov rax, rcx
    shr rax, 47
    test rax, rax
    jnz 1f

    # Sanitize saved user RFLAGS (`r11`): retain USER_RFLAGS_PRESERVE_MASK and
    # force USER_RFLAGS_INIT (IF=1, bit1=1, IOPL=0, TF=0, NT=0, VM=0, AC=0).
    mov r11, qword ptr [rsp + 0x68]
    and r11, 0x00200cd5
    or  r11, 0x00000202

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    pop r9
    pop r8
    pop r10
    pop rdx
    pop rsi
    pop rdi
    pop rax
    add rsp, 16
    pop rsp
    swapgs
    sysretq

1:
    # Non-canonical or higher-half return RIP: still on kernel stack with
    # GS_BASE = &PER_CPU and IF = 0 (`rsp` is 16-byte aligned).
    mov rdi, rcx
    call arena_syscall_bad_return_rip
2:
    cli
    hlt
    jmp 2b
    .size arena_syscall_entry, . - arena_syscall_entry
    "#
);

/// Static-PIE relocated address of `arena_syscall_entry` via RIP-relative `lea`
/// (zero dynamic relocations).
pub fn syscall_entry_addr() -> u64 {
    let addr: u64;
    // SAFETY: `arena_syscall_entry` is a hidden static symbol in `.text.syscall`.
    unsafe {
        core::arch::asm!(
            "lea {addr}, [rip + arena_syscall_entry]",
            addr = out(reg) addr,
            options(nomem, nostack, preserves_flags)
        );
    }
    addr
}

/// Initialize x86-64 `SYSCALL`/`SYSRETQ` MSRs (`EFER.SCE`, `STAR`, `LSTAR`,
/// `CSTAR`, `FMASK`) and hardware `CR4.SMEP`/`CR4.SMAP`.
///
/// Must be called with interrupts masked (`IF = 0`) after `init_gdt_and_tss()`.
pub fn init() {
    if arch::interrupts_enabled() {
        runtime::fault_fail("syscall-init-if-enabled");
    }

    let (max_ext, _, _, _) = arch::cpuid(0x8000_0000);
    if max_ext < 0x8000_0001 {
        runtime::fault_fail("syscall-cpuid-unsupported");
    }
    let (_, _, _, ext_edx) = arch::cpuid(0x8000_0001);
    if (ext_edx & (1 << 11)) == 0 {
        runtime::fault_fail("syscall-not-supported");
    }

    let lstar = syscall_entry_addr();

    // SAFETY: CPUID 0x8000_0001 EDX[11] verified SYSCALL/SYSRET support;
    // GDT/TSS/PER_CPU are initialized and `IF = 0`.
    unsafe {
        let efer = arch::rdmsr(MSR_IA32_EFER);
        arch::wrmsr(MSR_IA32_EFER, efer | arch::EFER_SCE);
        if (arch::rdmsr(MSR_IA32_EFER) & arch::EFER_SCE) == 0 {
            runtime::fault_fail("efer-sce-enable-failed");
        }
        arch::wrmsr(arch::MSR_IA32_STAR, STAR_VALUE);
        arch::wrmsr(arch::MSR_IA32_LSTAR, lstar);
        arch::wrmsr(arch::MSR_IA32_CSTAR, 0);
        arch::wrmsr(arch::MSR_IA32_FMASK, SYSCALL_FMASK_VALUE);
    }

    let _ = usermem::init_smap_smep();

    // Verify MSR read-back fidelity before any Ring 3 thread can execute.
    let live = state();
    if !live.sce_enabled
        || live.star != STAR_VALUE
        || live.lstar != lstar
        || live.fmask != SYSCALL_FMASK_VALUE
    {
        runtime::fault_fail("syscall-msr-verify-failed");
    }
}

/// Read the live hardware `SYSCALL`/`SYSRETQ` MSR configuration and
/// `SMEP`/`SMAP` status.
pub fn state() -> SyscallState {
    // SAFETY: `IA32_EFER`, `IA32_STAR`, `IA32_LSTAR`, and `IA32_FMASK` are
    // architectural long-mode MSRs on SYSCALL-capable x86-64 CPUs.
    let (efer, star, lstar, fmask) = unsafe {
        (
            arch::rdmsr(MSR_IA32_EFER),
            arch::rdmsr(arch::MSR_IA32_STAR),
            arch::rdmsr(arch::MSR_IA32_LSTAR),
            arch::rdmsr(arch::MSR_IA32_FMASK),
        )
    };
    SyscallState {
        sce_enabled: (efer & arch::EFER_SCE) != 0,
        star,
        lstar,
        fmask,
        smep: usermem::smep_enabled(),
        smap: usermem::smap_enabled(),
    }
}

/// Primary Rust syscall dispatcher invoked by `arena_syscall_entry`.
///
/// # Safety
///
/// Called exclusively by `arena_syscall_entry` with `frame` pointing to a valid
/// 16-byte-aligned [`SyscallFrame`] on the current thread's kernel stack,
/// `IF = 0`, `DF = 0`, `GS_BASE = &PER_CPU`, and zero locks held.
#[no_mangle]
pub unsafe extern "C" fn arena_syscall_dispatch(frame: &mut SyscallFrame) {
    // Branch on process ABI personality first (ADR-0010 / ADR-0011).
    match sched::current_personality() {
        ProcessPersonality::Native => {}
        ProcessPersonality::Linux | ProcessPersonality::WindowsNt => {
            frame.rax = ERR_ENOSYS as u64;
            return;
        }
    }

    let pid = sched::current_process_id();
    let ret: u64 = match frame.rax {
        SYS_ABI_VERSION => SYSCALL_ABI_VERSION,
        SYS_EXIT => sched::exit_current_with_status(ThreadExitStatus::Exited(frame.rdi)),
        SYS_YIELD => {
            // SAFETY: CPU tables, IDT, PIC/PIT, and scheduler are active;
            // no locks are held. Re-mask interrupts before returning to stub.
            unsafe { arch::sti() };
            sched::yield_now();
            arch::cli();
            0
        }
        SYS_CLOCK_MONOTONIC => timer::now_ns(),
        SYS_SLEEP_NS => {
            if frame.rdi > 0 {
                // SAFETY: CPU tables, IDT, PIC/PIT, and scheduler are active;
                // no locks are held. Re-mask interrupts before returning to stub.
                unsafe { arch::sti() };
                sched::sleep_ns(frame.rdi);
                arch::cli();
            }
            0
        }
        SYS_DEBUG_LOG => handle_debug_log(frame.rdi, frame.rsi),
        SYS_HANDLE_CLOSE => objects::sys_handle_close(pid, frame.rdi) as u64,
        SYS_HANDLE_DUPLICATE => objects::sys_handle_duplicate(pid, frame.rdi, frame.rsi) as u64,
        SYS_VMO_CREATE => objects::sys_vmo_create(pid, frame.rdi, frame.rsi) as u64,
        SYS_VMO_READ => {
            objects::sys_vmo_read(pid, frame.rdi, frame.rsi, frame.rdx, frame.r10) as u64
        }
        SYS_VMO_WRITE => {
            objects::sys_vmo_write(pid, frame.rdi, frame.rsi, frame.rdx, frame.r10) as u64
        }
        SYS_VMO_MAP => objects::sys_vmo_map(pid, frame.rdi, frame.rsi, frame.rdx) as u64,
        SYS_VMO_UNMAP => objects::sys_vmo_unmap(pid, frame.rdi, frame.rsi) as u64,
        SYS_CHANNEL_CREATE => objects::sys_channel_create(pid, frame.rdi) as u64,
        SYS_CHANNEL_SEND => {
            objects::sys_channel_send(pid, frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8)
                as u64
        }
        SYS_CHANNEL_RECV => objects::sys_channel_recv(pid, frame.rdi, frame.rsi) as u64,
        SYS_EVENT_CREATE => objects::sys_event_create(pid, frame.rdi) as u64,
        SYS_EVENT_SIGNAL => objects::sys_event_signal(pid, frame.rdi, frame.rsi, frame.rdx) as u64,
        SYS_WAITSET_CREATE => objects::sys_waitset_create(pid, frame.rdi) as u64,
        SYS_WAITSET_ADD => {
            objects::sys_waitset_add(pid, frame.rdi, frame.rsi, frame.rdx, frame.r10) as u64
        }
        SYS_WAITSET_REMOVE => objects::sys_waitset_remove(pid, frame.rdi, frame.rsi) as u64,
        SYS_WAITSET_WAIT => {
            // SAFETY: CPU tables, IDT, PIC/PIT, and scheduler are active;
            // no locks are held. Re-mask interrupts before returning to stub.
            unsafe { arch::sti() };
            let r = objects::sys_waitset_wait(pid, frame.rdi, frame.rsi, frame.rdx);
            arch::cli();
            r as u64
        }
        SYS_JOB_KILL => match objects::sys_job_kill(pid, frame.rdi) {
            Ok(true) => sched::exit_current_with_status(ThreadExitStatus::Exited(137)),
            Ok(false) => 0,
            Err(e) => e as u64,
        },
        SYS_OBJECT_INFO => objects::sys_object_info(pid, frame.rdi, frame.rsi) as u64,
        _ => ERR_ENOSYS as u64,
    };
    frame.rax = ret;
}

/// Handle `SYS_DEBUG_LOG(user_ptr, len)`: validate length and user range, copy
/// bytes via [`usermem::copy_from_user`], and emit a sanitized printable ASCII
/// serial line.
fn handle_debug_log(user_ptr: u64, len_u64: u64) -> u64 {
    if len_u64 > DEBUG_LOG_MAX_LEN as u64 {
        return ERR_EINVAL as u64;
    }
    let len = len_u64 as usize;
    let mut buf = [0u8; DEBUG_LOG_MAX_LEN];
    if let Err(err) = usermem::copy_from_user(&mut buf[..len], user_ptr) {
        return err as u64;
    }

    let tid = sched::current_id().as_u64();
    serial::print("ARENAOS-USER-LOG");
    serial::kv("tid", tid);
    serial::kv("len", len as u64);
    serial::print(" msg=");
    for &b in &buf[..len] {
        let ch = if (0x20..0x7f).contains(&b) { b } else { b'.' };
        serial::put_byte(ch);
    }
    serial::print("\n");
    len as u64
}

/// Contain a user thread whose `SYSCALL` return `RIP` (`rcx`) is non-canonical
/// or in the higher half (CVE-2014-4699 guard), terminating it cleanly as a
/// `#GP` fault without ever executing `sysretq`.
///
/// # Safety
///
/// Called exclusively from `arena_syscall_entry` on the thread's Ring 0 kernel
/// stack with `GS_BASE = &PER_CPU`, `IF = 0`, `DF = 0`, and zero locks held.
#[no_mangle]
pub unsafe extern "C" fn arena_syscall_bad_return_rip(bad_rip: u64) -> ! {
    sched::fault_current_user_thread(UserFaultInfo {
        vector: VEC_GP,
        error_code: 0,
        cr2: 0,
        rip: bad_rip,
    })
}
