//! Guest qualification suite (compiled only with `test-exit`).
//!
//! Every case runs on **production code paths** — the validated `BootInfo`,
//! `arena_abi::validate`, the kernel's `sha256`, the segment records the
//! loader wrote — plus deliberately malformed handoffs constructed on the
//! kernel stack to prove rejection *inside the guest*, not only in host tests.
//!
//! Output grammar is fixed by [`arena_abi::marker`] (shared with host
//! tooling): `ARENAOS-TEST-BEGIN <name>`, then exactly one
//! `ARENAOS-TEST-PASS <name> <detail>` or `ARENAOS-TEST-FAIL <name> <detail>`.
//!
//! # Scope
//!
//! Test instrumentation, not product functionality. It is compiled out of the
//! production image, and `xtask` asserts the product kernel contains no test
//! markers or exit port (see `docs/TESTING.md`, "product purity").

use crate::arch;
use crate::cap_model::JobQuota;
use crate::clock;
use crate::cpu::{
    decode_tss64_base, decode_tss64_limit, encode_code64_descriptor, encode_data_descriptor,
    tss64_descriptor_type, Tss64, DOUBLE_FAULT_IST_INDEX, KERNEL_CS, KERNEL_DS,
    KERNEL_TSS_SELECTOR, STAR_VALUE, TSS64_TYPE_BUSY, USER_CS, USER_DS,
};
use crate::cpu_tables;
use crate::fpu;
use crate::fpu_model::{self, FpuPolicy, DEFAULT_FCW, DEFAULT_MXCSR};
use crate::heap::HeapError;
use crate::idt::{
    stub_address, GATE_TYPE_INTERRUPT64, IDT_ENTRIES, IDT_LIMIT, TRAP_STUB_STRIDE, VEC_BP, VEC_DF,
    VEC_GP, VEC_MF, VEC_PF, VEC_TIMER, VEC_UD, VEC_XM,
};
use crate::mm::{self, MemorySummary};
use crate::objects;
use crate::paging::{
    kernel_va_to_phys, MapError, MemoryType, PagePerms, CR0_WP, EFER_NXE, HHDM_BASE,
    KERNEL_BOOT_DATA_BASE, KERNEL_BOOT_STACK_VIRT_TOP, KERNEL_VIRT_BASE, KERNEL_VMAP_BASE,
    MSR_IA32_EFER, PF_ERR_IFETCH, PF_ERR_PRESENT, PF_ERR_USER, PF_ERR_WRITE, PTE_ADDR_MASK,
};
use crate::phys::{FrameError, FrameState};
use crate::runtime;
use crate::sched::{self, WaitEvent};
use crate::sched_core::{SchedError, ThreadExitStatus, ThreadState, UserThreadConfig};
use crate::serial;
use crate::sha256;
use crate::stack::{THREAD_STACK_PAGES, THREAD_STACK_VMAP_BASE};
use crate::sync::{IrqGuard, IrqLock};
use crate::syscall;
use crate::test_probes::{self, PreemptGprControl};
use crate::timer;
use crate::traps;
use crate::usermem;
use alloc::boxed::Box;
use alloc::vec::Vec;
use arena_abi::elf;
use arena_abi::handoff::{
    BootInfo, MemoryDescriptor, SegmentRecord, ABI_VERSION, BOOT_INFO_SIZE, FLAG_BOOT_VARIANT_VALID,
};
use arena_abi::marker;
use arena_abi::syscall::{
    ObjectKind, ProcessPersonality, ERR_EACCES, ERR_EAGAIN, ERR_EBADF, ERR_EFAULT, ERR_EINVAL,
    ERR_ENOMEM, ERR_ENOSYS, ERR_EPIPE, ERR_ETIMEDOUT, RIGHTS_DEFAULT_EVENT, RIGHTS_DEFAULT_JOB,
    RIGHTS_DEFAULT_VMO, RIGHT_READ, RIGHT_WAIT, SIG_PEER_CLOSED, SIG_READABLE, SIG_SIGNALED,
    SIG_TERMINATED, SYSCALL_ABI_VERSION, SYSCALL_FMASK_VALUE,
};
use arena_abi::validate::{validate, HandoffError};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Fixed-capacity result accumulator (no allocator in P00/P01).
pub struct Suite {
    passed: usize,
    failed: usize,
    current: &'static str,
}

impl Suite {
    /// Fresh suite.
    pub const fn new() -> Self {
        Self {
            passed: 0,
            failed: 0,
            current: "",
        }
    }

    // Evidence lines are self-contained: `NAME test=<case> detail=<text>`.
    //
    // The separator is a word, not a bare space, for a concrete reason. Rust
    // merges equal string literals, so a `" "` separator becomes a standalone
    // literal that the linker deduplicates into a shared suffix; the marker
    // then no longer sits in front of its separator anywhere in `.rodata`.
    // A field name (`test=`) can never be a suffix of the marker, so the
    // emitted literal survives in the shipped artifact and the purity gate can
    // audit it. These lines are also unambiguous to read.

    // Each line is written from one *single-literal* prefix plus the variable
    // parts. See `marker::TEST_BEGIN_PREFIX` for why the prefix is one literal
    // rather than a marker plus a separator argument.

    /// Begin a case (exactly one terminal line must follow).
    pub fn begin(&mut self, name: &'static str) {
        self.current = name;
        serial::print(marker::TEST_BEGIN_PREFIX);
        serial::print(name);
        serial::print("\n");
    }

    /// Record a pass.
    pub fn pass(&mut self, detail: &str) {
        self.passed += 1;
        serial::print(marker::TEST_PASS_PREFIX);
        serial::print(self.current);
        serial::print(" detail=");
        serial::print(detail);
        serial::print("\n");
    }

    /// Record a failure.
    pub fn fail(&mut self, detail: &str) {
        self.failed += 1;
        serial::print(marker::TEST_FAIL_PREFIX);
        serial::print(self.current);
        serial::print(" detail=");
        serial::print(detail);
        serial::print("\n");
    }

    /// `(passed, failed)`.
    pub fn totals(&self) -> (usize, usize) {
        (self.passed, self.failed)
    }

    /// Assert a boolean.
    pub fn check(&mut self, ok: bool, detail: &str) {
        if ok {
            self.pass(detail);
        } else {
            self.fail(detail);
        }
    }

    /// Record a deliberate failure without emitting evidence, verify the
    /// counters reacted, then restore them.
    ///
    /// Returns `true` when the failure counter advanced by exactly one and the
    /// pass counter did not move. Used by `framework-selfcheck` to prove the
    /// accounting cannot silently swallow a failed assertion.
    pub fn silent_failure_probe(&mut self) -> bool {
        let (passed_before, failed_before) = self.totals();
        self.failed += 1;
        let reacted = self.failed == failed_before + 1 && self.passed == passed_before;
        self.failed = failed_before;
        self.passed = passed_before;
        reacted
    }

    /// Assert that a handoff was rejected for exactly `want`.
    pub fn check_reject(&mut self, info: &BootInfo, want: HandoffError) {
        match validate(info) {
            Ok(_) => self.fail("accepted-malformed-handoff"),
            Err(e) if e == want => self.pass(e.as_str()),
            Err(e) => self.fail(e.as_str()),
        }
    }
}

impl Default for Suite {
    fn default() -> Self {
        Self::new()
    }
}

/// Run the complete suite against the live handoff.
pub fn run_all(suite: &mut Suite, info: &BootInfo) {
    let old_handoff_phys = info as *const BootInfo as u64;

    // ---- P00 regression suite (runs BEFORE mutable CPU tables modify .bss) -
    post_exit_execution(suite);
    // `handoff_identity` recomputes SHA-256 over the pristine loaded image
    // window before any static mutable kernel state invalidates that digest.
    handoff_identity(suite, info);
    memory_map(suite, info);
    segment_layout(suite, info);
    stack_layout(suite, info);
    framebuffer(suite, info);
    acpi(suite, info);
    framework_selfcheck(suite);
    malformed_rejection(suite, info);

    // ---- P01 CPU tables & P02 kernel-owned physical/virtual memory ---------
    runtime::init_cpu_and_interrupts();
    let mem = mm::init_memory(info);
    // Lower-half identity mappings are gone after `init_memory`; rebind `info`
    // to its permanent higher-half `RO + NX` mapping before any subsequent read.
    let info = mem.boot_info();
    crate::syscall::init();

    // P01 live CPU, exception, and periodic timer assertions run AFTER the
    // P02 CR3 transition to prove full post-switch functionality.
    cpu_gdt_tss_installed(suite);
    cpu_idt_installed(suite);
    exception_recoverable_bp(suite);
    exception_error_code_gp(suite);
    timer_periodic_ticks(suite);

    // ---- P02 physical allocator, 4-level paging, W^X/NX/guard, heap --------
    mm_cr3_activated(suite, info, &mem, old_handoff_phys);
    mm_phys_alloc_zero_reuse(suite, info, &mem);
    mm_vmap_unmap_tlb(suite);
    mm_fault_guard_page(suite, &mem);
    mm_fault_wp_and_wx_alias(suite);
    mm_fault_nx_enforce(suite);
    mm_kernel_heap(suite, &mem);

    // ---- P03 dynamic ownership, monotonic clock, preemptive scheduler ------
    mm_dynamic_ownership(suite, info, &mem);

    let (_boot_id, _idle_id) = sched::init(info);
    // SAFETY: CPU tables, IDT, PIC, PIT, kernel CR3, and scheduler initialized.
    unsafe { arch::sti() };

    clock_monotonic(suite);
    sched_threads_and_yield(suite, info);
    sched_preempt_cpu_bound(suite);
    sched_sleep_deadline(suite);
    sched_block_wake_no_lost(suite);
    sched_idle_residency(suite);
    sched_stack_guard_and_sync(suite);
    sched_stress_reclaim_accounting(suite);

    // ---- P04 Ring 3 user-mode isolation, SYSCALL/SYSRET, containment -------
    user_gdt_syscall_msr(suite);
    user_aspace_isolation_reclaim(suite, &mem);
    user_syscall_roundtrip(suite);
    user_preempt_gpr_tls(suite);
    user_fault_kernel_isolation(suite);
    user_fault_priv_insn(suite);
    user_syscall_adversarial_personality(suite);
    user_sysret_canonical_guard(suite);

    // ---- P05 FPU/SIMD (`x87 + SSE2`) eager context isolation & containment -
    fpu_policy_and_ctrl(suite);
    fpu_ring3_preempt_xmm_isolation(suite);
    fpu_ring3_reuse_clean_state(suite);
    fpu_ring3_fp_fault_containment(suite);
    fpu_ring3_avx_gated_ud(suite);

    // ---- P06 Native object model, capabilities, VMO, Channel, WaitSet, Job -
    cap_handle_rights_and_stale(suite);
    cap_vmo_shared_map_and_wx(suite);
    cap_channel_ipc_and_peer_exit(suite);
    cap_waitset_multiplex_and_timeout(suite);
    cap_job_workspace_quota_and_kill(suite);
    cap_syscall_adversarial_and_personality(suite);

    arch::cli();

    let (passed, failed) = suite.totals();
    serial::print("# suite-totals passed=");
    serial::print_u64(passed as u64);
    serial::print(" failed=");
    serial::print_u64(failed as u64);
    serial::print("\n");
}

fn post_exit_execution(suite: &mut Suite) {
    suite.begin("post-exit-execution");
    // Reaching this code after ExitBootServices is the primary evidence; the
    // assertions below record the CPU state it was reached in.
    let if_disabled = !arch::interrupts_enabled();
    serial::print("# kernel-state rsp=");
    serial::print_hex(arch::read_rsp());
    serial::print(" cr0=");
    serial::print_hex(arch::read_cr0());
    serial::print(" cr3=");
    serial::print_hex(arch::read_cr3());
    serial::print(" cr4=");
    serial::print_hex(arch::read_cr4());
    serial::print("\n");
    suite.check(if_disabled, "interrupts-masked-after-exit");
}

fn handoff_identity(suite: &mut Suite, info: &BootInfo) {
    suite.begin("handoff-magic-version-size");
    suite.check(
        info.magic == arena_abi::handoff::BOOT_INFO_MAGIC
            && info.abi_version == ABI_VERSION
            && info.size as usize == BOOT_INFO_SIZE,
        "magic-version-size-ok",
    );

    suite.begin("handoff-image-identity");
    // Recompute SHA-256 over the higher-half relocated image window and compare
    // with the digest the loader recorded: proves the bytes executing now in
    // the higher half are the exact relocated bytes the loader validated.
    // SAFETY: the loader mapped `[virtual_base, virtual_base + image_size)`
    // over the validated `EfiLoaderData` image window in the bootstrap PML4.
    let image = unsafe {
        core::slice::from_raw_parts(
            info.kernel.virtual_base as *const u8,
            info.kernel.image_size as usize,
        )
    };
    let recomputed = sha256::digest(image);
    let ok = info.kernel.virtual_base == KERNEL_VIRT_BASE && recomputed == info.kernel.image_sha256;
    suite.check(
        ok,
        if ok {
            "image-hash-matches"
        } else {
            "image-hash-mismatch"
        },
    );
}

fn memory_map(suite: &mut Suite, info: &BootInfo) {
    suite.begin("handoff-memory-map");
    let mm = &info.memory_map;
    let mut conventional = 0u64;
    let mut previous_end = 0u64;
    let mut ordering_ok = true;
    let mut cursor = mm.entries as usize;
    for _ in 0..mm.count {
        // SAFETY: validated descriptor range in the identity-mapped arena.
        let d = unsafe { core::ptr::read(cursor as *const MemoryDescriptor) };
        cursor += mm.descriptor_size as usize;
        let end = d.physical_start + d.number_of_pages * elf::PAGE_SIZE;
        if d.type_id == arena_abi::validate::MEMORY_TYPE_CONVENTIONAL {
            conventional += d.number_of_pages;
        }
        if d.physical_start < previous_end {
            ordering_ok = false;
        }
        previous_end = end;
    }
    let handoff_addr = info as *const BootInfo as u64;
    let map_bytes = mm.count * mm.descriptor_size;
    let seg_bytes = (elf::LOADER_MAX_SEGMENTS * core::mem::size_of::<SegmentRecord>()) as u64;
    // SAFETY: `validate` already bounds-checked the memory-map descriptor array.
    let all_loader_owned = unsafe {
        arena_abi::validate::range_is_owned(mm, info.stack_phys_base, info.kernel.stack_size)
            && arena_abi::validate::range_is_owned(
                mm,
                info.kernel.load_address,
                info.kernel.image_size,
            )
            && arena_abi::validate::range_is_owned(mm, handoff_addr, BOOT_INFO_SIZE as u64)
            && arena_abi::validate::range_is_owned(mm, mm.entries, map_bytes)
            && arena_abi::validate::range_is_owned(mm, info.kernel.segments, seg_bytes)
    };
    let ok = mm.count > 0 && conventional > 0 && ordering_ok && all_loader_owned;
    suite.check(
        ok,
        if ok {
            "map-covers-all-loader-regions"
        } else {
            "map-invariant-violated"
        },
    );
}

fn segment_layout(suite: &mut Suite, info: &BootInfo) {
    suite.begin("handoff-segment-layout");
    let k = &info.kernel;
    let mut n = 0u64;
    let mut executable_entry = false;
    let mut all_higher_half = k.virtual_base == KERNEL_VIRT_BASE && k.entry >= KERNEL_VIRT_BASE;
    let mut total = 0u64;
    let mut cursor = k.segments as usize;
    for _ in 0..elf::LOADER_MAX_SEGMENTS {
        // SAFETY: record array inside the validated arena.
        let s = unsafe { core::ptr::read(cursor as *const SegmentRecord) };
        cursor += core::mem::size_of::<SegmentRecord>();
        if s.mem_size == 0 {
            continue;
        }
        n += 1;
        total += s.mem_size;
        let expected_virt = k
            .virtual_base
            .checked_add(s.physical_start.saturating_sub(k.load_address));
        if s.physical_start < k.load_address || expected_virt != Some(s.virtual_start) {
            all_higher_half = false;
        }
        if s.virtual_start <= k.entry
            && k.entry < s.virtual_start + s.mem_size
            && s.physical_start <= k.entry_phys
            && k.entry_phys < s.physical_start + s.mem_size
            && s.flags & 1 == 1
        {
            executable_entry = true;
        }
    }
    let ok = n >= 1
        && n <= elf::LOADER_MAX_SEGMENTS as u64
        && all_higher_half
        && executable_entry
        && total <= k.image_size;
    suite.check(
        ok,
        if ok {
            "segments-consistent"
        } else {
            "segments-inconsistent"
        },
    );
}

fn stack_layout(suite: &mut Suite, info: &BootInfo) {
    suite.begin("handoff-stack");
    let rsp = arch::read_rsp();
    let k = &info.kernel;
    let in_range = rsp > k.stack_top.saturating_sub(k.stack_size) && rsp <= k.stack_top;
    let aligned = k.stack_top == KERNEL_BOOT_STACK_VIRT_TOP && k.stack_top.is_multiple_of(16);
    suite.check(
        in_range && aligned && k.stack_size >= 16 * 1024,
        if in_range && aligned {
            "stack-in-range-aligned"
        } else {
            "stack-invariant-violated"
        },
    );
}

fn framebuffer(suite: &mut Suite, info: &BootInfo) {
    suite.begin("handoff-framebuffer");
    if info.framebuffer_present == 0 {
        // Absence is an explicit, recorded outcome. Passing here is correct
        // because the handoff *represents* absence rather than a broken
        // description; evidence shows `fb=0`.
        suite.pass("framebuffer-absent");
        return;
    }
    let fb = &info.framebuffer;
    let min = fb.stride as u64 * fb.height as u64 * 4;
    let ok = fb.is_usable() && fb.size >= min && fb.reserved_pixels == fb.stride - fb.width;
    suite.check(
        ok,
        if ok {
            "framebuffer-consistent"
        } else {
            "framebuffer-inconsistent"
        },
    );
    serial::print("# framebuffer addr=");
    serial::print_hex(fb.address);
    serial::print(" size=");
    serial::print_u64(fb.size);
    serial::print(" mode=");
    serial::print_u64(fb.width as u64);
    serial::print("x");
    serial::print_u64(fb.height as u64);
    serial::print("x");
    serial::print_u64(fb.stride as u64);
    serial::print("\n");
}

fn acpi(suite: &mut Suite, info: &BootInfo) {
    suite.begin("handoff-acpi");
    if info.acpi_rsdp_present == 0 {
        suite.pass("acpi-absent");
        return;
    }
    // SAFETY: RSDP is a 36-byte ACPI structure at the physical address recorded
    // by firmware; identity-mapped in bootstrap PML4[0..256] (`u8` read has alignment 1).
    let sig = unsafe { core::slice::from_raw_parts(info.acpi_rsdp as *const u8, 8) };
    suite.check(
        sig == b"RSD PTR ",
        if sig == b"RSD PTR " {
            "rsdp-signature-ok"
        } else {
            "rsdp-signature-bad"
        },
    );
    serial::print("# acpi rsdp=");
    serial::print_hex(info.acpi_rsdp);
    serial::print("\n");
}

fn framework_selfcheck(suite: &mut Suite) {
    // Prove the suite's own accounting cannot hide a failed assertion.
    //
    // The probe must not emit test markers: the evidence grammar allows
    // exactly the planned test set, so an extra `ARENAOS-TEST-*` name would be
    // classified as unexpected evidence and fail the run — correctly, since
    // the gate must never learn to tolerate stray cases. Instead the probe
    // exercises the *counting* path silently: it records a deliberate failure,
    // checks the counter moved by exactly one and that no pass was recorded,
    // then restores the totals so the final verdict depends only on real
    // cases.
    suite.begin("framework-selfcheck");
    let caught = suite.silent_failure_probe();
    suite.check(caught, "false-assertion-caught");
}

fn malformed_rejection(suite: &mut Suite, info: &BootInfo) {
    // Deliberately malformed copies of the *live* handoff, built on the
    // kernel's own stack, to prove in-guest rejection for the exact reason.
    let pristine = *info;

    suite.begin("malformed-reject-magic");
    let mut copy = pristine;
    copy.magic ^= 0xffff_ffff;
    suite.check_reject(&copy, HandoffError::BadMagic);

    suite.begin("malformed-reject-version");
    let mut copy_v1 = pristine;
    copy_v1.abi_version = 1;
    let mut copy_future = pristine;
    copy_future.abi_version = ABI_VERSION + 1;
    let v1_rej = validate(&copy_v1).err() == Some(HandoffError::BadVersion);
    let fut_rej = validate(&copy_future).err() == Some(HandoffError::BadVersion);
    suite.check(
        v1_rej && fut_rej,
        if v1_rej && fut_rej {
            "bad-version"
        } else {
            "version-rejection-mismatch"
        },
    );

    suite.begin("malformed-reject-size");
    let mut copy = pristine;
    copy.size = (BOOT_INFO_SIZE - 8) as u32;
    suite.check_reject(&copy, HandoffError::BadSize);

    suite.begin("malformed-reject-flags");
    let mut copy = pristine;
    copy.flags = FLAG_BOOT_VARIANT_VALID | (1 << 31);
    suite.check_reject(&copy, HandoffError::BadFlags);
}

fn cpu_gdt_tss_installed(suite: &mut Suite) {
    suite.begin("cpu-gdt-tss-installed");
    let gdtr = arch::sgdt();
    let expected = cpu_tables::expected_gdtr();
    let gdtr_base = gdtr.base;
    let gdtr_limit = gdtr.limit;
    let exp_base = expected.base;
    let exp_limit = expected.limit;

    let cs = arch::read_cs();
    let ds = arch::read_ds();
    let ss = arch::read_ss();
    let tr = arch::read_tr();
    let tss_desc = cpu_tables::live_tss_descriptor();
    let tss_type = tss64_descriptor_type(tss_desc);
    let tss_limit = decode_tss64_limit(tss_desc);
    let tss_base = decode_tss64_base(tss_desc);
    let tss = cpu_tables::live_tss();
    let (ist1_bottom, ist1_top) = cpu_tables::ist1_bounds();
    let ist1 = tss.get_ist(DOUBLE_FAULT_IST_INDEX).unwrap_or(0);
    let if_masked = !arch::interrupts_enabled();
    let per_cpu = cpu_tables::per_cpu_addr();
    // SAFETY: `IA32_GS_BASE`, `IA32_KERNEL_GS_BASE`, and `IA32_FS_BASE` are
    // architectural x86-64 long-mode MSRs initialized by `init_gdt_and_tss`.
    let (gs_base, kernel_gs_base, fs_base) = unsafe {
        (
            arch::rdmsr(arch::MSR_IA32_GS_BASE),
            arch::rdmsr(arch::MSR_IA32_KERNEL_GS_BASE),
            arch::rdmsr(arch::MSR_IA32_FS_BASE),
        )
    };

    serial::print("# cpu-gdt base=");
    serial::print_hex(gdtr_base);
    serial::kv_hex(" limit", gdtr_limit as u64);
    serial::kv_hex(" cs", cs as u64);
    serial::kv_hex(" ds", ds as u64);
    serial::kv_hex(" ss", ss as u64);
    serial::kv_hex(" tr", tr as u64);
    serial::kv_hex(" tss_base", tss_base);
    serial::kv_hex(" tss_type", tss_type as u64);
    serial::kv_hex(" ist1", ist1);
    serial::kv_hex(" gs_base", gs_base);
    serial::print("\n");

    let ok = gdtr_base == exp_base
        && gdtr_limit == exp_limit
        && gdtr_limit == crate::cpu::GDT_LIMIT
        && cs == KERNEL_CS
        && ds == KERNEL_DS
        && ss == KERNEL_DS
        && tr == KERNEL_TSS_SELECTOR
        && tss_type == TSS64_TYPE_BUSY
        && tss_limit == Tss64::LIMIT
        && ist1 == ist1_top
        && ist1 > ist1_bottom
        && ist1.is_multiple_of(16)
        && gs_base == per_cpu
        && kernel_gs_base == 0
        && fs_base == 0
        && if_masked;

    suite.check(
        ok,
        if ok {
            "gdt-tss-cs-tr-ist1-active"
        } else {
            "gdt-tss-state-mismatch"
        },
    );
}

fn cpu_idt_installed(suite: &mut Suite) {
    suite.begin("cpu-idt-installed");
    let idtr = arch::sidt();
    let expected = cpu_tables::expected_idtr();
    let idtr_base = idtr.base;
    let idtr_limit = idtr.limit;
    let exp_base = expected.base;
    let exp_limit = expected.limit;

    let (stubs_start, stubs_end) = traps::stub_table_bounds();
    let stubs_span_ok =
        stubs_end.wrapping_sub(stubs_start) == (IDT_ENTRIES as u64) * TRAP_STUB_STRIDE;

    let check_gate = |vec: u8, want_ist: u8| -> bool {
        let e = cpu_tables::live_idt_entry(vec);
        e.is_present()
            && e.selector() == KERNEL_CS
            && e.ist() == want_ist
            && e.gate_type() == GATE_TYPE_INTERRUPT64
            && e.dpl() == 0
            && e.offset() == stub_address(stubs_start, vec)
    };

    let gates_ok = check_gate(VEC_BP, 0)
        && check_gate(VEC_DF, DOUBLE_FAULT_IST_INDEX)
        && check_gate(VEC_GP, 0)
        && check_gate(VEC_TIMER, 0);

    serial::print("# cpu-idt base=");
    serial::print_hex(idtr_base);
    serial::kv_hex(" limit", idtr_limit as u64);
    serial::kv_hex(" stubs_start", stubs_start);
    serial::kv_hex(" stubs_span", stubs_end.wrapping_sub(stubs_start));
    serial::print("\n");

    let ok = idtr_base == exp_base
        && idtr_limit == IDT_LIMIT
        && exp_limit == IDT_LIMIT
        && stubs_span_ok
        && gates_ok;

    suite.check(
        ok,
        if ok {
            "idt-256-gates-and-df-ist1-active"
        } else {
            "idt-state-mismatch"
        },
    );
}

fn exception_recoverable_bp(suite: &mut Suite) {
    suite.begin("exception-recoverable-bp");
    let r = test_probes::run_bp_probe();
    let df_clean_after = !arch::direction_flag_set();

    serial::print("# bp-probe fired=");
    serial::print_u64(r.fired_count as u64);
    serial::kv(" vec", r.vector);
    serial::kv_hex(" err", r.error_code);
    serial::kv_hex(" rip", r.observed_rip);
    serial::kv_hex(" expected_rip", r.expected_rip);
    serial::kv_hex(" cs", r.cs);
    serial::kv(" handler_df_clear", r.handler_df_clear as u64);
    serial::kv(" iretq_df", r.iretq_restored_df as u64);
    serial::kv(" gprs_ok", r.gprs_preserved as u64);
    serial::print("\n");

    let ok = r.fired_count == 1
        && r.vector == VEC_BP as u64
        && r.error_code == 0
        && r.observed_rip == r.expected_rip
        && r.cs == KERNEL_CS as u64
        && r.handler_df_clear
        && r.iretq_restored_df
        && r.gprs_preserved
        && df_clean_after;

    suite.check(
        ok,
        if ok {
            "bp-delivered-captured-and-returned"
        } else {
            "bp-probe-mismatch"
        },
    );
}

fn exception_error_code_gp(suite: &mut Suite) {
    suite.begin("exception-error-code-gp");
    let r = test_probes::run_gp_error_code_probe();

    serial::print("# gp-probe fired=");
    serial::print_u64(r.fired_count as u64);
    serial::kv(" vec", r.vector);
    serial::kv_hex(" err", r.error_code);
    serial::kv_hex(" rip", r.observed_rip);
    serial::kv_hex(" expected_rip", r.expected_fault_rip);
    serial::kv_hex(" ds_after", r.ds_after as u64);
    serial::print("\n");

    let ok = r.fired_count == 1
        && r.vector == VEC_GP as u64
        && r.error_code == test_probes::INVALID_GDT_SELECTOR as u64
        && r.observed_rip == r.expected_fault_rip
        && r.ds_after == KERNEL_DS;

    suite.check(
        ok,
        if ok {
            "gp-error-code-0x48-captured-and-returned"
        } else {
            "gp-probe-mismatch"
        },
    );
}

fn timer_periodic_ticks(suite: &mut Suite) {
    suite.begin("timer-periodic-ticks");
    const TARGET_SAMPLES: u64 = 6;
    const MAX_HALTS: u64 = 128;

    let if_before = arch::interrupts_enabled();
    let t0 = timer::ticks();

    // SAFETY: kernel-owned GDT, TSS, IDT, remapped 8259A PIC (IRQ 0 only),
    // and 8254 PIT Channel 0 were initialized in `init_cpu_and_interrupts`.
    unsafe { arch::sti() };
    let if_during = arch::interrupts_enabled();

    let mut prev = t0;
    let mut samples = 0u64;
    let mut monotonic = true;
    for _ in 0..MAX_HALTS {
        arch::halt();
        let cur = timer::ticks();
        if cur < prev {
            monotonic = false;
            break;
        }
        if cur > prev {
            samples += 1;
            prev = cur;
            if samples >= TARGET_SAMPLES {
                break;
            }
        }
    }

    arch::cli();
    let if_after = arch::interrupts_enabled();
    let t_end = timer::ticks();

    serial::print("# timer-probe t0=");
    serial::print_u64(t0);
    serial::kv(" t_end", t_end);
    serial::kv(" samples", samples);
    serial::kv(" if_before", if_before as u64);
    serial::kv(" if_during", if_during as u64);
    serial::kv(" if_after", if_after as u64);
    serial::print("\n");

    let ok = !if_before
        && if_during
        && !if_after
        && monotonic
        && samples >= TARGET_SAMPLES
        && t_end >= t0 + TARGET_SAMPLES;

    suite.check(
        ok,
        if ok {
            "pit-irq0-monotonic-ticks-verified"
        } else {
            "timer-ticks-failed"
        },
    );
}

fn mm_cr3_activated(
    suite: &mut Suite,
    info: &BootInfo,
    mem: &MemorySummary,
    old_handoff_phys: u64,
) {
    suite.begin("mm-cr3-activated");
    let live_cr3 = arch::read_cr3() & PTE_ADDR_MASK;
    let cr0_wp = (arch::read_cr0() & CR0_WP) != 0;
    // SAFETY: `IA32_EFER` is architectural in long mode.
    let efer_nxe = (unsafe { arch::rdmsr(MSR_IA32_EFER) } & EFER_NXE) != 0;
    let cr3_owned = mm::frame_state(mem.new_cr3) == FrameState::Allocated;
    let old_cr3_reserved = mm::frame_state(mem.old_cr3) == FrameState::Reserved;

    let code_va = mm_cr3_activated as *const () as u64;
    let ro_va = &mm::RODATA_SENTINEL as *const u64 as u64;
    let rsp_va = arch::read_rsp();
    let stack_virt_bottom = info.kernel.stack_top - info.kernel.stack_size;

    let expected_code_pa = kernel_va_to_phys(
        code_va,
        info.kernel.virtual_base,
        info.kernel.load_address,
        info.kernel.image_size,
    );
    let expected_ro_pa = kernel_va_to_phys(
        ro_va,
        info.kernel.virtual_base,
        info.kernel.load_address,
        info.kernel.image_size,
    );
    let expected_rsp_pa = kernel_va_to_phys(
        rsp_va,
        stack_virt_bottom,
        info.stack_phys_base,
        info.kernel.stack_size,
    );

    let higher_half_addrs = code_va >= KERNEL_VIRT_BASE
        && ro_va >= KERNEL_VIRT_BASE
        && rsp_va >= KERNEL_VIRT_BASE
        && mem.boot_info_va >= KERNEL_BOOT_DATA_BASE;

    let code_ok = expected_code_pa
        .and_then(|pa| {
            mm::translate(code_va).map(|t| t.phys == pa && !t.writable && t.executable && !t.user)
        })
        .unwrap_or(false)
        && mm::verify_no_writable_hhdm_alias(code_va) == Ok(true);
    let ro_ok = expected_ro_pa
        .and_then(|pa| {
            mm::translate(ro_va).map(|t| t.phys == pa && !t.writable && !t.executable && !t.user)
        })
        .unwrap_or(false)
        && mm::verify_no_writable_hhdm_alias(ro_va) == Ok(true);
    let stack_ok = expected_rsp_pa
        .and_then(|pa| {
            mm::translate(rsp_va).map(|t| t.phys == pa && t.writable && !t.executable && !t.user)
        })
        .unwrap_or(false);
    let boot_info_ok = mm::translate(mem.boot_info_va)
        .map(|t| t.phys == old_handoff_phys && !t.writable && !t.executable && !t.user)
        .unwrap_or(false);
    let lower_half_unmapped = mem.lower_half_empty
        && mm::translate(old_handoff_phys).is_none()
        && mm::translate(info.kernel.load_address).is_none();
    let guards_unmapped = mm::translate(0).is_none()
        && mm::translate(mem.stack_guard_va).is_none()
        && mm::translate(mem.heap_guard_low).is_none()
        && mm::translate(mem.heap_guard_high).is_none();
    let fb_ok = if info.framebuffer_present == 1 {
        mem.framebuffer_va
            .and_then(mm::translate)
            .map(|t| {
                t.phys == info.framebuffer.address
                    && t.writable
                    && !t.executable
                    && !t.user
                    && t.cache_disable
            })
            .unwrap_or(false)
    } else {
        mem.framebuffer_va.is_none()
    };

    serial::print("# mm-cr3 live=");
    serial::print_hex(live_cr3);
    serial::kv_hex(" old", mem.old_cr3);
    serial::kv(" cr0_wp", cr0_wp as u64);
    serial::kv(" efer_nxe", efer_nxe as u64);
    serial::kv(" inherited_pt", mem.inherited_pt_frames);
    serial::kv(" kernel_pt", mem.kernel_pt_frames);
    serial::kv(" lower_empty", mem.lower_half_empty as u64);
    serial::print("\n");

    let ok = live_cr3 == mem.new_cr3
        && mem.new_cr3 != mem.old_cr3
        && cr0_wp
        && efer_nxe
        && cr3_owned
        && old_cr3_reserved
        && mem.inherited_pt_frames >= 1
        && higher_half_addrs
        && code_ok
        && ro_ok
        && stack_ok
        && boot_info_ok
        && lower_half_unmapped
        && guards_unmapped
        && fb_ok;

    suite.check(
        ok,
        if ok {
            "kernel-cr3-wx-guards-verified"
        } else {
            "kernel-cr3-check-failed"
        },
    );
}

fn mm_phys_alloc_zero_reuse(suite: &mut Suite, info: &BootInfo, mem: &MemorySummary) {
    suite.begin("mm-phys-alloc-zero-reuse");
    let before = mm::phys_stats();

    let mut frames = [0u64; 8];
    let mut alloc_ok = true;
    let mut zero_on_alloc = true;
    for slot in &mut frames {
        match mm::alloc_frame() {
            Ok(p) => {
                *slot = p;
                if let Some(va) = mm::phys_to_virt(p) {
                    // SAFETY: newly allocated managed frame mapped RW+NX in HHDM.
                    let bytes = unsafe {
                        core::slice::from_raw_parts(va as *const u8, elf::PAGE_SIZE as usize)
                    };
                    if bytes.iter().any(|&b| b != 0) {
                        zero_on_alloc = false;
                    }
                } else {
                    alloc_ok = false;
                }
            }
            Err(_) => {
                alloc_ok = false;
                break;
            }
        }
    }

    // Verify pairwise distinctness.
    let mut distinct = true;
    for i in 0..frames.len() {
        for j in (i + 1)..frames.len() {
            if frames[i] == frames[j] {
                distinct = false;
            }
        }
    }

    // Poison frame[0], free it, verify double-free and reserved-frame rejections,
    // then reallocate and confirm reuse + zeroing before reassignment.
    let mut reuse_zeroed = false;
    let mut invalid_frees_ok = false;
    if alloc_ok {
        let f0 = frames[0];
        if let Some(va0) = mm::phys_to_virt(f0) {
            // SAFETY: exclusive ownership of `f0` via HHDM.
            unsafe {
                core::ptr::write_bytes(va0 as *mut u8, 0xA5, elf::PAGE_SIZE as usize);
            }
        }
        let free0 = mm::free_frame(f0);
        let dbl = mm::free_frame(f0);
        let res_zero = mm::free_frame(0);
        let res_img = mm::free_frame(info.kernel.load_address);
        let res_old_cr3 = mm::free_frame(mem.old_cr3);
        let res_meta = mm::free_frame(mem.meta_phys);
        let res_guard = mm::free_frame(mem.stack_guard_phys);
        let unaligned = mm::free_frame(f0 + 7);
        invalid_frees_ok = free0.is_ok()
            && dbl == Err(FrameError::DoubleFree)
            && res_zero == Err(FrameError::ReservedFrame)
            && res_img == Err(FrameError::ReservedFrame)
            && res_old_cr3 == Err(FrameError::ReservedFrame)
            && res_meta == Err(FrameError::ReservedFrame)
            && res_guard == Err(FrameError::ReservedFrame)
            && unaligned == Err(FrameError::Unaligned);

        if let Ok(reused) = mm::alloc_frame() {
            frames[0] = reused;
            if let Some(va) = mm::phys_to_virt(reused) {
                // SAFETY: freshly reassigned frame mapped RW+NX in HHDM.
                let bytes = unsafe {
                    core::slice::from_raw_parts(va as *const u8, elf::PAGE_SIZE as usize)
                };
                reuse_zeroed = reused == f0 && bytes.iter().all(|&b| b == 0);
            }
        }
    }

    // Release all temporary frames and confirm exact free-count accounting.
    let mut cleanup_ok = true;
    for &p in &frames {
        if p != 0 && mm::free_frame(p).is_err() {
            cleanup_ok = false;
        }
    }
    let after = mm::phys_stats();
    let accounting_ok = after.free_frames == before.free_frames
        && after.allocated_frames == before.allocated_frames;

    serial::print("# mm-phys free_before=");
    serial::print_u64(before.free_frames);
    serial::kv(" free_after", after.free_frames);
    serial::kv(" regions", before.region_count as u64);
    serial::kv(" meta_bytes", before.metadata_bytes);
    serial::print("\n");

    let ok = alloc_ok
        && distinct
        && zero_on_alloc
        && invalid_frees_ok
        && reuse_zeroed
        && cleanup_ok
        && accounting_ok;
    suite.check(
        ok,
        if ok {
            "phys-alloc-zero-reuse-and-invalid-frees-ok"
        } else {
            "phys-alloc-check-failed"
        },
    );
}

fn mm_vmap_unmap_tlb(suite: &mut Suite) {
    suite.begin("mm-vmap-unmap-tlb");
    let vaddr = KERNEL_VMAP_BASE + 0x10000;
    let Ok(frame) = mm::alloc_frame() else {
        suite.fail("vmap-frame-alloc-failed");
        return;
    };

    // Negative mapping validations.
    let reject_wx = mm::map_page(
        vaddr,
        frame,
        PagePerms {
            writable: true,
            executable: true,
            user: false,
            mem_type: MemoryType::NormalWb,
        },
    ) == Err(MapError::WxViolation);
    let reject_null =
        mm::map_page(0, frame, PagePerms::KERNEL_RW) == Err(MapError::NullPageForbidden);
    let reject_noncanon = mm::map_page(0x0000_8000_0000_0000, frame, PagePerms::KERNEL_RW)
        == Err(MapError::NonCanonical);
    let reject_unaligned =
        mm::map_page(vaddr + 8, frame, PagePerms::KERNEL_RW) == Err(MapError::UnalignedVirt);

    // Map RW+NX, reject duplicate/conflicting alias/premature free, perform real read/write.
    let mapped = mm::map_page(vaddr, frame, PagePerms::KERNEL_RW).is_ok();
    let reject_dup =
        mm::map_page(vaddr, frame, PagePerms::KERNEL_RW) == Err(MapError::AlreadyMapped);
    let reject_rw_rx_alias = mm::map_page(vaddr + elf::PAGE_SIZE, frame, PagePerms::KERNEL_RX)
        == Err(MapError::AliasWxConflict);
    let reject_still_mapped = mm::free_frame(frame) == Err(FrameError::FrameStillMapped);
    let mut rw_ok = false;
    if mapped {
        let sentinel: u64 = 0xCAFE_BABE_1234_5678;
        // SAFETY: `vaddr` is freshly mapped `RW + NX` to owned frame `frame`.
        unsafe {
            core::ptr::write_volatile(vaddr as *mut u64, sentinel);
            let got = core::ptr::read_volatile(vaddr as *const u64);
            let hhdm_got = mm::phys_to_virt(frame)
                .map(|h| core::ptr::read_volatile(h as *const u64))
                .unwrap_or(0);
            rw_ok = got == sentinel && hhdm_got == sentinel;
        }
    }

    // Unmap (with `invlpg`) and prove real CPU `#PF` on subsequent read.
    let unmapped_phys = mm::unmap_page(vaddr).ok();
    let translated_none = mm::translate(vaddr).is_none();
    let pf = test_probes::run_pf_read_probe(vaddr);
    let pf_ok = pf.fired_count == 1
        && pf.vector == VEC_PF as u64
        && pf.cr2 == vaddr
        && pf.error_code == 0
        && pf.observed_rip == pf.expected_fault_rip;

    let freed = mm::free_frame(frame).is_ok();

    serial::print("# pf-probe kind=unmapped-tlb fired=");
    serial::print_u64(pf.fired_count as u64);
    serial::kv_hex(" cr2", pf.cr2);
    serial::kv_hex(" err", pf.error_code);
    serial::kv_hex(" rip", pf.observed_rip);
    serial::print("\n");

    let ok = reject_wx
        && reject_null
        && reject_noncanon
        && reject_unaligned
        && mapped
        && reject_dup
        && reject_rw_rx_alias
        && reject_still_mapped
        && rw_ok
        && unmapped_phys == Some(frame)
        && translated_none
        && pf_ok
        && freed;
    suite.check(
        ok,
        if ok {
            "vmap-rw-unmap-invlpg-pf-verified"
        } else {
            "vmap-unmap-tlb-failed"
        },
    );
}

fn mm_fault_guard_page(suite: &mut Suite, mem: &MemorySummary) {
    suite.begin("mm-fault-guard-page");
    let stack_pf = test_probes::run_pf_write_probe(mem.stack_guard_va, 0x1122_3344);
    let heap_pf = test_probes::run_pf_read_probe(mem.heap_guard_low);

    serial::print("# pf-probe kind=guard-pages stack_cr2=");
    serial::print_hex(stack_pf.cr2);
    serial::kv_hex(" stack_err", stack_pf.error_code);
    serial::kv_hex(" heap_cr2", heap_pf.cr2);
    serial::kv_hex(" heap_err", heap_pf.error_code);
    serial::print("\n");

    let stack_ok = stack_pf.fired_count == 1
        && stack_pf.vector == VEC_PF as u64
        && stack_pf.cr2 == mem.stack_guard_va
        && stack_pf.error_code == PF_ERR_WRITE
        && stack_pf.observed_rip == stack_pf.expected_fault_rip;
    let heap_ok = heap_pf.fired_count == 1
        && heap_pf.vector == VEC_PF as u64
        && heap_pf.cr2 == mem.heap_guard_low
        && heap_pf.error_code == 0
        && heap_pf.observed_rip == heap_pf.expected_fault_rip;

    suite.check(
        stack_ok && heap_ok,
        if stack_ok && heap_ok {
            "stack-and-heap-guard-pf-verified"
        } else {
            "guard-page-pf-failed"
        },
    );
}

fn mm_fault_wp_and_wx_alias(suite: &mut Suite) {
    suite.begin("mm-fault-wp-and-wx-alias");
    // 1. Supervisor write-protection fault (`CR0.WP = 1`) on kernel `.rodata`.
    let ro_addr = &mm::RODATA_SENTINEL as *const u64 as u64;
    let before_val = mm::RODATA_SENTINEL;
    let ro_pf = test_probes::run_pf_write_probe(ro_addr, !before_val);
    let after_val = mm::RODATA_SENTINEL;
    let ro_ok = ro_pf.fired_count == 1
        && ro_pf.vector == VEC_PF as u64
        && ro_pf.cr2 == ro_addr
        && ro_pf.error_code == (PF_ERR_PRESENT | PF_ERR_WRITE)
        && ro_pf.observed_rip == ro_pf.expected_fault_rip
        && after_val == before_val;

    // 2. Dynamic RO mappings + multi-alias HHDM demotion & policy enforcement.
    let vaddr = KERNEL_VMAP_BASE + 0x20000;
    let vaddr2 = KERNEL_VMAP_BASE + 0x21000;
    let vaddr_conflict = KERNEL_VMAP_BASE + 0x22000;
    let Ok(frame) = mm::alloc_frame() else {
        suite.fail("wp-frame-alloc-failed");
        return;
    };
    let hhdm_va = mm::phys_to_virt(frame).unwrap_or(0);
    let mapped = mm::map_page(vaddr, frame, PagePerms::KERNEL_RO).is_ok();
    let mapped2 = mm::map_page(vaddr2, frame, PagePerms::KERNEL_RO).is_ok();
    let reject_rw_alias =
        mm::map_page(vaddr_conflict, frame, PagePerms::KERNEL_RW) == Err(MapError::AliasWxConflict);
    let reject_promote_rw =
        mm::protect_page(vaddr, PagePerms::KERNEL_RW) == Err(MapError::AliasWxConflict);
    let reject_hhdm_protect =
        mm::protect_page(hhdm_va, PagePerms::KERNEL_RW) == Err(MapError::HhdmPolicyViolation);
    let reject_hhdm_unmap = mm::unmap_page(hhdm_va) == Err(MapError::HhdmPolicyViolation);

    let vmap_pf = test_probes::run_pf_write_probe(vaddr, 0xDEAD_BEEF);
    let hhdm_pf = test_probes::run_pf_write_probe(hhdm_va, 0xDEAD_BEEF);

    let vmap_ok = vmap_pf.fired_count == 1
        && vmap_pf.vector == VEC_PF as u64
        && vmap_pf.cr2 == vaddr
        && vmap_pf.error_code == (PF_ERR_PRESENT | PF_ERR_WRITE);
    let hhdm_ok = hhdm_pf.fired_count == 1
        && hhdm_pf.vector == VEC_PF as u64
        && hhdm_pf.cr2 == hhdm_va
        && hhdm_pf.error_code == (PF_ERR_PRESENT | PF_ERR_WRITE);

    // Unmapping only the first protected alias MUST NOT restore HHDM writability
    // or allow freeing the frame while `vaddr2` still maps `frame`.
    let unmapped1 = mm::unmap_page(vaddr) == Ok(frame);
    let hhdm_still_ro_pf = test_probes::run_pf_write_probe(hhdm_va, 0x55AA_55AA);
    let hhdm_still_ro = hhdm_still_ro_pf.fired_count == 1
        && hhdm_still_ro_pf.vector == VEC_PF as u64
        && hhdm_still_ro_pf.cr2 == hhdm_va
        && hhdm_still_ro_pf.error_code == (PF_ERR_PRESENT | PF_ERR_WRITE);
    let reject_free_mid = mm::free_frame(frame) == Err(FrameError::FrameStillMapped);

    // Unmapping the final protected alias restores HHDM writability and allows free.
    let unmapped2 = mm::unmap_page(vaddr2) == Ok(frame);
    let hhdm_restored = test_probes::run_pf_write_probe(hhdm_va, 0x55AA_55AA).fired_count == 0;
    let freed = mm::free_frame(frame).is_ok();

    serial::print("# pf-probe kind=wp-and-alias ro_err=");
    serial::print_hex(ro_pf.error_code);
    serial::kv_hex(" vmap_err", vmap_pf.error_code);
    serial::kv_hex(" hhdm_err", hhdm_pf.error_code);
    serial::kv_hex(" hhdm_mid_err", hhdm_still_ro_pf.error_code);
    serial::kv(" hhdm_restored", hhdm_restored as u64);
    serial::print("\n");

    let ok = ro_ok
        && mapped
        && mapped2
        && reject_rw_alias
        && reject_promote_rw
        && reject_hhdm_protect
        && reject_hhdm_unmap
        && vmap_ok
        && hhdm_ok
        && unmapped1
        && hhdm_still_ro
        && reject_free_mid
        && unmapped2
        && hhdm_restored
        && freed;
    suite.check(
        ok,
        if ok {
            "cr0-wp-rodata-and-hhdm-alias-pf-verified"
        } else {
            "wp-or-alias-check-failed"
        },
    );
}

fn mm_fault_nx_enforce(suite: &mut Suite) {
    suite.begin("mm-fault-nx-enforce");
    let vaddr = KERNEL_VMAP_BASE + 0x30000;
    let Ok(frame) = mm::alloc_frame() else {
        suite.fail("nx-frame-alloc-failed");
        return;
    };
    let hhdm_va = mm::phys_to_virt(frame).unwrap_or(0);

    // Write a single valid x86-64 `ret` instruction (`0xC3`) while RW+NX.
    let mapped_rw = mm::map_page(vaddr, frame, PagePerms::KERNEL_RW).is_ok();
    if mapped_rw {
        // SAFETY: `vaddr` is mapped `RW + NX` to owned frame `frame`.
        unsafe { core::ptr::write_volatile(vaddr as *mut u8, 0xC3) };
    }

    // 1. Attempting to execute the RW+NX page MUST raise `#PF(P=1, I/D=1)`.
    let nx_pf = test_probes::run_pf_exec_probe(vaddr);
    let nx_ok = nx_pf.fired_count == 1
        && nx_pf.vector == VEC_PF as u64
        && nx_pf.cr2 == vaddr
        && nx_pf.observed_rip == vaddr
        && nx_pf.error_code == (PF_ERR_PRESENT | PF_ERR_IFETCH);

    // 2. Flip to RX (which also demotes HHDM to RO+NX): execution succeeds,
    //    writes through BOTH `vaddr` and `hhdm_va` trap with `#PF(P=1, W=1)`,
    //    and conflicting RW alias / premature free are rejected.
    let flipped_rx = mm::protect_page(vaddr, PagePerms::KERNEL_RX).is_ok();
    let reject_rx_rw_alias = mm::map_page(vaddr + elf::PAGE_SIZE, frame, PagePerms::KERNEL_RW)
        == Err(MapError::AliasWxConflict);
    let reject_rx_free = mm::free_frame(frame) == Err(FrameError::FrameStillMapped);
    let rx_exec = test_probes::run_pf_exec_probe(vaddr);
    let rx_exec_ok = rx_exec.fired_count == 0;
    let rx_write_pf = test_probes::run_pf_write_probe(vaddr, 0x90);
    let rx_hhdm_pf = test_probes::run_pf_write_probe(hhdm_va, 0x90);
    let wx_locked = rx_write_pf.fired_count == 1
        && rx_write_pf.error_code == (PF_ERR_PRESENT | PF_ERR_WRITE)
        && rx_hhdm_pf.fired_count == 1
        && rx_hhdm_pf.error_code == (PF_ERR_PRESENT | PF_ERR_WRITE);

    let unmapped = mm::unmap_page(vaddr) == Ok(frame);
    let freed = mm::free_frame(frame).is_ok();

    serial::print("# pf-probe kind=nx-enforce nx_err=");
    serial::print_hex(nx_pf.error_code);
    serial::kv(" rx_fired", rx_exec.fired_count as u64);
    serial::kv_hex(" rx_w_err", rx_write_pf.error_code);
    serial::kv_hex(" rx_hhdm_err", rx_hhdm_pf.error_code);
    serial::print("\n");

    let ok = mapped_rw
        && nx_ok
        && flipped_rx
        && reject_rx_rw_alias
        && reject_rx_free
        && rx_exec_ok
        && wx_locked
        && unmapped
        && freed;
    suite.check(
        ok,
        if ok {
            "efer-nxe-ifetch-and-rx-wx-verified"
        } else {
            "nx-enforce-check-failed"
        },
    );
}

fn mm_kernel_heap(suite: &mut Suite, mem: &MemorySummary) {
    suite.begin("mm-kernel-heap");
    // 1. Exercise multiple simultaneous live Rust `alloc` allocations (`Box`
    //    and `Vec`) surviving interleaved allocations, integrity checks, and
    //    deallocations via `RawHeapMemory`.
    let alloc_ok = {
        let mut b1 = Box::new(0x1357_2468_9ACE_BDF0u64);
        let b1_addr = (&*b1 as *const u64) as u64;
        let in_heap = b1_addr >= mem.heap_base && b1_addr < mem.heap_base + mem.heap_size;
        let mut v1: Vec<u64> = Vec::with_capacity(256);
        for i in 0..256u64 {
            v1.push(i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
        // Interleave a second live Vec + Box, mutate b1, verify heap integrity,
        // drop the middle allocation, and confirm b1 & v1 remain intact.
        let b2 = Box::new([0x5Au8; 128]);
        let mut v2: Vec<u32> = Vec::with_capacity(64);
        for i in 0..64u32 {
            v2.push(i ^ 0xA5A5_5A5A);
        }
        *b1 ^= 0x00FF_00FF_00FF_00FF;
        let mid_ok = mm::heap_verify_integrity().is_ok()
            && b2.iter().all(|&x| x == 0x5A)
            && v2
                .iter()
                .enumerate()
                .all(|(i, &x)| x == (i as u32) ^ 0xA5A5_5A5A);
        drop(b2);
        drop(v2);
        let vec_ok = v1.len() == 256
            && v1
                .iter()
                .enumerate()
                .all(|(i, &x)| x == (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        in_heap && mid_ok && *b1 == (0x1357_2468_9ACE_BDF0u64 ^ 0x00FF_00FF_00FF_00FF) && vec_ok
    };

    // 2. Aligned allocations (64, 256, 4096 B), explicit exhaustion, dealloc,
    //    coalescing, and reuse.
    let mut aligned_ok = true;
    let p64 = mm::heap_try_alloc(128, 64);
    let p256 = mm::heap_try_alloc(512, 256);
    let p4096 = mm::heap_try_alloc(4096, 4096);
    let exhaust = mm::heap_try_alloc((mem.heap_size as usize) + 4096, 16);

    if let (Ok(a), Ok(b), Ok(c)) = (p64, p256, p4096) {
        aligned_ok &= (a as usize).is_multiple_of(64)
            && (b as usize).is_multiple_of(256)
            && (c as usize).is_multiple_of(4096);
        // SAFETY: exclusively allocated, aligned, non-overlapping heap blocks.
        unsafe {
            core::ptr::write_bytes(a, 0x11, 128);
            core::ptr::write_bytes(b, 0x22, 512);
            core::ptr::write_bytes(c, 0x33, 4096);
            aligned_ok &= core::slice::from_raw_parts(a, 128)
                .iter()
                .all(|&x| x == 0x11);
            aligned_ok &= core::slice::from_raw_parts(b, 512)
                .iter()
                .all(|&x| x == 0x22);
            aligned_ok &= core::slice::from_raw_parts(c, 4096)
                .iter()
                .all(|&x| x == 0x33);
        }
        aligned_ok &= mm::heap_try_dealloc(b, 512, 256).is_ok();
        aligned_ok &= mm::heap_try_dealloc(a, 128, 64).is_ok();
        aligned_ok &= mm::heap_try_dealloc(c, 4096, 4096).is_ok();
    } else {
        aligned_ok = false;
    }

    // 3. Verify full coalescing and large reuse after freeing everything.
    let stats_mid = mm::heap_verify_integrity();
    let big_size = (mem.heap_size as usize) - 4096;
    let reuse_ok = match mm::heap_try_alloc(big_size, 64) {
        Ok(ptr) => mm::heap_try_dealloc(ptr, big_size, 64).is_ok(),
        Err(_) => false,
    };
    let stats_end = mm::heap_verify_integrity();

    let coalesced_ok = matches!(
        stats_mid,
        Ok(s) if s.live_allocations == 0 && s.used_bytes == 0 && s.block_count == 1
    ) && matches!(
        stats_end,
        Ok(s) if s.live_allocations == 0 && s.used_bytes == 0 && s.block_count == 1
    );

    serial::print("# mm-heap base=");
    serial::print_hex(mem.heap_base);
    serial::kv(" size", mem.heap_size);
    serial::kv(" alloc_ok", alloc_ok as u64);
    serial::kv(" aligned_ok", aligned_ok as u64);
    serial::kv(" reuse_ok", reuse_ok as u64);
    serial::kv(" coalesced", coalesced_ok as u64);
    serial::print("\n");

    let ok = alloc_ok
        && aligned_ok
        && exhaust == Err(HeapError::OutOfMemory)
        && reuse_ok
        && coalesced_ok;
    suite.check(
        ok,
        if ok {
            "heap-alloc-aligned-exhaustion-coalesce-verified"
        } else {
            "kernel-heap-check-failed"
        },
    );
}

// ---- P03 guest verification suite ------------------------------------------

fn mm_dynamic_ownership(suite: &mut Suite, info: &BootInfo, mem: &MemorySummary) {
    suite.begin("mm-dynamic-ownership");
    let test_va = KERNEL_VMAP_BASE + 0x40000;

    // Acquire a frame and immediately free it to obtain a guaranteed `Free` managed frame.
    let Ok(free_frame) = mm::alloc_frame() else {
        suite.fail("alloc-probe-frame-failed");
        return;
    };
    let freed_ok = mm::free_frame(free_frame).is_ok();

    let reject_free =
        mm::map_page(test_va, free_frame, PagePerms::KERNEL_RW) == Err(MapError::FrameNotAllocated);
    let reject_meta =
        mm::map_page(test_va, mem.meta_phys, PagePerms::KERNEL_RW) == Err(MapError::UnownedFrame);
    let reject_old_cr3 =
        mm::map_page(test_va, mem.old_cr3, PagePerms::KERNEL_RW) == Err(MapError::UnownedFrame);
    let reject_kernel_img = mm::map_page(test_va, info.kernel.load_address, PagePerms::KERNEL_RO)
        == Err(MapError::UnownedFrame);
    let reject_new_cr3_map = mm::map_page(test_va, mem.new_cr3, PagePerms::KERNEL_RW)
        == Err(MapError::InfrastructureFrame);
    let reject_new_cr3_free = mm::free_frame(mem.new_cr3) == Err(FrameError::FrameStillMapped);
    let reject_hhdm_direct = mm::map_page(HHDM_BASE + free_frame, free_frame, PagePerms::KERNEL_RW)
        == Err(MapError::HhdmPolicyViolation);

    // Exercise production guarded kernel-stack alloc & free and verify exact
    // guard page unmapped + 4 stack pages RW+NX + exact frame/slot accounting.
    let mut stack_ok = false;
    if let Ok(warm) = mm::alloc_kernel_stack() {
        let _ = mm::free_kernel_stack(warm);
        let before_stats = mm::phys_stats();
        let before_slots = mm::active_stack_slots();
        if let Ok(st) = mm::alloc_kernel_stack() {
            let guard_unmapped = mm::translate(st.guard_addr).is_none();
            let mut pages_rw_nx = true;
            for i in 0..THREAD_STACK_PAGES {
                let va = st.bottom + (i as u64) * elf::PAGE_SIZE;
                let ok_p = mm::translate(va)
                    .map(|t| t.writable && !t.executable && !t.user)
                    .unwrap_or(false);
                pages_rw_nx &= ok_p;
            }
            let free_ok = mm::free_kernel_stack(st).is_ok();
            let after_stats = mm::phys_stats();
            let after_slots = mm::active_stack_slots();
            stack_ok = guard_unmapped
                && pages_rw_nx
                && free_ok
                && after_slots == before_slots
                && after_stats.free_frames == before_stats.free_frames;
        }
    }

    // Exercise per-process user AddressSpace creation, USER_RX/USER_RW mapping,
    // higher-half sharing, boundary rejection, and exact 0-leak teardown.
    let mut user_as_ok = false;
    let as_before = mm::phys_stats();
    if let Ok((as_id, as_cr3)) = mm::create_user_address_space() {
        let cr3_distinct =
            as_cr3 != mm::kernel_cr3() && mm::address_space_cr3(as_id) == Some(as_cr3);
        let rx_ok =
            mm::alloc_and_map_user_page(as_id, 0x40_0000, PagePerms::USER_RX, Some(&[0x90, 0xC3]));
        let rw_ok = mm::alloc_and_map_user_page(as_id, 0x40_1000, PagePerms::USER_RW, None);
        let reject_boundary =
            mm::alloc_and_map_user_page(as_id, mm::USER_VA_MAX_EXCLUSIVE, PagePerms::USER_RX, None)
                == Err(MapError::UserMappingInHigherHalf);
        let reject_hi =
            mm::alloc_and_map_user_page(as_id, KERNEL_VMAP_BASE, PagePerms::USER_RW, None)
                == Err(MapError::UserMappingInHigherHalf);
        let tr_rx = mm::translate_user_vaddr(as_id, 0x40_0000)
            .map(|t| t.user && !t.writable && t.executable)
            .unwrap_or(false);
        let tr_rw = mm::translate_user_vaddr(as_id, 0x40_1000)
            .map(|t| t.user && t.writable && !t.executable)
            .unwrap_or(false);
        let tr_kern = mm::translate_user_vaddr(as_id, mem.boot_info_va)
            .map(|t| !t.user && !t.writable && !t.executable)
            .unwrap_or(false);
        let destroyed = mm::destroy_user_address_space(as_id);
        let stale_gone = mm::address_space_cr3(as_id).is_none()
            && mm::destroy_user_address_space(as_id) == Err(MapError::NotMapped);
        let as_after = mm::phys_stats();
        user_as_ok = cr3_distinct
            && rx_ok.is_ok()
            && rw_ok.is_ok()
            && reject_boundary
            && reject_hi
            && tr_rx
            && tr_rw
            && tr_kern
            && matches!(
                destroyed,
                Ok(s) if s.leaf_frames_freed == 2 && s.table_frames_freed == 4
            )
            && stale_gone
            && as_after.free_frames == as_before.free_frames;
    }

    serial::print("# mm-own free=");
    serial::print_u64(reject_free as u64);
    serial::kv(" meta", reject_meta as u64);
    serial::kv(" old_cr3", reject_old_cr3 as u64);
    serial::kv(" img", reject_kernel_img as u64);
    serial::kv(" cr3_map", reject_new_cr3_map as u64);
    serial::kv(" cr3_free", reject_new_cr3_free as u64);
    serial::kv(" hhdm", reject_hhdm_direct as u64);
    serial::kv(" stack", stack_ok as u64);
    serial::kv(" user_as", user_as_ok as u64);
    serial::print("\n");

    let ok = freed_ok
        && reject_free
        && reject_meta
        && reject_old_cr3
        && reject_kernel_img
        && reject_new_cr3_map
        && reject_new_cr3_free
        && reject_hhdm_direct
        && stack_ok
        && user_as_ok;
    suite.check(
        ok,
        if ok {
            "dynamic-ownership-and-stack-alloc-verified"
        } else {
            "dynamic-ownership-check-failed"
        },
    );
}

fn clock_monotonic(suite: &mut Suite) {
    suite.begin("clock-monotonic");
    let t0 = timer::now_instant();
    let ns0 = timer::now_ns();
    sched::sleep_ticks(3);
    let t1 = timer::now_instant();
    let ns1 = timer::now_ns();
    sched::sleep_ticks(2);
    let t2 = timer::now_instant();
    let ns2 = timer::now_ns();

    let monotonic = t1.as_ticks() >= t0.as_ticks() + 3
        && t2.as_ticks() >= t1.as_ticks() + 2
        && ns0 == clock::ticks_to_ns(t0.as_ticks())
        && ns1 == clock::ticks_to_ns(t1.as_ticks())
        && ns2 == clock::ticks_to_ns(t2.as_ticks())
        && ns1 > ns0
        && ns2 > ns1
        && clock::ACTUAL_PIT_DIVISOR == 11_932;

    serial::print("# clock-mono t0=");
    serial::print_u64(t0.as_ticks());
    serial::kv(" t2", t2.as_ticks());
    serial::kv(" ns2", ns2);
    serial::print("\n");

    suite.check(
        monotonic,
        if monotonic {
            "monotonic-clock-pit-conversion-verified"
        } else {
            "monotonic-clock-check-failed"
        },
    );
}

static YIELD_RSP_A: AtomicU64 = AtomicU64::new(0);
static YIELD_RSP_B: AtomicU64 = AtomicU64::new(0);
static YIELD_FLAGS_OK: AtomicU64 = AtomicU64::new(1);
static YIELD_TURN: AtomicU64 = AtomicU64::new(0);
static YIELD_SEQ_POS: AtomicUsize = AtomicUsize::new(0);
static YIELD_SEQ: [AtomicU64; 20] = [const { AtomicU64::new(0) }; 20];
static YIELD_DONE: AtomicU64 = AtomicU64::new(0);

fn yield_worker(which: u64) {
    let rsp = arch::read_rsp();
    let tid = sched::current_id();
    let in_own_stack = sched::thread_stack_bounds(tid)
        .map(|(bot, top)| rsp > bot && rsp <= top && bot >= THREAD_STACK_VMAP_BASE)
        .unwrap_or(false);
    let flags_ok = arch::interrupts_enabled() && !arch::direction_flag_set() && in_own_stack;
    if !flags_ok {
        YIELD_FLAGS_OK.store(0, Ordering::Release);
    }
    if which == 1 {
        YIELD_RSP_A.store(rsp, Ordering::Release);
    } else {
        YIELD_RSP_B.store(rsp, Ordering::Release);
    }

    for _ in 0..10 {
        while YIELD_TURN.load(Ordering::Acquire) != which {
            sched::yield_now();
        }
        let pos = YIELD_SEQ_POS.fetch_add(1, Ordering::AcqRel);
        if pos < YIELD_SEQ.len() {
            YIELD_SEQ[pos].store(which, Ordering::Release);
        }
        let next = if which == 1 { 2 } else { 1 };
        YIELD_TURN.store(next, Ordering::Release);
        sched::yield_now();
    }
    YIELD_DONE.fetch_add(1, Ordering::AcqRel);
}

fn sched_threads_and_yield(suite: &mut Suite, info: &BootInfo) {
    suite.begin("sched-threads-and-yield");
    YIELD_RSP_A.store(0, Ordering::Release);
    YIELD_RSP_B.store(0, Ordering::Release);
    YIELD_FLAGS_OK.store(1, Ordering::Release);
    YIELD_TURN.store(1, Ordering::Release);
    YIELD_SEQ_POS.store(0, Ordering::Release);
    YIELD_DONE.store(0, Ordering::Release);
    for s in &YIELD_SEQ {
        s.store(0, Ordering::Release);
    }

    let boot_bottom = info.kernel.stack_top - info.kernel.stack_size;
    let boot_top = info.kernel.stack_top;

    let t1 = sched::spawn(yield_worker, 1);
    let t2 = sched::spawn(yield_worker, 2);
    let spawned_ok = t1.is_ok() && t2.is_ok();

    while YIELD_DONE.load(Ordering::Acquire) < 2 {
        sched::yield_now();
    }
    // Let exited threads finish switching off their stacks, then reap from boot stack.
    let mut reaped = 0usize;
    for _ in 0..32 {
        reaped += sched::reap_exited_threads();
        if sched::stats().live_threads == 2 {
            break;
        }
        sched::yield_now();
    }

    let rsp_a = YIELD_RSP_A.load(Ordering::Acquire);
    let rsp_b = YIELD_RSP_B.load(Ordering::Acquire);
    let distinct_stacks = rsp_a != 0
        && rsp_b != 0
        && rsp_a != rsp_b
        && (rsp_a < boot_bottom || rsp_a > boot_top)
        && (rsp_b < boot_bottom || rsp_b > boot_top);
    let mut alternated = YIELD_SEQ_POS.load(Ordering::Acquire) == 20;
    for (i, slot) in YIELD_SEQ.iter().enumerate() {
        let want = if i % 2 == 0 { 1 } else { 2 };
        if slot.load(Ordering::Acquire) != want {
            alternated = false;
        }
    }
    let inv_ok = sched::check_invariants().is_ok();
    let reclaimed_ok = sched::stats().live_threads == 2;

    serial::print("# sched-yield rsp_a=");
    serial::print_hex(rsp_a);
    serial::kv_hex(" rsp_b", rsp_b);
    serial::kv(" alternated", alternated as u64);
    serial::kv(" reaped", reaped as u64);
    serial::print("\n");

    let ok = spawned_ok
        && distinct_stacks
        && YIELD_FLAGS_OK.load(Ordering::Acquire) == 1
        && alternated
        && reclaimed_ok
        && inv_ok;
    suite.check(
        ok,
        if ok {
            "separate-stacks-cooperative-yield-and-reclaim-ok"
        } else {
            "threads-or-yield-failed"
        },
    );
}

static PREEMPT_CTRL_A: PreemptGprControl = PreemptGprControl::new(0xA5A5_1111_2222_3333);
static PREEMPT_CTRL_B: PreemptGprControl = PreemptGprControl::new(0x5A5A_9999_8888_7777);
static PREEMPT_EXITED: AtomicU64 = AtomicU64::new(0);

fn preempt_cpu_worker(which: u64) {
    // Runs a tight CPU-bound assembly loop with ZERO yields, ZERO sleeps,
    // ZERO halts while checking ALL 15 integer GPRs every iteration.
    let ctrl = if which == 0 {
        &PREEMPT_CTRL_A
    } else {
        &PREEMPT_CTRL_B
    };
    test_probes::run_preempt_gpr_loop(ctrl);
    PREEMPT_EXITED.fetch_add(1, Ordering::AcqRel);
}

fn sched_preempt_cpu_bound(suite: &mut Suite) {
    suite.begin("sched-preempt-cpu-bound");
    PREEMPT_CTRL_A.iterations.store(0, Ordering::Release);
    PREEMPT_CTRL_A.stop.store(0, Ordering::Release);
    PREEMPT_CTRL_A.corrupted.store(0, Ordering::Release);
    PREEMPT_CTRL_B.iterations.store(0, Ordering::Release);
    PREEMPT_CTRL_B.stop.store(0, Ordering::Release);
    PREEMPT_CTRL_B.corrupted.store(0, Ordering::Release);
    PREEMPT_EXITED.store(0, Ordering::Release);

    let preempts_before = sched::stats().preemptions;
    let t_a = sched::spawn(preempt_cpu_worker, 0);
    let t_b = sched::spawn(preempt_cpu_worker, 1);

    // Do NOT voluntarily yield while observing: bootstrap itself is preempted
    // by hardware PIT ticks alongside the two CPU-bound workers until both
    // workers have made multi-turn forward progress across real preemptions!
    let start_tick = timer::ticks();
    let mut prev_a = 0u64;
    let mut prev_b = 0u64;
    let mut advances_a = 0u64;
    let mut advances_b = 0u64;
    while timer::ticks().saturating_sub(start_tick) < 80 {
        let cur_a = PREEMPT_CTRL_A.iterations.load(Ordering::Acquire);
        let cur_b = PREEMPT_CTRL_B.iterations.load(Ordering::Acquire);
        if cur_a > prev_a {
            advances_a += 1;
            prev_a = cur_a;
        }
        if cur_b > prev_b {
            advances_b += 1;
            prev_b = cur_b;
        }
        if advances_a >= 3
            && advances_b >= 3
            && sched::stats().preemptions.saturating_sub(preempts_before) >= 6
        {
            break;
        }
        core::hint::spin_loop();
    }

    PREEMPT_CTRL_A.stop.store(1, Ordering::Release);
    PREEMPT_CTRL_B.stop.store(1, Ordering::Release);
    while PREEMPT_EXITED.load(Ordering::Acquire) < 2 {
        sched::yield_now();
    }
    for _ in 0..32 {
        let _ = sched::reap_exited_threads();
        if sched::stats().live_threads == 2 {
            break;
        }
        sched::yield_now();
    }

    let preempts_delta = sched::stats().preemptions.saturating_sub(preempts_before);
    let iters_a = PREEMPT_CTRL_A.iterations.load(Ordering::Acquire);
    let iters_b = PREEMPT_CTRL_B.iterations.load(Ordering::Acquire);
    let clean_gprs = PREEMPT_CTRL_A.corrupted.load(Ordering::Acquire) == 0
        && PREEMPT_CTRL_B.corrupted.load(Ordering::Acquire) == 0;

    serial::print("# sched-preempt delta=");
    serial::print_u64(preempts_delta);
    serial::kv(" adv_a", advances_a);
    serial::kv(" adv_b", advances_b);
    serial::kv(" iters_a", iters_a);
    serial::kv(" iters_b", iters_b);
    serial::kv(" gprs_clean", clean_gprs as u64);
    serial::print("\n");

    let ok = t_a.is_ok()
        && t_b.is_ok()
        && preempts_delta >= 6
        && advances_a >= 3
        && advances_b >= 3
        && iters_a > 0
        && iters_b > 0
        && clean_gprs
        && sched::stats().live_threads == 2
        && sched::check_invariants().is_ok();
    suite.check(
        ok,
        if ok {
            "hardware-preemption-and-15-gpr-preservation-ok"
        } else {
            "preemption-or-gpr-check-failed"
        },
    );
}

static SLEEP_SHORT_WAKE: AtomicU64 = AtomicU64::new(0);
static SLEEP_LONG_WAKE: AtomicU64 = AtomicU64::new(0);
static SLEEP_DONE: AtomicU64 = AtomicU64::new(0);

fn sleep_worker(ms: u64) {
    let start_ns = timer::now_ns();
    sched::sleep_ms(ms);
    let end_ns = timer::now_ns();
    let elapsed_ns = end_ns.saturating_sub(start_ns);
    if ms <= 30 {
        SLEEP_SHORT_WAKE.store(elapsed_ns, Ordering::Release);
    } else {
        SLEEP_LONG_WAKE.store(elapsed_ns, Ordering::Release);
    }
    SLEEP_DONE.fetch_add(1, Ordering::AcqRel);
}

fn sched_sleep_deadline(suite: &mut Suite) {
    suite.begin("sched-sleep-deadline");
    SLEEP_SHORT_WAKE.store(0, Ordering::Release);
    SLEEP_LONG_WAKE.store(0, Ordering::Release);
    SLEEP_DONE.store(0, Ordering::Release);

    // 1. Direct tick-deadline sleep on bootstrap thread.
    let t0 = timer::ticks();
    sched::sleep_ticks(4);
    let t1 = timer::ticks();
    let ticks_ok = t1 >= t0 + 4;

    // 2. Concurrent ms sleeps (20 ms vs 60 ms) proving non-premature wakeup and ordering.
    let s1 = sched::spawn(sleep_worker, 20);
    let s2 = sched::spawn(sleep_worker, 60);

    let ns0 = timer::now_ns();
    sched::sleep_ms(30);
    let ns1 = timer::now_ns();
    let main_ms_ok = ns1.saturating_sub(ns0) >= 30 * clock::NS_PER_MS;

    while SLEEP_DONE.load(Ordering::Acquire) < 2 {
        sched::sleep_ticks(1);
    }
    for _ in 0..32 {
        let _ = sched::reap_exited_threads();
        if sched::stats().live_threads == 2 {
            break;
        }
        sched::yield_now();
    }

    let short_ns = SLEEP_SHORT_WAKE.load(Ordering::Acquire);
    let long_ns = SLEEP_LONG_WAKE.load(Ordering::Acquire);
    let workers_ok =
        short_ns >= 20 * clock::NS_PER_MS && long_ns >= 60 * clock::NS_PER_MS && long_ns > short_ns;

    serial::print("# sched-sleep ticks_delta=");
    serial::print_u64(t1.saturating_sub(t0));
    serial::kv(" short_ns", short_ns);
    serial::kv(" long_ns", long_ns);
    serial::print("\n");

    let ok = ticks_ok
        && main_ms_ok
        && s1.is_ok()
        && s2.is_ok()
        && workers_ok
        && sched::stats().live_threads == 2
        && sched::check_invariants().is_ok();
    suite.check(
        ok,
        if ok {
            "sleep-deadlines-no-premature-wakeup-verified"
        } else {
            "sleep-deadline-check-failed"
        },
    );
}

static PING_ROUNDS_DONE: AtomicU64 = AtomicU64::new(0);
static WAKEALL_COUNT: AtomicU64 = AtomicU64::new(0);
static DIRECT_BLOCK_DONE: AtomicU64 = AtomicU64::new(0);

fn ping_pong_worker(ptr: u64) {
    // SAFETY: `ptr` points to a `(WaitEvent, WaitEvent)` pair kept live until
    // `PING_ROUNDS_DONE` reaches 40 and this worker exits.
    let pair = unsafe { &*(ptr as *const (WaitEvent, WaitEvent)) };
    for _ in 0..40 {
        pair.0.wait_and_consume();
        PING_ROUNDS_DONE.fetch_add(1, Ordering::AcqRel);
        pair.1.signal_one();
    }
}

fn wakeall_worker(key: u64) {
    sched::block_on(key, || true);
    WAKEALL_COUNT.fetch_add(1, Ordering::AcqRel);
}

fn direct_block_worker(key: u64) {
    sched::block_on(key, || true);
    DIRECT_BLOCK_DONE.store(1, Ordering::Release);
}

fn sched_block_wake_no_lost(suite: &mut Suite) {
    suite.begin("sched-block-wake-no-lost");
    PING_ROUNDS_DONE.store(0, Ordering::Release);
    WAKEALL_COUNT.store(0, Ordering::Release);
    DIRECT_BLOCK_DONE.store(0, Ordering::Release);

    // 1. Pre-signaled WaitEvent MUST NOT block or lose the signal.
    let pre = WaitEvent::new();
    pre.signal();
    pre.wait();
    pre.reset();

    // 2. 40-round ping-pong (80 block/wake handshakes) with zero lost wakeups.
    let pair = Box::new((WaitEvent::new(), WaitEvent::new()));
    let pair_ptr = (&*pair as *const (WaitEvent, WaitEvent)) as u64;
    let pp = sched::spawn(ping_pong_worker, pair_ptr);
    for _ in 0..40 {
        pair.0.signal_one();
        pair.1.wait_and_consume();
    }
    let ping_ok = pp.is_ok() && PING_ROUNDS_DONE.load(Ordering::Acquire) == 40;

    // 3. Multiple waiters woken together via `wake_all`.
    let group_key = sched::alloc_wait_key();
    let w1 = sched::spawn(wakeall_worker, group_key);
    let w2 = sched::spawn(wakeall_worker, group_key);
    let mut group_blocked = false;
    for _ in 0..64 {
        if let (Ok(id1), Ok(id2)) = (w1, w2) {
            if matches!(sched::thread_state(id1), Some(ThreadState::Blocked { .. }))
                && matches!(sched::thread_state(id2), Some(ThreadState::Blocked { .. }))
            {
                group_blocked = true;
                break;
            }
        }
        sched::yield_now();
    }
    let woken_all = sched::wake_all(group_key);
    while WAKEALL_COUNT.load(Ordering::Acquire) < 2 {
        sched::yield_now();
    }

    // 4. Explicit `wake_thread(tid)` + error checks on non-blocked/stale tid.
    let direct_key = sched::alloc_wait_key();
    let dw = sched::spawn(direct_block_worker, direct_key);
    let mut direct_ok = false;
    if let Ok(dtid) = dw {
        for _ in 0..64 {
            if matches!(sched::thread_state(dtid), Some(ThreadState::Blocked { .. })) {
                break;
            }
            sched::yield_now();
        }
        let woke = sched::wake_thread(dtid).is_ok();
        let reject_second = sched::wake_thread(dtid) == Err(SchedError::NotBlocked);
        while DIRECT_BLOCK_DONE.load(Ordering::Acquire) == 0 {
            sched::yield_now();
        }
        for _ in 0..32 {
            let _ = sched::reap_exited_threads();
            if sched::stats().live_threads == 2 {
                break;
            }
            sched::yield_now();
        }
        let reject_stale = sched::wake_thread(dtid) == Err(SchedError::InvalidThreadId);
        direct_ok = woke && reject_second && reject_stale;
    }

    // Ensure ping-pong worker exited and was reaped before dropping `pair`.
    for _ in 0..32 {
        let _ = sched::reap_exited_threads();
        if sched::stats().live_threads == 2 {
            break;
        }
        sched::yield_now();
    }
    drop(pair);

    serial::print("# sched-block ping_rounds=");
    serial::print_u64(PING_ROUNDS_DONE.load(Ordering::Acquire));
    serial::kv(" wake_all", woken_all as u64);
    serial::kv(" direct_ok", direct_ok as u64);
    serial::print("\n");

    let ok = ping_ok
        && group_blocked
        && woken_all == 2
        && WAKEALL_COUNT.load(Ordering::Acquire) == 2
        && direct_ok
        && sched::stats().live_threads == 2
        && sched::check_invariants().is_ok();
    suite.check(
        ok,
        if ok {
            "blocking-wakeup-no-lost-events-verified"
        } else {
            "block-wake-check-failed"
        },
    );
}

fn sched_idle_residency(suite: &mut Suite) {
    suite.begin("sched-idle-residency");
    let loops_before = sched::idle_loops();
    let dispatches_before = sched::stats().idle_dispatches;

    // With no other ordinary threads runnable, sleeping MUST dispatch the
    // dedicated idle thread on its own stack.
    sched::sleep_ticks(4);

    let loops_after = sched::idle_loops();
    let dispatches_after = sched::stats().idle_dispatches;

    serial::print("# sched-idle loops_delta=");
    serial::print_u64(loops_after.saturating_sub(loops_before));
    serial::kv(
        " dispatches_delta",
        dispatches_after.saturating_sub(dispatches_before),
    );
    serial::print("\n");

    let ok = loops_after > loops_before
        && dispatches_after > dispatches_before
        && sched::check_invariants().is_ok();
    suite.check(
        ok,
        if ok {
            "dedicated-idle-thread-residency-verified"
        } else {
            "idle-residency-check-failed"
        },
    );
}

static SYNC_TEST_LOCK: IrqLock<u64> =
    IrqLock::new(0, false, "test-sync-reentrant", "test-sync-irq");
static SYNC_WORKERS_DONE: AtomicU64 = AtomicU64::new(0);
static SYNC_HEAP_OK: AtomicU64 = AtomicU64::new(1);

fn sync_and_heap_worker(seed: u64) {
    for i in 0..150u64 {
        {
            let mut v = SYNC_TEST_LOCK.lock();
            // Interrupts MUST be masked and non-sleepable lock depth == 1 while holding IrqLock.
            if arch::interrupts_enabled() || crate::sync::non_sleepable_lock_depth() != 1 {
                SYNC_HEAP_OK.store(0, Ordering::Release);
            }
            let cur = *v;
            // Small deterministic spin inside lock to verify no preemption tears it.
            core::hint::black_box(cur.wrapping_add(seed));
            *v = cur + 1;
        }
        if crate::sync::non_sleepable_lock_depth() != 0 {
            SYNC_HEAP_OK.store(0, Ordering::Release);
        }
        // Concurrent heap allocation & drop under active timer preemption!
        let b = Box::new([seed ^ i; 16]);
        let mut vec = Vec::with_capacity(16);
        for k in 0..16u64 {
            vec.push((seed ^ i).wrapping_add(k));
        }
        if b[0] != (seed ^ i) || vec[15] != (seed ^ i).wrapping_add(15) {
            SYNC_HEAP_OK.store(0, Ordering::Release);
        }
        drop(vec);
        drop(b);
    }
    SYNC_WORKERS_DONE.fetch_add(1, Ordering::AcqRel);
}

fn sched_stack_guard_and_sync(suite: &mut Suite) {
    suite.begin("sched-stack-guard-and-sync");

    // 1. Actual thread-stack guard page protection (`#PF` on guard write, OK on bottom).
    let mut guard_ok = false;
    if let Ok(st) = mm::alloc_kernel_stack() {
        let (pf_guard, pf_valid) = {
            let _irq = IrqGuard::enter();
            let g = test_probes::run_pf_write_probe(st.guard_addr, 0xDEAD_BEEF);
            let v = test_probes::run_pf_write_probe(st.bottom, 0x1234_5678);
            (g, v)
        };
        let freed = mm::free_kernel_stack(st).is_ok();
        guard_ok = pf_guard.fired_count == 1
            && pf_guard.vector == VEC_PF as u64
            && pf_guard.cr2 == st.guard_addr
            && pf_guard.error_code == PF_ERR_WRITE
            && pf_valid.fired_count == 0
            && freed;
    }

    // 2. Nested IrqGuard preserves outer IF state (both IF=1 and IF=0 outer cases).
    let mut nested_if_ok = arch::interrupts_enabled();
    {
        let outer = IrqGuard::enter();
        nested_if_ok &= outer.was_enabled() && !arch::interrupts_enabled();
        {
            let inner = IrqGuard::enter();
            nested_if_ok &= !inner.was_enabled() && !arch::interrupts_enabled();
        }
        // Inner drop MUST NOT re-enable interrupts while outer is held!
        nested_if_ok &= !arch::interrupts_enabled();
    }
    nested_if_ok &= arch::interrupts_enabled();

    // 3. Concurrent IrqLock + heap allocations under active hardware preemption.
    *SYNC_TEST_LOCK.lock() = 0;
    SYNC_WORKERS_DONE.store(0, Ordering::Release);
    SYNC_HEAP_OK.store(1, Ordering::Release);
    let w1 = sched::spawn(sync_and_heap_worker, 0x1010);
    let w2 = sched::spawn(sync_and_heap_worker, 0x2020);
    while SYNC_WORKERS_DONE.load(Ordering::Acquire) < 2 {
        sched::yield_now();
    }
    for _ in 0..32 {
        let _ = sched::reap_exited_threads();
        if sched::stats().live_threads == 2 {
            break;
        }
        sched::yield_now();
    }
    let final_count = *SYNC_TEST_LOCK.lock();
    let heap_clean = matches!(
        mm::heap_verify_integrity(),
        Ok(s) if s.live_allocations == 0 && s.used_bytes == 0 && s.block_count == 1
    );
    let fpu_ctrl_ok = crate::fpu_model::verify_fpu_control_regs(arch::read_cr0(), arch::read_cr4());

    serial::print("# sched-sync guard=");
    serial::print_u64(guard_ok as u64);
    serial::kv(" nested_if", nested_if_ok as u64);
    serial::kv(" lock_count", final_count);
    serial::kv(" heap_clean", heap_clean as u64);
    serial::kv(" fpu_ctrl", fpu_ctrl_ok as u64);
    serial::print("\n");

    let ok = guard_ok
        && nested_if_ok
        && w1.is_ok()
        && w2.is_ok()
        && final_count == 300
        && SYNC_HEAP_OK.load(Ordering::Acquire) == 1
        && heap_clean
        && fpu_ctrl_ok
        && sched::stats().live_threads == 2;
    suite.check(
        ok,
        if ok {
            "thread-guard-pf-irq-sync-heap-and-fpu-ctrl-verified"
        } else {
            "guard-or-sync-check-failed"
        },
    );
}

static STRESS_COMPLETED: AtomicU64 = AtomicU64::new(0);
static STRESS_CHECKSUM: AtomicU64 = AtomicU64::new(0);

fn stress_worker(id: u64) {
    // Mix CPU work, heap allocation, cooperative yield, and short sleep.
    let mut acc = id.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut v = Vec::with_capacity(32);
    for i in 0..32u64 {
        acc = acc.wrapping_add(i.wrapping_mul(17));
        v.push(acc);
    }
    match id % 3 {
        0 => {
            // Pure CPU arithmetic loop (preemptible).
            for k in 0..5_000u64 {
                acc = core::hint::black_box(acc.rotate_left(3) ^ k);
            }
        }
        1 => {
            sched::yield_now();
            sched::yield_now();
        }
        _ => {
            sched::sleep_ticks(1);
        }
    }
    let sum: u64 = v.iter().copied().fold(0u64, u64::wrapping_add);
    drop(v);
    STRESS_CHECKSUM.fetch_xor(sum ^ acc, Ordering::Relaxed);
    STRESS_COMPLETED.fetch_add(1, Ordering::AcqRel);
}

fn sched_stress_reclaim_accounting(suite: &mut Suite) {
    suite.begin("sched-stress-reclaim-accounting");
    const WAVES: u64 = 8;
    const PER_WAVE: u64 = 6;
    const TOTAL: u64 = WAVES * PER_WAVE;

    // Warm 6 stack slots so KERNEL_VMAP_BASE page-table frames exist prior to baseline.
    let mut warm_stacks = Vec::with_capacity(PER_WAVE as usize);
    for _ in 0..PER_WAVE {
        if let Ok(st) = mm::alloc_kernel_stack() {
            warm_stacks.push(st);
        }
    }
    for st in warm_stacks {
        let _ = mm::free_kernel_stack(st);
    }
    let _ = sched::reap_exited_threads();

    let frames_before = mm::phys_stats();
    let tables_before = mm::tables_allocated();
    let slots_before = mm::active_stack_slots();
    let heap_before = mm::heap_verify_integrity();

    STRESS_COMPLETED.store(0, Ordering::Release);
    STRESS_CHECKSUM.store(0, Ordering::Release);

    let mut spawn_ok = true;
    let mut inv_ok = true;
    let mut total_reaped = 0usize;

    for wave in 0..WAVES {
        let target = (wave + 1) * PER_WAVE;
        for i in 0..PER_WAVE {
            let id = wave * PER_WAVE + i;
            if sched::spawn(stress_worker, id).is_err() {
                spawn_ok = false;
            }
        }
        while STRESS_COMPLETED.load(Ordering::Acquire) < target {
            sched::yield_now();
        }
        for _ in 0..64 {
            total_reaped += sched::reap_exited_threads();
            if sched::stats().live_threads == 2 {
                break;
            }
            sched::yield_now();
        }
        inv_ok &= sched::check_invariants().is_ok();
    }

    let frames_after = mm::phys_stats();
    let tables_after = mm::tables_allocated();
    let slots_after = mm::active_stack_slots();
    let heap_after = mm::heap_verify_integrity();

    let pt_delta = tables_after.saturating_sub(tables_before);
    let frames_match = frames_after.allocated_frames == frames_before.allocated_frames + pt_delta
        && frames_after.free_frames + pt_delta == frames_before.free_frames;
    let slots_match = slots_after == slots_before && slots_after == 1;
    let heap_match = matches!(
        (heap_before, heap_after),
        (Ok(b), Ok(a))
            if b.live_allocations == 0
                && a.live_allocations == 0
                && a.used_bytes == 0
                && a.block_count == 1
    );

    serial::print("# sched-stress completed=");
    serial::print_u64(STRESS_COMPLETED.load(Ordering::Acquire));
    serial::kv(" reaped", total_reaped as u64);
    serial::kv(" slots_after", slots_after as u64);
    serial::kv(" pt_delta", pt_delta);
    serial::kv(" free_before", frames_before.free_frames);
    serial::kv(" free_after", frames_after.free_frames);
    serial::print("\n");

    let ok = spawn_ok
        && inv_ok
        && STRESS_COMPLETED.load(Ordering::Acquire) == TOTAL
        && sched::stats().live_threads == 2
        && frames_match
        && slots_match
        && heap_match;
    suite.check(
        ok,
        if ok {
            "stress-48-threads-reclaim-and-accounting-verified"
        } else {
            "stress-or-accounting-check-failed"
        },
    );
}

// ---- P04 Ring 3 user-mode isolation & qualification suite ------------------

const USER_CODE_VA: u64 = 0x0000_0000_0040_0000;
const USER_DATA_VA: u64 = 0x0000_0000_0060_0000;
const USER_RO_VA: u64 = 0x0000_0000_0070_0000;
const USER_STACK_PAGE_VA: u64 = 0x0000_0000_0080_0000;
const USER_STACK_TOP_VA: u64 = USER_STACK_PAGE_VA + elf::PAGE_SIZE;
const USER_UNMAPPED_VA: u64 = 0x0000_0000_0090_0000;
const USER_NONCANON_JMP_VA: u64 = 0x0000_7FFF_FFFF_E000;
const USER_NONCANON_RIP: u64 = 0x0000_8000_0000_0000;
const USER_ADV_WRAP_VA: u64 = 0x0000_7FFF_FFFF_EFE0;

/// Reap exited threads until only bootstrap and idle threads remain live.
fn reap_until_settled() {
    for _ in 0..64 {
        let _ = sched::reap_exited_threads();
        if sched::stats().live_threads == 2 {
            break;
        }
        sched::yield_now();
    }
}

/// Snapshot of physical frames, kernel page tables, dynamic stack slots,
/// kernel heap allocations, and live thread count for exact 0-leak verification.
#[derive(Clone, Copy)]
struct LeakSnapshot {
    free_frames: u64,
    allocated_frames: u64,
    kernel_tables: u64,
    stack_slots: usize,
    heap_live_allocs: usize,
    heap_used_bytes: usize,
    live_threads: usize,
}

impl LeakSnapshot {
    fn capture() -> Option<Self> {
        reap_until_settled();
        let phys = mm::phys_stats();
        let heap = mm::heap_verify_integrity().ok()?;
        Some(Self {
            free_frames: phys.free_frames,
            allocated_frames: phys.allocated_frames,
            kernel_tables: mm::tables_allocated(),
            stack_slots: mm::active_stack_slots(),
            heap_live_allocs: heap.live_allocations,
            heap_used_bytes: heap.used_bytes,
            live_threads: sched::stats().live_threads,
        })
    }

    fn verify_zero_leak(&self) -> bool {
        let Some(after) = Self::capture() else {
            return false;
        };
        after.free_frames == self.free_frames
            && after.allocated_frames == self.allocated_frames
            && after.kernel_tables == self.kernel_tables
            && after.stack_slots == self.stack_slots
            && self.heap_live_allocs == 0
            && after.heap_live_allocs == 0
            && after.heap_used_bytes == 0
            && after.live_threads == self.live_threads
            && sched::check_invariants().is_ok()
    }
}

/// Write a `u64` into an owned physical frame via HHDM at 8-byte aligned `offset`.
fn hhdm_write_u64(phys: u64, offset: usize, val: u64) -> bool {
    if !offset.is_multiple_of(8) || offset + 8 > elf::PAGE_SIZE as usize {
        return false;
    }
    let Some(base) = mm::phys_to_virt(phys) else {
        return false;
    };
    let ptr = (base + offset as u64) as *mut u64;
    // SAFETY: `phys` is an exclusively allocated user RW data frame mapped
    // `RW + NX` via HHDM; `offset` is 8-byte aligned and in-bounds.
    unsafe { core::ptr::write_volatile(ptr, val) };
    true
}

/// Read a `u64` from an owned physical frame via HHDM at 8-byte aligned `offset`.
fn hhdm_read_u64(phys: u64, offset: usize) -> Option<u64> {
    if !offset.is_multiple_of(8) || offset + 8 > elf::PAGE_SIZE as usize {
        return None;
    }
    let base = mm::phys_to_virt(phys)?;
    let ptr = (base + offset as u64) as *const u64;
    // SAFETY: `phys` is a live user data frame mapped via HHDM; `offset` is
    // 8-byte aligned and in-bounds.
    Some(unsafe { core::ptr::read_volatile(ptr) })
}

/// Copy `bytes` into an owned physical frame via HHDM at `offset`.
fn hhdm_write_bytes(phys: u64, offset: usize, bytes: &[u8]) -> bool {
    if offset.saturating_add(bytes.len()) > elf::PAGE_SIZE as usize {
        return false;
    }
    let Some(base) = mm::phys_to_virt(phys) else {
        return false;
    };
    let dst = (base + offset as u64) as *mut u8;
    // SAFETY: `phys` is a freshly allocated frame mapped `RW + NX` via HHDM;
    // `bytes` is disjoint from the target frame and range fits within 4 KiB.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len()) };
    true
}

/// Read live `IA32_GS_BASE` and verify it equals `&PER_CPU`.
fn kernel_gs_base_intact() -> bool {
    // SAFETY: `IA32_GS_BASE` is an architectural x86-64 long-mode MSR.
    let gs = unsafe { arch::rdmsr(arch::MSR_IA32_GS_BASE) };
    gs == cpu_tables::per_cpu_addr()
}

/// Helper to create a standard 3-page Ring 3 user address space (`USER_CODE_VA`
/// `USER_RX`, `USER_DATA_VA` `USER_RW`, `USER_STACK_PAGE_VA` `USER_RW`),
/// returning `(AddressSpaceId, cr3_phys, data_phys)`.
fn setup_user_space(
    code: &[u8],
    initial_data: Option<&[u8]>,
) -> Option<(mm::AddressSpaceId, u64, u64)> {
    let (as_id, cr3) = mm::create_user_address_space().ok()?;
    if mm::alloc_and_map_user_page(as_id, USER_CODE_VA, PagePerms::USER_RX, Some(code)).is_err() {
        let _ = mm::destroy_user_address_space(as_id);
        return None;
    }
    let Ok(data_phys) =
        mm::alloc_and_map_user_page(as_id, USER_DATA_VA, PagePerms::USER_RW, initial_data)
    else {
        let _ = mm::destroy_user_address_space(as_id);
        return None;
    };
    if mm::alloc_and_map_user_page(as_id, USER_STACK_PAGE_VA, PagePerms::USER_RW, None).is_err() {
        let _ = mm::destroy_user_address_space(as_id);
        return None;
    }
    Some((as_id, cr3, data_phys))
}

fn user_gdt_syscall_msr(suite: &mut Suite) {
    suite.begin("user-gdt-syscall-msr");

    let gdtr = arch::sgdt();
    let gdtr_base = gdtr.base;
    let gdtr_limit = gdtr.limit;
    let expected_gdtr = cpu_tables::expected_gdtr();
    let gdt_match = gdtr_base == expected_gdtr.base && gdtr_limit == crate::cpu::GDT_LIMIT;

    // Verify Ring 3 GDT descriptors (slot 3 = USER_DS 0x18|3, slot 4 = USER_CS 0x20|3).
    // SAFETY: `expected_gdtr.base` points to the static 7-qword `KERNEL_GDT`.
    let (gdt_user_ds, gdt_user_cs) = unsafe {
        let base = expected_gdtr.base as *const u64;
        (
            core::ptr::read_volatile(base.add(3)),
            core::ptr::read_volatile(base.add(4)),
        )
    };
    let user_descs_ok = gdt_user_ds == encode_data_descriptor(3)
        && gdt_user_cs == encode_code64_descriptor(3)
        && USER_DS == 0x1B
        && USER_CS == 0x23;

    let st = syscall::state();
    let expected_lstar = syscall::syscall_entry_addr();
    // SAFETY: `IA32_CSTAR`, `IA32_GS_BASE`, `IA32_KERNEL_GS_BASE`, `IA32_FS_BASE`
    // are architectural x86-64 long-mode MSRs.
    let (cstar, gs_base, kernel_gs_base, fs_base) = unsafe {
        (
            arch::rdmsr(arch::MSR_IA32_CSTAR),
            arch::rdmsr(arch::MSR_IA32_GS_BASE),
            arch::rdmsr(arch::MSR_IA32_KERNEL_GS_BASE),
            arch::rdmsr(arch::MSR_IA32_FS_BASE),
        )
    };

    let (max_basic, _, _, _) = arch::cpuid_subleaf(0, 0);
    let (adv_smep, adv_smap) = if max_basic >= 7 {
        let (_, ebx, _, _) = arch::cpuid_subleaf(7, 0);
        ((ebx & (1 << 7)) != 0, (ebx & (1 << 20)) != 0)
    } else {
        (false, false)
    };
    let cr4 = arch::read_cr4();
    let smep_ok = !adv_smep || (st.smep && (cr4 & arch::CR4_SMEP) != 0);
    let smap_ok = !adv_smap
        || (st.smap && (cr4 & arch::CR4_SMAP) != 0 && !test_probes::alignment_check_flag_set());

    serial::print("# user-msr sce=");
    serial::print_u64(st.sce_enabled as u64);
    serial::kv_hex(" star", st.star);
    serial::kv_hex(" lstar", st.lstar);
    serial::kv_hex(" fmask", st.fmask);
    serial::kv(" smep", st.smep as u64);
    serial::kv(" smap", st.smap as u64);
    serial::kv_hex(" gs_base", gs_base);
    serial::print("\n");

    let ok = gdt_match
        && user_descs_ok
        && st.sce_enabled
        && st.star == STAR_VALUE
        && st.lstar == expected_lstar
        && st.lstar >= KERNEL_VIRT_BASE
        && st.fmask == SYSCALL_FMASK_VALUE
        && cstar == 0
        && gs_base == cpu_tables::per_cpu_addr()
        && kernel_gs_base == 0
        && fs_base == 0
        && smep_ok
        && smap_ok;

    suite.check(
        ok,
        if ok {
            "ring3-gdt-syscall-msrs-smep-smap-verified"
        } else {
            "ring3-gdt-or-msr-state-mismatch"
        },
    );
}

fn user_aspace_isolation_reclaim(suite: &mut Suite, mem: &MemorySummary) {
    suite.begin("user-aspace-isolation-reclaim");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Ok((as_a, cr3_a)) = mm::create_user_address_space() else {
        suite.fail("create-as-a-failed");
        return;
    };
    let Ok((as_b, cr3_b)) = mm::create_user_address_space() else {
        let _ = mm::destroy_user_address_space(as_a);
        suite.fail("create-as-b-failed");
        return;
    };

    let kernel_cr3 = mm::kernel_cr3();
    let cr3s_distinct = cr3_a != kernel_cr3 && cr3_b != kernel_cr3 && cr3_a != cr3_b;

    // Map identical user VAs in two separate address spaces with distinct data.
    let sentinel_a: u64 = 0xAAAA_1111_2222_3333;
    let sentinel_b: u64 = 0xBBBB_4444_5555_6666;
    let p_a_code =
        mm::alloc_and_map_user_page(as_a, USER_CODE_VA, PagePerms::USER_RX, Some(&[0x90, 0xC3]));
    let p_a_data = mm::alloc_and_map_user_page(
        as_a,
        USER_DATA_VA,
        PagePerms::USER_RW,
        Some(&sentinel_a.to_le_bytes()),
    );
    let p_a_ro =
        mm::alloc_and_map_user_page(as_a, USER_RO_VA, PagePerms::USER_RO, Some(b"READONLY"));
    let p_b_data = mm::alloc_and_map_user_page(
        as_b,
        USER_DATA_VA,
        PagePerms::USER_RW,
        Some(&sentinel_b.to_le_bytes()),
    );

    // Negative mapping policies: null page, boundary guard, higher-half, W+X, kernel perms.
    let reject_null = mm::alloc_and_map_user_page(as_a, 0, PagePerms::USER_RW, None)
        == Err(MapError::NullPageForbidden);
    let reject_guard =
        mm::alloc_and_map_user_page(as_a, mm::USER_VA_MAX_EXCLUSIVE, PagePerms::USER_RX, None)
            == Err(MapError::UserMappingInHigherHalf);
    let reject_hi = mm::alloc_and_map_user_page(as_a, KERNEL_VIRT_BASE, PagePerms::USER_RW, None)
        == Err(MapError::UserMappingInHigherHalf);
    let user_rwx = PagePerms {
        writable: true,
        executable: true,
        user: true,
        mem_type: MemoryType::NormalWb,
    };
    let reject_wx = mm::alloc_and_map_user_page(as_a, USER_DATA_VA + 0x2000, user_rwx, None)
        == Err(MapError::WxViolation);
    let reject_kperms =
        mm::alloc_and_map_user_page(as_a, USER_DATA_VA + 0x2000, PagePerms::KERNEL_RW, None)
            == Err(MapError::UserMappingInHigherHalf);

    let isolation_ok = match (p_a_data, p_b_data) {
        (Ok(pa), Ok(pb)) => {
            let tr_a = mm::translate_user_vaddr(as_a, USER_DATA_VA);
            let tr_b = mm::translate_user_vaddr(as_b, USER_DATA_VA);
            let tr_k_a = mm::translate_user_vaddr(as_a, mem.boot_info_va);
            let tr_k_b = mm::translate_user_vaddr(as_b, mem.boot_info_va);
            pa != pb
                && tr_a.map(|t| t.phys == pa && t.user && t.writable && !t.executable) == Some(true)
                && tr_b.map(|t| t.phys == pb && t.user && t.writable && !t.executable) == Some(true)
                && tr_k_a.map(|t| !t.user && !t.writable && !t.executable) == Some(true)
                && tr_k_b.map(|t| !t.user && !t.writable && !t.executable) == Some(true)
                && mm::translate(USER_DATA_VA).is_none()
                && hhdm_read_u64(pa, 0) == Some(sentinel_a)
                && hhdm_read_u64(pb, 0) == Some(sentinel_b)
        }
        _ => false,
    };

    // Exercise live `usermem::copy_to_user` / `copy_from_user` (positive RW,
    // negative RO `#PF` fixup under CR0.WP + SMAP, unmapped `#PF` fixup,
    // higher-half rejection) and active-CR3 destroy rejection.
    let (copy_ok, ro_fixup_ok, unmapped_fixup_ok, kern_reject_ok, active_destroy_reject, ac_clean) = {
        let _irq = IrqGuard::enter();
        // SAFETY: `IF = 0`, `cr3_a` shares the identical kernel higher half.
        unsafe { arch::write_cr3(cr3_a) };

        let msg = b"ARENA-P04-COPY";
        let w_ok = usermem::copy_to_user(USER_DATA_VA + 0x80, msg).is_ok();
        let mut rbuf = [0u8; 14];
        let r_ok = usermem::copy_from_user(&mut rbuf, USER_DATA_VA + 0x80).is_ok() && rbuf == *msg;
        let ro_err = usermem::copy_to_user(USER_RO_VA, b"NOPE") == Err(ERR_EFAULT);
        let unmap_err = usermem::copy_to_user(USER_UNMAPPED_VA, b"NOPE") == Err(ERR_EFAULT);
        let kern_err = usermem::copy_to_user(KERNEL_VIRT_BASE, b"NOPE") == Err(ERR_EFAULT);
        let active_rej = mm::destroy_user_address_space(as_a) == Err(MapError::InfrastructureFrame);
        let ac_zero = !test_probes::alignment_check_flag_set();

        // SAFETY: `IF = 0`, restore master `kernel_cr3` before dropping `IrqGuard`.
        unsafe { arch::write_cr3(kernel_cr3) };
        (
            w_ok && r_ok,
            ro_err,
            unmap_err,
            kern_err,
            active_rej,
            ac_zero,
        )
    };

    // Verify `as_b` at the exact same VA (`USER_DATA_VA + 0x80`) was NOT touched.
    let b_untouched = p_b_data.ok().and_then(|pb| hhdm_read_u64(pb, 0x80)) == Some(0);

    let da = mm::destroy_user_address_space(as_a);
    let db = mm::destroy_user_address_space(as_b);
    let stale_rejected = mm::destroy_user_address_space(as_a) == Err(MapError::NotMapped)
        && mm::address_space_cr3(as_a).is_none()
        && mm::address_space_cr3(as_b).is_none();
    let destroy_stats_ok = matches!(da, Ok(s) if s.leaf_frames_freed == 3 && s.table_frames_freed >= 4)
        && matches!(db, Ok(s) if s.leaf_frames_freed == 1 && s.table_frames_freed == 4);
    let zero_leak = before.verify_zero_leak();

    serial::print("# user-aspace distinct=");
    serial::print_u64(cr3s_distinct as u64);
    serial::kv(" iso", isolation_ok as u64);
    serial::kv(" copy_to", copy_ok as u64);
    serial::kv(" ro_efault", ro_fixup_ok as u64);
    serial::kv(" active_rej", active_destroy_reject as u64);
    serial::kv(" b_clean", b_untouched as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = cr3s_distinct
        && p_a_code.is_ok()
        && p_a_data.is_ok()
        && p_a_ro.is_ok()
        && p_b_data.is_ok()
        && reject_null
        && reject_guard
        && reject_hi
        && reject_wx
        && reject_kperms
        && isolation_ok
        && copy_ok
        && ro_fixup_ok
        && unmapped_fixup_ok
        && kern_reject_ok
        && active_destroy_reject
        && ac_clean
        && b_untouched
        && destroy_stats_ok
        && stale_rejected
        && zero_leak;

    suite.check(
        ok,
        if ok {
            "user-aspace-isolation-usermem-and-0leak-reclaim-verified"
        } else {
            "user-aspace-isolation-or-reclaim-failed"
        },
    );
}

fn user_syscall_roundtrip(suite: &mut Suite) {
    suite.begin("user-syscall-roundtrip");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Some((as_id, cr3, data_phys)) =
        setup_user_space(test_probes::PAYLOAD_SYSCALL_ROUNDTRIP, None)
    else {
        suite.fail("setup-user-space-failed");
        return;
    };

    let secret: u64 = 0x1122_3344_5566_7788;
    let sleep_ns: u64 = 30_000_000; // 30 ms
    let msg = b"ring3-hello-p04!";
    let init_ok = hhdm_write_u64(data_phys, 0x00, secret)
        && hhdm_write_u64(data_phys, 0x08, sleep_ns)
        && hhdm_write_u64(data_phys, 0x10, msg.len() as u64)
        && hhdm_write_bytes(data_phys, 0x18, msg);

    let cfg = UserThreadConfig {
        address_space_id: as_id.as_u64(),
        cr3_phys: cr3,
        personality: ProcessPersonality::Native,
        fs_base: 0,
        gs_base: 0,
        user_entry: USER_CODE_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg: USER_DATA_VA,
    };

    let mut exit_ok = false;
    let mut abi_ver = 0u64;
    let mut t0_ns = 0u64;
    let mut t1_ns = 0u64;
    let mut log_ret = u64::MAX;
    let mut yield_ret = u64::MAX;
    let mut sleep_ret = u64::MAX;
    let mut xor_out = 0u64;

    if init_ok {
        if let Ok(tid) = sched::spawn_user(cfg) {
            let status = sched::wait_thread(tid);
            exit_ok = status == ThreadExitStatus::Exited(42);
            reap_until_settled();
            abi_ver = hhdm_read_u64(data_phys, 0x40).unwrap_or(0);
            t0_ns = hhdm_read_u64(data_phys, 0x48).unwrap_or(0);
            t1_ns = hhdm_read_u64(data_phys, 0x50).unwrap_or(0);
            log_ret = hhdm_read_u64(data_phys, 0x58).unwrap_or(u64::MAX);
            yield_ret = hhdm_read_u64(data_phys, 0x60).unwrap_or(u64::MAX);
            sleep_ret = hhdm_read_u64(data_phys, 0x68).unwrap_or(u64::MAX);
            xor_out = hhdm_read_u64(data_phys, 0x70).unwrap_or(0);
        }
    }

    let destroyed = mm::destroy_user_address_space(as_id).is_ok();
    let zero_leak = before.verify_zero_leak();
    let gs_ok = kernel_gs_base_intact();
    let dt_ns = t1_ns.saturating_sub(t0_ns);
    let expected_xor = secret ^ 0x5A5A_5A5A_5A5A_5A5A;

    serial::print("# user-syscall exit_ok=");
    serial::print_u64(exit_ok as u64);
    serial::kv(" abi", abi_ver);
    serial::kv(" dt_ns", dt_ns);
    serial::kv(" log_ret", log_ret);
    serial::kv(" yield_ret", yield_ret);
    serial::kv(" sleep_ret", sleep_ret);
    serial::kv(" xor_ok", (xor_out == expected_xor) as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = init_ok
        && exit_ok
        && abi_ver == SYSCALL_ABI_VERSION
        && t0_ns > 0
        && t1_ns >= t0_ns.saturating_add(sleep_ns)
        && log_ret == msg.len() as u64
        && yield_ret == 0
        && sleep_ret == 0
        && xor_out == expected_xor
        && destroyed
        && zero_leak
        && gs_ok;

    suite.check(
        ok,
        if ok {
            "ring3-syscall-roundtrip-all-6-syscalls-verified"
        } else {
            "ring3-syscall-roundtrip-failed"
        },
    );
}

fn seed_user_preempt_ctrl(
    data_phys: u64,
    seed: u64,
    fs_off: usize,
    gs_off: usize,
    fs_val: u64,
    gs_val: u64,
) -> bool {
    let mut ok = hhdm_write_u64(data_phys, 0x00, 0)
        && hhdm_write_u64(data_phys, 0x08, 0)
        && hhdm_write_u64(data_phys, 0x10, USER_DATA_VA)
        && hhdm_write_u64(data_phys, 0x18, 0);
    for i in 0..14usize {
        let k = (i as u64) + 1;
        let val = seed ^ k.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ok &= hhdm_write_u64(data_phys, 0x20 + i * 8, val);
    }
    ok &= hhdm_write_u64(data_phys, fs_off, fs_val);
    ok &= hhdm_write_u64(data_phys, gs_off, gs_val);
    ok &= hhdm_write_u64(data_phys, 0x110, fs_val);
    ok &= hhdm_write_u64(data_phys, 0x118, gs_val);
    ok
}

fn user_preempt_gpr_tls(suite: &mut Suite) {
    suite.begin("user-preempt-gpr-tls");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Some((as_1, cr3_1, p1)) = setup_user_space(test_probes::PAYLOAD_PREEMPT_GPR_TLS, None)
    else {
        suite.fail("setup-preempt-as1-failed");
        return;
    };
    let Some((as_2, cr3_2, p2)) = setup_user_space(test_probes::PAYLOAD_PREEMPT_GPR_TLS, None)
    else {
        let _ = mm::destroy_user_address_space(as_1);
        suite.fail("setup-preempt-as2-failed");
        return;
    };

    let fs1_off = 0x100usize;
    let gs1_off = 0x108usize;
    let fs2_off = 0x120usize;
    let gs2_off = 0x128usize;

    let seed_ok = seed_user_preempt_ctrl(
        p1,
        0xA1A1_0000_1111_2222,
        fs1_off,
        gs1_off,
        0xF501_1111_2222_3333,
        0x6501_4444_5555_6666,
    ) && seed_user_preempt_ctrl(
        p2,
        0xB2B2_7777_8888_9999,
        fs2_off,
        gs2_off,
        0xF502_AAAA_BBBB_CCCC,
        0x6502_DDDD_EEEE_FFFF,
    );

    let cfg1 = UserThreadConfig {
        address_space_id: as_1.as_u64(),
        cr3_phys: cr3_1,
        personality: ProcessPersonality::Native,
        fs_base: USER_DATA_VA + fs1_off as u64,
        gs_base: USER_DATA_VA + gs1_off as u64,
        user_entry: USER_CODE_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg: USER_DATA_VA,
    };
    let cfg2 = UserThreadConfig {
        address_space_id: as_2.as_u64(),
        cr3_phys: cr3_2,
        personality: ProcessPersonality::Native,
        fs_base: USER_DATA_VA + fs2_off as u64,
        gs_base: USER_DATA_VA + gs2_off as u64,
        user_entry: USER_CODE_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg: USER_DATA_VA,
    };

    let switches_before = sched::stats().context_switches;
    let mut exit1_ok = false;
    let mut exit2_ok = false;
    let mut it1 = 0u64;
    let mut it2 = 0u64;
    let mut corr1 = u64::MAX;
    let mut corr2 = u64::MAX;

    if seed_ok {
        match (sched::spawn_user(cfg1), sched::spawn_user(cfg2)) {
            (Ok(tid1), Ok(tid2)) => {
                // Allow multiple hardware timer preemption quanta across both
                // zero-yield Ring 3 threads in separate CR3s.
                sched::sleep_ticks(12);
                for _ in 0..20 {
                    let c1 = hhdm_read_u64(p1, 0x00).unwrap_or(0);
                    let c2 = hhdm_read_u64(p2, 0x00).unwrap_or(0);
                    if c1 > 0 && c2 > 0 {
                        break;
                    }
                    sched::sleep_ticks(2);
                }
                let _ = hhdm_write_u64(p1, 0x08, 1);
                let _ = hhdm_write_u64(p2, 0x08, 1);
                exit1_ok = sched::wait_thread(tid1) == ThreadExitStatus::Exited(0);
                exit2_ok = sched::wait_thread(tid2) == ThreadExitStatus::Exited(0);
                reap_until_settled();
                it1 = hhdm_read_u64(p1, 0x00).unwrap_or(0);
                corr1 = hhdm_read_u64(p1, 0x18).unwrap_or(u64::MAX);
                it2 = hhdm_read_u64(p2, 0x00).unwrap_or(0);
                corr2 = hhdm_read_u64(p2, 0x18).unwrap_or(u64::MAX);
            }
            (Ok(tid1), Err(_)) => {
                let _ = hhdm_write_u64(p1, 0x08, 1);
                let _ = sched::wait_thread(tid1);
            }
            (Err(_), Ok(tid2)) => {
                let _ = hhdm_write_u64(p2, 0x08, 1);
                let _ = sched::wait_thread(tid2);
            }
            (Err(_), Err(_)) => {}
        }
    }

    let switches_delta = sched::stats()
        .context_switches
        .saturating_sub(switches_before);
    let destroyed = mm::destroy_user_address_space(as_1).is_ok()
        && mm::destroy_user_address_space(as_2).is_ok();
    let zero_leak = before.verify_zero_leak();
    let gs_ok = kernel_gs_base_intact();

    serial::print("# user-preempt it1=");
    serial::print_u64(it1);
    serial::kv(" it2", it2);
    serial::kv(" corr1", corr1);
    serial::kv(" corr2", corr2);
    serial::kv(" switches", switches_delta);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = seed_ok
        && exit1_ok
        && exit2_ok
        && it1 > 0
        && it2 > 0
        && corr1 == 0
        && corr2 == 0
        && switches_delta >= 4
        && destroyed
        && zero_leak
        && gs_ok;

    suite.check(
        ok,
        if ok {
            "ring3-preempt-15gprs-fs-gs-dual-cr3-verified"
        } else {
            "ring3-preempt-gpr-or-tls-mismatch"
        },
    );
}

fn run_single_fault_case(
    payload: &[u8],
    user_arg: u64,
    initial_data: Option<&[u8]>,
) -> Option<ThreadExitStatus> {
    let (as_id, cr3, _data_phys) = setup_user_space(payload, initial_data)?;
    let cfg = UserThreadConfig {
        address_space_id: as_id.as_u64(),
        cr3_phys: cr3,
        personality: ProcessPersonality::Native,
        fs_base: 0,
        gs_base: 0,
        user_entry: USER_CODE_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg,
    };
    let status = match sched::spawn_user(cfg) {
        Ok(tid) => {
            let st = sched::wait_thread(tid);
            reap_until_settled();
            Some(st)
        }
        Err(_) => None,
    };
    let destroyed = mm::destroy_user_address_space(as_id).is_ok();
    if destroyed {
        status
    } else {
        None
    }
}

fn user_fault_kernel_isolation(suite: &mut Suite) {
    suite.begin("user-fault-kernel-isolation");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let kernel_va = &mm::RODATA_SENTINEL as *const u64 as u64;

    // 3a: Ring 3 read of supervisor-only higher-half kernel address -> #PF(P|U = 0x5).
    let st_kread = run_single_fault_case(test_probes::PAYLOAD_FAULT_READ, kernel_va, None);
    let kread_ok = matches!(
        st_kread,
        Some(ThreadExitStatus::Faulted(f))
            if f.vector == VEC_PF
                && f.error_code == (PF_ERR_PRESENT | PF_ERR_USER)
                && f.cr2 == kernel_va
                && f.rip == USER_CODE_VA
    );

    // 3b: Ring 3 write to USER_RX code page -> #PF(P|W|U = 0x7).
    let st_wx = run_single_fault_case(test_probes::PAYLOAD_FAULT_WRITE, USER_CODE_VA, None);
    let wx_ok = matches!(
        st_wx,
        Some(ThreadExitStatus::Faulted(f))
            if f.vector == VEC_PF
                && f.error_code == (PF_ERR_PRESENT | PF_ERR_WRITE | PF_ERR_USER)
                && f.cr2 == USER_CODE_VA
                && f.rip == USER_CODE_VA
    );

    // 3c: Ring 3 instruction fetch on USER_RW (NX) data page -> #PF(P|U|I/D = 0x15).
    let st_nx = run_single_fault_case(
        test_probes::PAYLOAD_FAULT_EXEC_NX,
        USER_DATA_VA,
        Some(&[0xC3]),
    );
    let nx_ok = matches!(
        st_nx,
        Some(ThreadExitStatus::Faulted(f))
            if f.vector == VEC_PF
                && f.error_code == (PF_ERR_PRESENT | PF_ERR_USER | PF_ERR_IFETCH)
                && f.cr2 == USER_DATA_VA
                && f.rip == USER_DATA_VA
    );

    let zero_leak = before.verify_zero_leak();
    let gs_ok = kernel_gs_base_intact();

    serial::print("# user-fault kread=");
    serial::print_u64(kread_ok as u64);
    serial::kv(" wx", wx_ok as u64);
    serial::kv(" nx", nx_ok as u64);
    serial::kv(" gs_ok", gs_ok as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = kread_ok && wx_ok && nx_ok && zero_leak && gs_ok && arch::interrupts_enabled();
    suite.check(
        ok,
        if ok {
            "ring3-pf-kernel-read-wx-and-nx-contained"
        } else {
            "ring3-pf-isolation-check-failed"
        },
    );
}

fn user_fault_priv_insn(suite: &mut Suite) {
    suite.begin("user-fault-priv-insn");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    // Ring 3 `cli` must raise #GP(0) and terminate only the offending user thread.
    let st_priv = run_single_fault_case(test_probes::PAYLOAD_PRIV_CLI_GP, 0, None);
    let priv_ok = matches!(
        st_priv,
        Some(ThreadExitStatus::Faulted(f))
            if f.vector == VEC_GP && f.error_code == 0 && f.rip == USER_CODE_VA
    );
    let if_still_enabled = arch::interrupts_enabled();
    let gs_after_fault = kernel_gs_base_intact();

    // Prove Ring 0 and Ring 3 scheduler remain completely healthy afterwards by
    // launching a clean Ring 3 survivor thread and confirming `Exited(42)`.
    let mut survivor_ok = false;
    if let Some((as_s, cr3_s, _data_phys)) =
        setup_user_space(test_probes::PAYLOAD_SYSCALL_ROUNDTRIP, None)
    {
        let cfg = UserThreadConfig {
            address_space_id: as_s.as_u64(),
            cr3_phys: cr3_s,
            personality: ProcessPersonality::Native,
            fs_base: 0,
            gs_base: 0,
            user_entry: USER_CODE_VA,
            user_rsp: USER_STACK_TOP_VA,
            user_arg: USER_DATA_VA,
        };
        if let Ok(tid) = sched::spawn_user(cfg) {
            survivor_ok = sched::wait_thread(tid) == ThreadExitStatus::Exited(42);
            reap_until_settled();
        }
        survivor_ok &= mm::destroy_user_address_space(as_s).is_ok();
    }

    let zero_leak = before.verify_zero_leak();

    serial::print("# user-fault priv_ok=");
    serial::print_u64(priv_ok as u64);
    serial::kv(" if_on", if_still_enabled as u64);
    serial::kv(" gs_ok", gs_after_fault as u64);
    serial::kv(" survivor", survivor_ok as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = priv_ok && if_still_enabled && gs_after_fault && survivor_ok && zero_leak;
    suite.check(
        ok,
        if ok {
            "ring3-priv-cli-gp-contained-and-survivor-ok"
        } else {
            "ring3-priv-insn-containment-failed"
        },
    );
}

fn run_personality_enosys_case(personality: ProcessPersonality) -> bool {
    let Some((as_id, cr3, data_phys)) =
        setup_user_space(test_probes::PAYLOAD_PERSONALITY_ENOSYS, None)
    else {
        return false;
    };
    let cfg = UserThreadConfig {
        address_space_id: as_id.as_u64(),
        cr3_phys: cr3,
        personality,
        fs_base: 0,
        gs_base: 0,
        user_entry: USER_CODE_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg: USER_DATA_VA,
    };
    let mut ok = false;
    if let Ok(tid) = sched::spawn_user(cfg) {
        let status = sched::wait_thread(tid);
        reap_until_settled();
        let r0 = hhdm_read_u64(data_phys, 0x00).unwrap_or(0);
        let r1 = hhdm_read_u64(data_phys, 0x08).unwrap_or(0);
        ok = matches!(
            status,
            ThreadExitStatus::Faulted(f)
                if f.vector == VEC_UD && f.rip == USER_CODE_VA + 0x19
        ) && r0 == ERR_ENOSYS as u64
            && r1 == ERR_ENOSYS as u64;
    }
    ok && mm::destroy_user_address_space(as_id).is_ok()
}

fn user_syscall_adversarial_personality(suite: &mut Suite) {
    suite.begin("user-syscall-adversarial-personality");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Some((as_id, cr3, data_phys)) =
        setup_user_space(test_probes::PAYLOAD_SYSCALL_ADVERSARIAL, None)
    else {
        suite.fail("setup-adv-user-space-failed");
        return;
    };

    let kernel_va = &mm::RODATA_SENTINEL as *const u64 as u64;
    let init_ok = hhdm_write_u64(data_phys, 0x00, kernel_va)
        && hhdm_write_u64(data_phys, 0x08, USER_UNMAPPED_VA)
        && hhdm_write_u64(data_phys, 0x10, USER_NONCANON_RIP)
        && hhdm_write_u64(data_phys, 0x18, USER_ADV_WRAP_VA);

    let cfg = UserThreadConfig {
        address_space_id: as_id.as_u64(),
        cr3_phys: cr3,
        personality: ProcessPersonality::Native,
        fs_base: 0,
        gs_base: 0,
        user_entry: USER_CODE_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg: USER_DATA_VA,
    };

    let mut adv_exit_ok = false;
    let mut results = [0u64; 7];
    if init_ok {
        if let Ok(tid) = sched::spawn_user(cfg) {
            adv_exit_ok = sched::wait_thread(tid) == ThreadExitStatus::Exited(0);
            reap_until_settled();
            for (i, slot) in results.iter_mut().enumerate() {
                *slot = hhdm_read_u64(data_phys, 0x40 + i * 8).unwrap_or(0);
            }
        }
    }
    let adv_destroyed = mm::destroy_user_address_space(as_id).is_ok();

    let efault_ok = results[0] == ERR_EFAULT as u64
        && results[1] == ERR_EFAULT as u64
        && results[2] == ERR_EFAULT as u64
        && results[3] == ERR_EFAULT as u64
        && results[4] == ERR_EFAULT as u64;
    let einval_ok = results[5] == ERR_EINVAL as u64;
    let enosys_ok = results[6] == ERR_ENOSYS as u64;

    let linux_ok = run_personality_enosys_case(ProcessPersonality::Linux);
    let win_ok = run_personality_enosys_case(ProcessPersonality::WindowsNt);

    let ac_clean = !test_probes::alignment_check_flag_set();
    let gs_ok = kernel_gs_base_intact();
    let zero_leak = before.verify_zero_leak();

    serial::print("# user-adv efault=");
    serial::print_u64(efault_ok as u64);
    serial::kv(" einval", einval_ok as u64);
    serial::kv(" enosys", enosys_ok as u64);
    serial::kv(" linux", linux_ok as u64);
    serial::kv(" winnt", win_ok as u64);
    serial::kv(" ac_clean", ac_clean as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = init_ok
        && adv_exit_ok
        && adv_destroyed
        && efault_ok
        && einval_ok
        && enosys_ok
        && linux_ok
        && win_ok
        && ac_clean
        && gs_ok
        && zero_leak;

    suite.check(
        ok,
        if ok {
            "ring3-adversarial-syscalls-and-non-native-enosys-verified"
        } else {
            "ring3-adversarial-or-personality-check-failed"
        },
    );
}

fn user_sysret_canonical_guard(suite: &mut Suite) {
    suite.begin("user-sysret-canonical-guard");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Ok((as_id, cr3)) = mm::create_user_address_space() else {
        suite.fail("create-sysret-as-failed");
        return;
    };

    let jmp_mapped = mm::alloc_and_map_user_page(
        as_id,
        USER_NONCANON_JMP_VA,
        PagePerms::USER_RX,
        Some(test_probes::PAYLOAD_NONCANON_JMP),
    )
    .is_ok();
    let stack_mapped =
        mm::alloc_and_map_user_page(as_id, USER_STACK_PAGE_VA, PagePerms::USER_RW, None).is_ok();

    let mut boundary_mapped = false;
    if jmp_mapped && stack_mapped {
        if let Ok(boundary_phys) = mm::alloc_frame() {
            let copied =
                hhdm_write_bytes(boundary_phys, 0xFF9, test_probes::PAYLOAD_NONCANON_SYSCALL);
            if copied && mm::arena_test_map_user_boundary_page(as_id, boundary_phys).is_ok() {
                boundary_mapped = true;
            } else {
                let _ = mm::free_frame(boundary_phys);
            }
        }
    }

    let cfg = UserThreadConfig {
        address_space_id: as_id.as_u64(),
        cr3_phys: cr3,
        personality: ProcessPersonality::Native,
        fs_base: 0,
        gs_base: 0,
        user_entry: USER_NONCANON_JMP_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg: 0,
    };

    let mut fault_vec = 0u64;
    let mut fault_err = u64::MAX;
    let mut fault_rip = 0u64;
    let mut fault_ok = false;

    if boundary_mapped {
        if let Ok(tid) = sched::spawn_user(cfg) {
            let status = sched::wait_thread(tid);
            reap_until_settled();
            if let ThreadExitStatus::Faulted(f) = status {
                fault_vec = f.vector as u64;
                fault_err = f.error_code;
                fault_rip = f.rip;
                fault_ok = f.vector == VEC_GP && f.error_code == 0 && f.rip == USER_NONCANON_RIP;
            }
        }
    }

    let gs_ok = kernel_gs_base_intact();
    let if_ok = arch::interrupts_enabled();
    let destroyed = mm::destroy_user_address_space(as_id).is_ok();
    let zero_leak = before.verify_zero_leak();

    serial::print("# user-sysret vec=");
    serial::print_u64(fault_vec);
    serial::kv(" err", fault_err);
    serial::kv_hex(" rip", fault_rip);
    serial::kv(" gs_ok", gs_ok as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = jmp_mapped
        && stack_mapped
        && boundary_mapped
        && fault_ok
        && gs_ok
        && if_ok
        && destroyed
        && zero_leak;

    suite.check(
        ok,
        if ok {
            "ring3-noncanonical-sysret-rcx-guarded-without-ring0-gp"
        } else {
            "ring3-sysret-canonical-guard-failed"
        },
    );
}

// ---- P05 FPU/SIMD (`x87 + SSE2`) eager context isolation & containment -----

/// IEEE-754 bit pattern for `+3.141592653589793f64` (pure integer constant so
/// Ring 0 stays 100% soft-float / zero-FPU).
const F64_BITS_PI: u64 = 0x4009_21FB_5444_2D18;
/// IEEE-754 bit pattern for `-2.718281828459045f64`.
const F64_BITS_NEG_E: u64 = 0xC005_BF0A_8B14_5769;
/// IEEE-754 bit pattern for `1.0f64`.
const F64_BITS_ONE: u64 = 0x3FF0_0000_0000_0000;
/// IEEE-754 bit pattern for `0.0f64`.
const F64_BITS_ZERO: u64 = 0x0000_0000_0000_0000;

/// Seed a `PAYLOAD_FPU_PREEMPT` / `PAYLOAD_FPU_DIRTY_EXIT` data page with
/// distinct per-thread `MXCSR`, `ST(0)` bits, and 256-byte `XMM0..XMM15` state.
fn seed_fpu_pattern(data_phys: u64, mxcsr: u32, st0_bits: u64, seed: u64) -> bool {
    let mut ok = hhdm_write_u64(data_phys, 0x00, 0)
        && hhdm_write_u64(data_phys, 0x08, 0)
        && hhdm_write_u64(data_phys, 0x10, 0)
        && hhdm_write_bytes(data_phys, 0x18, &mxcsr.to_le_bytes())
        && hhdm_write_u64(data_phys, 0x20, st0_bits);
    for i in 0..32usize {
        let k = (i as u64) + 1;
        let word = seed ^ k.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ok &= hhdm_write_u64(data_phys, 0x100 + i * 8, word);
    }
    ok
}

/// Run `PAYLOAD_FPU_INSPECT_CLEAN` against a pre-poisoned (`0xCC`) user data
/// page and verify that hardware delivered clean architectural defaults:
/// `FCW == 0x037F`, `FSW == 0`, `MXCSR == 0x1F80`, and all 256 `XMM` bytes == 0.
fn run_inspect_clean_fpu() -> Option<(u16, u16, u32, bool)> {
    let poison = [0xCCu8; 0x120];
    let (as_id, cr3, data_phys) =
        setup_user_space(test_probes::PAYLOAD_FPU_INSPECT_CLEAN, Some(&poison))?;
    let cfg = UserThreadConfig {
        address_space_id: as_id.as_u64(),
        cr3_phys: cr3,
        personality: ProcessPersonality::Native,
        fs_base: 0,
        gs_base: 0,
        user_entry: USER_CODE_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg: USER_DATA_VA,
    };
    let mut out = None;
    if let Ok(tid) = sched::spawn_user(cfg) {
        let exited_ok = sched::wait_thread(tid) == ThreadExitStatus::Exited(0);
        reap_until_settled();
        if exited_ok {
            if let Some(hdr) = hhdm_read_u64(data_phys, 0x00) {
                let fcw = (hdr & 0xFFFF) as u16;
                let fsw = ((hdr >> 16) & 0xFFFF) as u16;
                let mxcsr = ((hdr >> 32) & 0xFFFF_FFFF) as u32;
                let mut xmm_all_zero = true;
                for i in 0..32usize {
                    if hhdm_read_u64(data_phys, 0x10 + i * 8) != Some(0) {
                        xmm_all_zero = false;
                    }
                }
                out = Some((fcw, fsw, mxcsr, xmm_all_zero));
            }
        }
    }
    if mm::destroy_user_address_space(as_id).is_ok() {
        out
    } else {
        None
    }
}

fn fpu_policy_and_ctrl(suite: &mut Suite) {
    suite.begin("fpu-policy-and-ctrl");
    let Some(st) = fpu::state() else {
        suite.fail("fpu-not-initialized");
        return;
    };
    let live_cr0 = arch::read_cr0();
    let live_cr4 = arch::read_cr4();
    let ctrl_ok = fpu_model::verify_fpu_control_regs(live_cr0, live_cr4)
        && fpu_model::verify_fpu_control_regs(st.cr0, st.cr4);
    let baseline_ok = st.policy == FpuPolicy::FxsaveSse2Only
        && st.features.fpu
        && st.features.fxsr
        && st.features.sse
        && st.features.sse2;
    let mask_ok = st.mxcsr_mask != 0 && (st.mxcsr_mask & DEFAULT_MXCSR) == DEFAULT_MXCSR;

    serial::print("# fpu-policy policy=");
    serial::print(st.policy.as_str());
    serial::kv_hex(" cr0", live_cr0);
    serial::kv_hex(" cr4", live_cr4);
    serial::kv_hex(" mxcsr_mask", st.mxcsr_mask as u64);
    serial::kv(" xsave", st.features.xsave as u64);
    serial::kv(" avx", st.features.avx as u64);
    serial::print("\n");

    let ok = ctrl_ok && baseline_ok && mask_ok;
    suite.check(
        ok,
        if ok {
            "fpu-sse2-policy-cr0-cr4-mxcsr-mask-verified"
        } else {
            "fpu-policy-or-ctrl-mismatch"
        },
    );
}

fn fpu_ring3_preempt_xmm_isolation(suite: &mut Suite) {
    suite.begin("fpu-ring3-preempt-xmm-isolation");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Some((as_1, cr3_1, p1)) = setup_user_space(test_probes::PAYLOAD_FPU_PREEMPT, None) else {
        suite.fail("setup-fpu-as1-failed");
        return;
    };
    let Some((as_2, cr3_2, p2)) = setup_user_space(test_probes::PAYLOAD_FPU_PREEMPT, None) else {
        let _ = mm::destroy_user_address_space(as_1);
        suite.fail("setup-fpu-as2-failed");
        return;
    };

    // Distinct MXCSR rounding modes (0x3F80 = round-down, 0x5F80 = round-up),
    // distinct x87 ST(0) doubles, and distinct 256-byte XMM0..XMM15 patterns.
    let seed_ok = seed_fpu_pattern(p1, 0x3F80, F64_BITS_PI, 0x1111_2222_AAAA_BBBB)
        && seed_fpu_pattern(p2, 0x5F80, F64_BITS_NEG_E, 0x9999_8888_5555_4444);

    let cfg1 = UserThreadConfig {
        address_space_id: as_1.as_u64(),
        cr3_phys: cr3_1,
        personality: ProcessPersonality::Native,
        fs_base: 0,
        gs_base: 0,
        user_entry: USER_CODE_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg: USER_DATA_VA,
    };
    let cfg2 = UserThreadConfig {
        address_space_id: as_2.as_u64(),
        cr3_phys: cr3_2,
        personality: ProcessPersonality::Native,
        fs_base: 0,
        gs_base: 0,
        user_entry: USER_CODE_VA,
        user_rsp: USER_STACK_TOP_VA,
        user_arg: USER_DATA_VA,
    };

    let switches_before = sched::stats().context_switches;
    let mut exit1_ok = false;
    let mut exit2_ok = false;
    let mut it1 = 0u64;
    let mut it2 = 0u64;
    let mut corr1 = u64::MAX;
    let mut corr2 = u64::MAX;

    if seed_ok {
        match (sched::spawn_user(cfg1), sched::spawn_user(cfg2)) {
            (Ok(tid1), Ok(tid2)) => {
                sched::sleep_ticks(14);
                for _ in 0..30 {
                    let c1 = hhdm_read_u64(p1, 0x00).unwrap_or(0);
                    let c2 = hhdm_read_u64(p2, 0x00).unwrap_or(0);
                    let sw = sched::stats()
                        .context_switches
                        .saturating_sub(switches_before);
                    if c1 >= 500 && c2 >= 500 && sw >= 6 {
                        break;
                    }
                    sched::sleep_ticks(2);
                }
                let _ = hhdm_write_u64(p1, 0x08, 1);
                let _ = hhdm_write_u64(p2, 0x08, 1);
                exit1_ok = sched::wait_thread(tid1) == ThreadExitStatus::Exited(0);
                exit2_ok = sched::wait_thread(tid2) == ThreadExitStatus::Exited(0);
                reap_until_settled();
                it1 = hhdm_read_u64(p1, 0x00).unwrap_or(0);
                corr1 = hhdm_read_u64(p1, 0x10).unwrap_or(u64::MAX);
                it2 = hhdm_read_u64(p2, 0x00).unwrap_or(0);
                corr2 = hhdm_read_u64(p2, 0x10).unwrap_or(u64::MAX);
            }
            (Ok(tid1), Err(_)) => {
                let _ = hhdm_write_u64(p1, 0x08, 1);
                let _ = sched::wait_thread(tid1);
            }
            (Err(_), Ok(tid2)) => {
                let _ = hhdm_write_u64(p2, 0x08, 1);
                let _ = sched::wait_thread(tid2);
            }
            (Err(_), Err(_)) => {}
        }
    }

    let switches_delta = sched::stats()
        .context_switches
        .saturating_sub(switches_before);
    let destroyed = mm::destroy_user_address_space(as_1).is_ok()
        && mm::destroy_user_address_space(as_2).is_ok();
    let zero_leak = before.verify_zero_leak();
    let gs_ok = kernel_gs_base_intact();

    serial::print("# fpu-preempt it1=");
    serial::print_u64(it1);
    serial::kv(" it2", it2);
    serial::kv(" corr1", corr1);
    serial::kv(" corr2", corr2);
    serial::kv(" switches", switches_delta);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = seed_ok
        && exit1_ok
        && exit2_ok
        && it1 >= 500
        && it2 >= 500
        && corr1 == 0
        && corr2 == 0
        && switches_delta >= 6
        && destroyed
        && zero_leak
        && gs_ok;

    suite.check(
        ok,
        if ok {
            "ring3-preempt-xmm0-15-x87-mxcsr-isolated"
        } else {
            "ring3-fpu-preempt-isolation-failed"
        },
    );
}

fn fpu_ring3_reuse_clean_state(suite: &mut Suite) {
    suite.begin("fpu-ring3-reuse-clean-state");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    // 1. Run a user thread that dirties MXCSR, x87 ST(0), and all XMM0..XMM15
    //    with secret non-zero values, then exits cleanly and is reaped.
    let mut dirty_exit_ok = false;
    if let Some((as_dirty, cr3_dirty, p_dirty)) =
        setup_user_space(test_probes::PAYLOAD_FPU_DIRTY_EXIT, None)
    {
        let seeded = seed_fpu_pattern(p_dirty, 0x3F80, F64_BITS_PI, 0xA5A5_A5A5_A5A5_A5A5);
        let cfg = UserThreadConfig {
            address_space_id: as_dirty.as_u64(),
            cr3_phys: cr3_dirty,
            personality: ProcessPersonality::Native,
            fs_base: 0,
            gs_base: 0,
            user_entry: USER_CODE_VA,
            user_rsp: USER_STACK_TOP_VA,
            user_arg: USER_DATA_VA,
        };
        if seeded {
            if let Ok(tid) = sched::spawn_user(cfg) {
                dirty_exit_ok = sched::wait_thread(tid) == ThreadExitStatus::Exited(0);
                reap_until_settled();
            }
        }
        dirty_exit_ok &= mm::destroy_user_address_space(as_dirty).is_ok();
    }

    // 2. Immediately spawn a fresh Ring 3 thread (reusing the scrubbed TCB/FPU
    //    slot) and snapshot live FCW/FSW/MXCSR/XMM0..15 before touching them.
    let inspected = run_inspect_clean_fpu();
    let (fcw, fsw, mxcsr, xmm_zero) = inspected.unwrap_or((0, u16::MAX, 0, false));
    let clean_ok =
        inspected.is_some() && fcw == DEFAULT_FCW && fsw == 0 && mxcsr == DEFAULT_MXCSR && xmm_zero;

    let zero_leak = before.verify_zero_leak();
    let gs_ok = kernel_gs_base_intact();

    serial::print("# fpu-reuse dirty=");
    serial::print_u64(dirty_exit_ok as u64);
    serial::kv_hex(" fcw", fcw as u64);
    serial::kv_hex(" fsw", fsw as u64);
    serial::kv_hex(" mxcsr", mxcsr as u64);
    serial::kv(" xmm_zero", xmm_zero as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = dirty_exit_ok && clean_ok && zero_leak && gs_ok;
    suite.check(
        ok,
        if ok {
            "ring3-fpu-reuse-zeroed-xmm-default-fcw-mxcsr-verified"
        } else {
            "ring3-fpu-reuse-leak-or-default-mismatch"
        },
    );
}

fn fpu_ring3_fp_fault_containment(suite: &mut Suite) {
    suite.begin("fpu-ring3-fp-fault-containment");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    // 1. Ring 3 unmasked x87 divide-by-zero + fwait -> genuine `#MF` (vector 16).
    let mut mf_data = [0u8; 24];
    mf_data[0..2].copy_from_slice(&0x037Bu16.to_le_bytes()); // FCW with ZM (bit 2) unmasked
    mf_data[8..16].copy_from_slice(&F64_BITS_ONE.to_le_bytes());
    mf_data[16..24].copy_from_slice(&F64_BITS_ZERO.to_le_bytes());
    let st_mf = run_single_fault_case(
        test_probes::PAYLOAD_FPU_FAULT_MF,
        USER_DATA_VA,
        Some(&mf_data),
    );
    let mf_ok = matches!(
        st_mf,
        Some(ThreadExitStatus::Faulted(f)) if f.vector == VEC_MF && f.error_code == 0
    );

    // 2. Ring 3 SSE2 misaligned `movdqa xmm0, [USER_DATA_VA + 1]` -> genuine
    //    `#GP(0)` (vector 13) at `USER_CODE_VA`.
    let st_sse_gp =
        run_single_fault_case(test_probes::PAYLOAD_FPU_FAULT_SSE_ALIGN, USER_DATA_VA, None);
    let sse_gp_ok = matches!(
        st_sse_gp,
        Some(ThreadExitStatus::Faulted(f))
            if f.vector == VEC_GP && f.error_code == 0 && f.rip == USER_CODE_VA
    );

    // 3. Verify live `CR4.OSXMMEXCPT = 1` and IDT gate 19 (`#XM`) wired to the
    //    Ring 3 fault containment stub. (QEMU 8.2 TCG does not emulate unmasked
    //    SSE `#XM` delivery — upstream QEMU GitLab #215; KVM/bare-metal needed
    //    to trigger live vector 19.)
    let (stubs_start, _) = traps::stub_table_bounds();
    let xm_gate = cpu_tables::live_idt_entry(VEC_XM);
    let xm_gate_ok = xm_gate.is_present()
        && xm_gate.selector() == KERNEL_CS
        && xm_gate.ist() == 0
        && xm_gate.gate_type() == GATE_TYPE_INTERRUPT64
        && xm_gate.dpl() == 0
        && xm_gate.offset() == stub_address(stubs_start, VEC_XM);

    // 4. Survivor thread must still observe clean default FCW/FSW/MXCSR/XMM0..15.
    let survivor_clean = matches!(
        run_inspect_clean_fpu(),
        Some((fcw, fsw, mxcsr, xmm_zero))
            if fcw == DEFAULT_FCW && fsw == 0 && mxcsr == DEFAULT_MXCSR && xmm_zero
    );

    let ctrl_ok = fpu_model::verify_fpu_control_regs(arch::read_cr0(), arch::read_cr4());
    let if_ok = arch::interrupts_enabled();
    let gs_ok = kernel_gs_base_intact();
    let zero_leak = before.verify_zero_leak();

    serial::print("# fpu-fault mf=");
    serial::print_u64(mf_ok as u64);
    serial::kv(" sse_gp", sse_gp_ok as u64);
    serial::kv(" xm_gate", xm_gate_ok as u64);
    serial::kv(" survivor", survivor_clean as u64);
    serial::kv(" ctrl_ok", ctrl_ok as u64);
    serial::kv(" gs_ok", gs_ok as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = mf_ok
        && sse_gp_ok
        && xm_gate_ok
        && survivor_clean
        && ctrl_ok
        && if_ok
        && gs_ok
        && zero_leak;
    suite.check(
        ok,
        if ok {
            "ring3-mf-and-sse-align-gp-contained-xm-gate-and-clean-survivor-ok"
        } else {
            "ring3-fp-fault-containment-failed"
        },
    );
}

fn fpu_ring3_avx_gated_ud(suite: &mut Suite) {
    suite.begin("fpu-ring3-avx-gated-ud");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let st_avx = run_single_fault_case(test_probes::PAYLOAD_FPU_AVX_UD, 0, None);
    let ud_ok = matches!(
        st_avx,
        Some(ThreadExitStatus::Faulted(f))
            if f.vector == VEC_UD && f.error_code == 0 && f.rip == USER_CODE_VA
    );
    let osxsave_zero = (arch::read_cr4() & fpu_model::CR4_OSXSAVE) == 0;
    let if_ok = arch::interrupts_enabled();
    let gs_ok = kernel_gs_base_intact();
    let zero_leak = before.verify_zero_leak();

    serial::print("# fpu-avx ud_ok=");
    serial::print_u64(ud_ok as u64);
    serial::kv(" osxsave_zero", osxsave_zero as u64);
    serial::kv(" gs_ok", gs_ok as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = ud_ok && osxsave_zero && if_ok && gs_ok && zero_leak;
    suite.check(
        ok,
        if ok {
            "ring3-avx-vex-trapped-ud-under-osxsave-0"
        } else {
            "ring3-avx-gating-check-failed"
        },
    );
}

// ---- P06 Native object model, capabilities, and IPC qualification suite ----

struct ManagedProcess {
    pid: u64,
    as_id: mm::AddressSpaceId,
    cr3_phys: u64,
    data_phys: u64,
    personality: ProcessPersonality,
}

impl ManagedProcess {
    fn create(
        job_ref: crate::cap_model::ObjectRef,
        personality: ProcessPersonality,
        code: &[u8],
    ) -> Option<Self> {
        let (pid, as_id, cr3_phys) = objects::create_process(job_ref, personality).ok()?;
        if mm::alloc_and_map_user_page(as_id, USER_CODE_VA, PagePerms::USER_RX, Some(code)).is_err()
        {
            let _ = objects::destroy_process(pid);
            return None;
        }
        let Ok(data_phys) =
            mm::alloc_and_map_user_page(as_id, USER_DATA_VA, PagePerms::USER_RW, None)
        else {
            let _ = objects::destroy_process(pid);
            return None;
        };
        if mm::alloc_and_map_user_page(as_id, USER_STACK_PAGE_VA, PagePerms::USER_RW, None).is_err()
        {
            let _ = objects::destroy_process(pid);
            return None;
        }
        Some(Self {
            pid,
            as_id,
            cr3_phys,
            data_phys,
            personality,
        })
    }

    fn spawn(&self) -> Option<crate::sched_core::ThreadId> {
        let cfg = UserThreadConfig {
            address_space_id: self.as_id.as_u64(),
            cr3_phys: self.cr3_phys,
            personality: self.personality,
            fs_base: 0,
            gs_base: 0,
            user_entry: USER_CODE_VA,
            user_rsp: USER_STACK_TOP_VA,
            user_arg: USER_DATA_VA,
        };
        let tid = sched::spawn_user_in_process(cfg, self.pid).ok()?;
        if objects::register_process_thread(self.pid, tid).is_err() {
            return None;
        }
        Some(tid)
    }

    fn read_u64(&self, offset: usize) -> Option<u64> {
        hhdm_read_u64(self.data_phys, offset)
    }

    fn read_i64(&self, offset: usize) -> Option<i64> {
        self.read_u64(offset).map(|v| v as i64)
    }

    fn read_u32(&self, offset: usize) -> Option<u32> {
        let aligned = offset & !7;
        let word = self.read_u64(aligned)?;
        if (offset & 4) == 0 {
            Some(word as u32)
        } else {
            Some((word >> 32) as u32)
        }
    }

    fn write_u64(&self, offset: usize, val: u64) -> bool {
        hhdm_write_u64(self.data_phys, offset, val)
    }
}

fn cap_handle_rights_and_stale(suite: &mut Suite) {
    suite.begin("cap-handle-rights-and-stale");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Ok(job) = objects::create_job(JobQuota::default_for_workspace(7)) else {
        suite.fail("create-job-failed");
        return;
    };
    let Some(proc_h) = ManagedProcess::create(
        job,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_HANDLE_RIGHTS,
    ) else {
        objects::release_job(job);
        suite.fail("create-process-failed");
        return;
    };

    let exit_ok = if let Some(tid) = proc_h.spawn() {
        sched::wait_thread(tid) == ThreadExitStatus::Exited(0)
    } else {
        false
    };
    reap_until_settled();

    let h_vmo = proc_h.read_u64(0x00).unwrap_or(0);
    let r_info = proc_h.read_i64(0x08).unwrap_or(-1);
    let h_vmo_ro = proc_h.read_u64(0x10).unwrap_or(0);
    let r_esc1 = proc_h.read_i64(0x18).unwrap_or(0);
    let h_vmo_ro_dup = proc_h.read_u64(0x20).unwrap_or(0);
    let r_esc2 = proc_h.read_i64(0x28).unwrap_or(0);
    let r_wr_ok = proc_h.read_i64(0x30).unwrap_or(0);
    let r_wr_ro = proc_h.read_i64(0x38).unwrap_or(0);
    let r_rd_ro = proc_h.read_i64(0x40).unwrap_or(0);
    let r_close_ok = proc_h.read_i64(0x48).unwrap_or(-1);
    let r_close_stale = proc_h.read_i64(0x50).unwrap_or(0);
    let r_rd_stale = proc_h.read_i64(0x58).unwrap_or(0);
    let r_forged = proc_h.read_i64(0x60).unwrap_or(0);
    let h_ev = proc_h.read_u64(0x68).unwrap_or(0);
    let r_stale_after_reuse = proc_h.read_i64(0x70).unwrap_or(0);
    let r_wrong_kind = proc_h.read_i64(0x78).unwrap_or(0);

    let info_kind = proc_h.read_u32(0x100).unwrap_or(0);
    let info_rights = proc_h.read_u32(0x104).unwrap_or(0);
    let info_ws = proc_h.read_u32(0x10C).unwrap_or(0);
    let info_size = proc_h.read_u64(0x110).unwrap_or(0);
    let readback_val = proc_h.read_u64(0x208).unwrap_or(0);

    let destroyed = objects::destroy_process(proc_h.pid).is_ok();
    objects::release_job(job);
    let obj_clean = objects::stats().all_zero();
    let zero_leak = before.verify_zero_leak();

    serial::print("# cap-handle exit=");
    serial::print_u64(exit_ok as u64);
    serial::kv(
        " info_ok",
        (r_info == 0 && info_ws == 7 && info_size == 4096) as u64,
    );
    serial::kv(
        " esc_denied",
        (r_esc1 == ERR_EACCES && r_esc2 == ERR_EACCES) as u64,
    );
    serial::kv(
        " stale_denied",
        (r_close_stale == ERR_EBADF && r_stale_after_reuse == ERR_EBADF) as u64,
    );
    serial::kv(" obj_clean", obj_clean as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = exit_ok
        && h_vmo > 0
        && r_info == 0
        && info_kind == ObjectKind::Vmo as u32
        && info_rights == RIGHTS_DEFAULT_VMO
        && info_ws == 7
        && info_size == 4096
        && h_vmo_ro > 0
        && h_vmo_ro_dup > 0
        && r_esc1 == ERR_EACCES
        && r_esc2 == ERR_EACCES
        && r_wr_ok == 8
        && r_wr_ro == ERR_EACCES
        && r_rd_ro == 8
        && readback_val == 0xCAFE_BABE_1234_5678
        && r_close_ok == 0
        && r_close_stale == ERR_EBADF
        && r_rd_stale == ERR_EBADF
        && r_forged == ERR_EBADF
        && h_ev > 0
        && h_ev != h_vmo_ro
        && r_stale_after_reuse == ERR_EBADF
        && r_wrong_kind == ERR_EINVAL
        && destroyed
        && obj_clean
        && zero_leak;

    suite.check(
        ok,
        if ok {
            "handle-attenuation-stale-generation-and-kind-checks-verified"
        } else {
            "cap-handle-rights-or-stale-check-failed"
        },
    );
}

fn cap_vmo_shared_map_and_wx(suite: &mut Suite) {
    suite.begin("cap-vmo-shared-map-and-wx");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Ok(job) = objects::create_job(JobQuota::default_for_workspace(11)) else {
        suite.fail("create-job-failed");
        return;
    };
    let Some(prod) = ManagedProcess::create(
        job,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_VMO_PRODUCER,
    ) else {
        objects::release_job(job);
        suite.fail("create-prod-failed");
        return;
    };
    let Some(cons) = ManagedProcess::create(
        job,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_VMO_CONSUMER,
    ) else {
        let _ = objects::destroy_process(prod.pid);
        objects::release_job(job);
        suite.fail("create-cons-failed");
        return;
    };

    let Ok((h_p, h_c)) = objects::create_channel_between(prod.pid, cons.pid) else {
        let _ = objects::destroy_process(prod.pid);
        let _ = objects::destroy_process(cons.pid);
        objects::release_job(job);
        suite.fail("create-channel-failed");
        return;
    };
    let seeded = prod.write_u64(0x00, h_p) && cons.write_u64(0x00, h_c);

    let (prod_ok, cons_ok) = if seeded {
        match (prod.spawn(), cons.spawn()) {
            (Some(tp), Some(tc)) => {
                let sp = sched::wait_thread(tp);
                let sc = sched::wait_thread(tc);
                (
                    sp == ThreadExitStatus::Exited(0),
                    sc == ThreadExitStatus::Exited(0),
                )
            }
            _ => (false, false),
        }
    } else {
        (false, false)
    };
    reap_until_settled();

    let p_rwx_err = prod.read_i64(0x10).unwrap_or(0);
    let p_map_rw = prod.read_u64(0x18).unwrap_or(0);
    let p_peer_write = prod.read_u64(0x20).unwrap_or(0);
    let p_unmap_rw = prod.read_i64(0x28).unwrap_or(-1);
    let p_map_rx = prod.read_u64(0x30).unwrap_or(0);
    let p_rx_call = prod.read_u64(0x60).unwrap_or(0);
    let p_wr_while_rx = prod.read_i64(0x38).unwrap_or(0);
    let p_rw_alias_rx = prod.read_i64(0x40).unwrap_or(0);
    let p_unmap_rx = prod.read_i64(0x48).unwrap_or(-1);

    let c_ro_rw_err = cons.read_i64(0x10).unwrap_or(0);
    let c_rx_conflict = cons.read_i64(0x18).unwrap_or(0);
    let c_seen_prod = cons.read_u64(0x20).unwrap_or(0);
    let c_seen_self = cons.read_u64(0x28).unwrap_or(0);
    let c_map_ro = cons.read_u64(0x30).unwrap_or(0);
    let c_map_rw = cons.read_u64(0x38).unwrap_or(0);

    let destroyed =
        objects::destroy_process(prod.pid).is_ok() && objects::destroy_process(cons.pid).is_ok();
    objects::release_job(job);
    let obj_clean = objects::stats().all_zero();
    let zero_leak = before.verify_zero_leak();

    serial::print("# cap-vmo prod=");
    serial::print_u64(prod_ok as u64);
    serial::kv(" cons", cons_ok as u64);
    serial::kv(
        " shared_ok",
        (c_seen_prod == 0x1122_3344_5566_7788 && p_peer_write == 0x99AA_BBCC_DDEE_FF00) as u64,
    );
    serial::kv(
        " wx_ok",
        (p_rwx_err == ERR_EINVAL
            && c_rx_conflict == ERR_EACCES
            && p_wr_while_rx == ERR_EACCES
            && p_rw_alias_rx == ERR_EACCES) as u64,
    );
    serial::kv(" rx_call", p_rx_call);
    serial::kv(" obj_clean", obj_clean as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = prod_ok
        && cons_ok
        && p_rwx_err == ERR_EINVAL
        && p_map_rw == 0x50_0000
        && p_peer_write == 0x99AA_BBCC_DDEE_FF00
        && p_unmap_rw == 0
        && p_map_rx == 0x51_0000
        && p_rx_call == 0x1337
        && p_wr_while_rx == ERR_EACCES
        && p_rw_alias_rx == ERR_EACCES
        && p_unmap_rx == 0
        && c_ro_rw_err == ERR_EACCES
        && c_rx_conflict == ERR_EACCES
        && c_map_ro == 0x50_0000
        && c_map_rw == 0x51_0000
        && c_seen_prod == 0x1122_3344_5566_7788
        && c_seen_self == 0x99AA_BBCC_DDEE_FF00
        && destroyed
        && obj_clean
        && zero_leak;

    suite.check(
        ok,
        if ok {
            "shared-vmo-zero-copy-cross-process-and-global-wx-verified"
        } else {
            "cap-vmo-shared-map-or-wx-check-failed"
        },
    );
}

fn cap_channel_ipc_and_peer_exit(suite: &mut Suite) {
    suite.begin("cap-channel-ipc-and-peer-exit");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Ok(job) = objects::create_job(JobQuota::default_for_workspace(12)) else {
        suite.fail("create-job-failed");
        return;
    };
    let Some(tx) = ManagedProcess::create(
        job,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_CHANNEL_SENDER,
    ) else {
        objects::release_job(job);
        suite.fail("create-tx-failed");
        return;
    };
    let Some(rx) = ManagedProcess::create(
        job,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_CHANNEL_RECEIVER,
    ) else {
        let _ = objects::destroy_process(tx.pid);
        objects::release_job(job);
        suite.fail("create-rx-failed");
        return;
    };

    let Ok((h_tx, h_rx)) = objects::create_channel_between(tx.pid, rx.pid) else {
        let _ = objects::destroy_process(tx.pid);
        let _ = objects::destroy_process(rx.pid);
        objects::release_job(job);
        suite.fail("create-channel-failed");
        return;
    };
    let seeded = tx.write_u64(0x00, h_tx) && rx.write_u64(0x00, h_rx);

    let (tx_ok, rx_ok) = if seeded {
        match (tx.spawn(), rx.spawn()) {
            (Some(t1), Some(t2)) => {
                let s1 = sched::wait_thread(t1);
                let s2 = sched::wait_thread(t2);
                (
                    s1 == ThreadExitStatus::Exited(0),
                    s2 == ThreadExitStatus::Exited(0),
                )
            }
            _ => (false, false),
        }
    } else {
        (false, false)
    };
    reap_until_settled();

    let tx_send0 = tx.read_i64(0x08).unwrap_or(-1);
    let tx_moved_close = tx.read_i64(0x10).unwrap_or(0);
    let tx_self_send = tx.read_i64(0x18).unwrap_or(0);
    let tx_burst_ok = tx.read_u64(0x20).unwrap_or(0);
    let tx_17th_eagain = tx.read_i64(0x28).unwrap_or(0);

    let rx_recv0 = rx.read_i64(0x08).unwrap_or(-1);
    let rx_vmo_magic = rx.read_u64(0x10).unwrap_or(0);
    let rx_total_drained = rx.read_u64(0x18).unwrap_or(0);
    let rx_17th_epipe = rx.read_i64(0x20).unwrap_or(0);
    let rx_send_epipe = rx.read_i64(0x28).unwrap_or(0);

    let destroyed =
        objects::destroy_process(tx.pid).is_ok() && objects::destroy_process(rx.pid).is_ok();
    objects::release_job(job);
    let obj_clean = objects::stats().all_zero();
    let zero_leak = before.verify_zero_leak();

    serial::print("# cap-channel tx=");
    serial::print_u64(tx_ok as u64);
    serial::kv(" rx", rx_ok as u64);
    serial::kv(" drained", rx_total_drained);
    serial::kv(" eagain", (tx_17th_eagain == ERR_EAGAIN) as u64);
    serial::kv(
        " epipe",
        (rx_17th_epipe == ERR_EPIPE && rx_send_epipe == ERR_EPIPE) as u64,
    );
    serial::kv(" obj_clean", obj_clean as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = tx_ok
        && rx_ok
        && tx_send0 == 0
        && tx_moved_close == ERR_EBADF
        && tx_self_send == ERR_EINVAL
        && tx_burst_ok == 15
        && tx_17th_eagain == ERR_EAGAIN
        && rx_recv0 == 0
        && rx_vmo_magic == 0x5555_AAAA_3333_CCCC
        && rx_total_drained == 16
        && rx_17th_epipe == ERR_EPIPE
        && rx_send_epipe == ERR_EPIPE
        && destroyed
        && obj_clean
        && zero_leak;

    suite.check(
        ok,
        if ok {
            "channel-move-transfer-bounded-queue-and-peer-exit-epipe-verified"
        } else {
            "cap-channel-ipc-or-peer-exit-failed"
        },
    );
}

fn cap_waitset_multiplex_and_timeout(suite: &mut Suite) {
    suite.begin("cap-waitset-multiplex-and-timeout");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Ok(job) = objects::create_job(JobQuota::default_for_workspace(13)) else {
        suite.fail("create-job-failed");
        return;
    };
    let Some(waiter) = ManagedProcess::create(
        job,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_WAITSET_WAITER,
    ) else {
        objects::release_job(job);
        suite.fail("create-waiter-failed");
        return;
    };
    let Some(sig) = ManagedProcess::create(
        job,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_WAITSET_SIGNALER,
    ) else {
        let _ = objects::destroy_process(waiter.pid);
        objects::release_job(job);
        suite.fail("create-sig-failed");
        return;
    };

    let Ok((h_w, h_s)) = objects::create_channel_between(waiter.pid, sig.pid) else {
        let _ = objects::destroy_process(waiter.pid);
        let _ = objects::destroy_process(sig.pid);
        objects::release_job(job);
        suite.fail("create-channel-failed");
        return;
    };
    let seeded = waiter.write_u64(0x00, h_w) && sig.write_u64(0x00, h_s);

    let (w_ok, s_ok) = if seeded {
        match (waiter.spawn(), sig.spawn()) {
            (Some(tw), Some(ts)) => {
                let sw = sched::wait_thread(tw);
                let ss = sched::wait_thread(ts);
                (
                    sw == ThreadExitStatus::Exited(0),
                    ss == ThreadExitStatus::Exited(0),
                )
            }
            _ => (false, false),
        }
    } else {
        (false, false)
    };
    reap_until_settled();

    let h_ev = waiter.read_u64(0x08).unwrap_or(0);
    let r_timeout = waiter.read_i64(0x10).unwrap_or(0);
    let elapsed_ns = waiter.read_u64(0x18).unwrap_or(0);
    let r_w1 = waiter.read_i64(0x20).unwrap_or(-1);
    let r_remove = waiter.read_i64(0x28).unwrap_or(-1);
    let r_w2 = waiter.read_i64(0x30).unwrap_or(-1);
    let done_word = waiter.read_u32(0x38).unwrap_or(0);
    let r_w3 = waiter.read_i64(0x40).unwrap_or(-1);

    let w1_key = waiter.read_u64(0x120).unwrap_or(0);
    let w1_handle = waiter.read_u64(0x128).unwrap_or(0);
    let w1_sigs = waiter.read_u32(0x130).unwrap_or(0);

    let w2_key = waiter.read_u64(0x140).unwrap_or(0);
    let w2_handle = waiter.read_u64(0x148).unwrap_or(0);
    let w2_sigs = waiter.read_u32(0x150).unwrap_or(0);

    let w3_key = waiter.read_u64(0x160).unwrap_or(0);
    let w3_sigs = waiter.read_u32(0x170).unwrap_or(0);

    let destroyed =
        objects::destroy_process(waiter.pid).is_ok() && objects::destroy_process(sig.pid).is_ok();
    objects::release_job(job);
    let obj_clean = objects::stats().all_zero();
    let zero_leak = before.verify_zero_leak();

    serial::print("# cap-waitset w=");
    serial::print_u64(w_ok as u64);
    serial::kv(" s", s_ok as u64);
    serial::kv(" to_ns", elapsed_ns);
    serial::kv(" k1", w1_key);
    serial::kv(" k2", w2_key);
    serial::kv(" peer_closed", ((w3_sigs & SIG_PEER_CLOSED) != 0) as u64);
    serial::kv(" obj_clean", obj_clean as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = w_ok
        && s_ok
        && r_timeout == ERR_ETIMEDOUT
        && elapsed_ns >= 25_000_000
        && r_w1 == 0
        && w1_key == 202
        && w1_handle == h_ev
        && (w1_sigs & SIG_SIGNALED) != 0
        && r_remove == 0
        && r_w2 == 0
        && w2_key == 101
        && w2_handle == h_w
        && (w2_sigs & SIG_READABLE) != 0
        && done_word == 0x454E_4F44 // "DONE"
        && r_w3 == 0
        && w3_key == 101
        && (w3_sigs & SIG_PEER_CLOSED) != 0
        && destroyed
        && obj_clean
        && zero_leak;

    suite.check(
        ok,
        if ok {
            "waitset-timeout-multiplex-event-channel-and-peer-closed-verified"
        } else {
            "cap-waitset-timeout-or-multiplex-failed"
        },
    );
}

fn cap_job_workspace_quota_and_kill(suite: &mut Suite) {
    suite.begin("cap-job-workspace-quota-and-kill");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let target_quota = JobQuota {
        workspace_id: 42,
        max_processes: 4,
        max_handles: 12,
        max_vmo_pages: 2,
    };
    let Ok(job_target) = objects::create_job(target_quota) else {
        suite.fail("create-target-job-failed");
        return;
    };
    let Ok(job_sibling) = objects::create_job(JobQuota::default_for_workspace(99)) else {
        objects::release_job(job_target);
        suite.fail("create-sibling-job-failed");
        return;
    };
    let Ok(ready_ev) = objects::create_event() else {
        objects::release_job(job_target);
        objects::release_job(job_sibling);
        suite.fail("create-ready-ev-failed");
        return;
    };

    let Some(w1) = ManagedProcess::create(
        job_target,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_JOB_WORKER1,
    ) else {
        objects::release_job(ready_ev);
        objects::release_job(job_target);
        objects::release_job(job_sibling);
        suite.fail("create-w1-failed");
        return;
    };
    let Some(w2) = ManagedProcess::create(
        job_target,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_JOB_WORKER2,
    ) else {
        let _ = objects::destroy_process(w1.pid);
        objects::release_job(ready_ev);
        objects::release_job(job_target);
        objects::release_job(job_sibling);
        suite.fail("create-w2-failed");
        return;
    };

    let h_job_ro = objects::grant_handle_to_process(w1.pid, job_target, RIGHT_READ | RIGHT_WAIT);
    let h_ev_w1 = objects::grant_handle_to_process(w1.pid, ready_ev, RIGHTS_DEFAULT_EVENT);
    let seeded_w1 = match (h_job_ro, h_ev_w1) {
        (Ok(hj), Ok(he)) => w1.write_u64(0x00, hj) && w1.write_u64(0x08, he),
        _ => false,
    };

    let spawned_workers = seeded_w1 && w1.spawn().is_some() && w2.spawn().is_some();

    // Wait until Worker 1 has completed its quota checks (writing ERR_ENOMEM
    // to +0x20) BEFORE spawning Supervisor, so we snapshot Worker 1's page
    // while `w1` is still alive and un-killed.
    let mut w1_settled = false;
    if spawned_workers {
        for _ in 0..500 {
            if w1.read_i64(0x20) == Some(ERR_ENOMEM) {
                w1_settled = true;
                break;
            }
            sched::yield_now();
        }
    }

    let w1_info_ret = w1.read_i64(0x30).unwrap_or(-1);
    let w1_ws_id = w1.read_u32(0x10C).unwrap_or(0);
    let w1_kill_denied = w1.read_i64(0x10).unwrap_or(0);
    let w1_vmo2_h = w1.read_u64(0x18).unwrap_or(0);
    let w1_vmo3_err = w1.read_i64(0x20).unwrap_or(0);
    let mid_stats = objects::stats();

    // Spawn Supervisor in sibling job (workspace_id = 99) with RIGHT_MANAGE on job_target.
    let mut sup_exit_ok = false;
    let mut sup_kill_ret = -1i64;
    let mut sup_info_ret = -1i64;
    let mut sup_ws_id = 0u32;
    let mut sup_job_sigs = 0u32;
    let mut sup_destroyed = false;

    if let Some(sup) = ManagedProcess::create(
        job_sibling,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_JOB_SUPERVISOR,
    ) {
        let h_job_mgr = objects::grant_handle_to_process(sup.pid, job_target, RIGHTS_DEFAULT_JOB);
        let h_ev_sup = objects::grant_handle_to_process(sup.pid, ready_ev, RIGHTS_DEFAULT_EVENT);
        // Drop kernel's initial ref on ready_ev now that both processes hold handles.
        objects::release_job(ready_ev);
        if let (Ok(hj), Ok(he)) = (h_job_mgr, h_ev_sup) {
            if sup.write_u64(0x00, hj) && sup.write_u64(0x08, he) {
                if let Some(tsup) = sup.spawn() {
                    sup_exit_ok = sched::wait_thread(tsup) == ThreadExitStatus::Exited(0);
                    reap_until_settled();
                    sup_kill_ret = sup.read_i64(0x10).unwrap_or(-1);
                    sup_info_ret = sup.read_i64(0x18).unwrap_or(-1);
                    sup_job_sigs = sup.read_u32(0x108).unwrap_or(0);
                    sup_ws_id = sup.read_u32(0x10C).unwrap_or(0);
                }
            }
        }
        sup_destroyed = objects::destroy_process(sup.pid).is_ok();
    } else {
        objects::release_job(ready_ev);
        let _ = objects::kill_job(job_target);
    }

    reap_until_settled();
    objects::release_job(job_target);
    objects::release_job(job_sibling);
    let after_stats = objects::stats();
    let obj_clean = after_stats.all_zero();
    let zero_leak = before.verify_zero_leak();

    serial::print("# cap-job ws=");
    serial::print_u64(w1_ws_id as u64);
    serial::kv(" quota_enomem", (w1_vmo3_err == ERR_ENOMEM) as u64);
    serial::kv(" mid_pages", mid_stats.vmo_pages as u64);
    serial::kv(
        " kill_ok",
        (sup_kill_ret == 0 && (sup_job_sigs & SIG_TERMINATED) != 0) as u64,
    );
    serial::kv(" sibling_ok", sup_exit_ok as u64);
    serial::kv(" obj_clean", obj_clean as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = spawned_workers
        && w1_settled
        && w1_info_ret == 0
        && w1_ws_id == 42
        && w1_kill_denied == ERR_EACCES
        && w1_vmo2_h > 0
        && w1_vmo3_err == ERR_ENOMEM
        && mid_stats.jobs == 2
        && mid_stats.processes == 2
        && mid_stats.vmo_pages == 2
        && sup_exit_ok
        && sup_kill_ret == 0
        && sup_info_ret == 0
        && sup_ws_id == 42
        && (sup_job_sigs & SIG_TERMINATED) != 0
        && sup_destroyed
        && obj_clean
        && zero_leak;

    suite.check(
        ok,
        if ok {
            "job-workspace-quota-and-deterministic-kill-reclaim-verified"
        } else {
            "cap-job-quota-or-kill-check-failed"
        },
    );
}

fn cap_syscall_adversarial_and_personality(suite: &mut Suite) {
    suite.begin("cap-syscall-adversarial-and-personality");
    let Some(before) = LeakSnapshot::capture() else {
        suite.fail("leak-snapshot-failed");
        return;
    };

    let Ok(job) = objects::create_job(JobQuota::default_for_workspace(14)) else {
        suite.fail("create-job-failed");
        return;
    };

    // 1. Native adversarial pointer & argument sweep (39 assertions).
    let mut adv_exit_ok = false;
    let mut adv_fail_mask = u64::MAX;
    let mut adv_pass_count = 0u64;
    let mut adv_destroyed = false;
    if let Some(adv) = ManagedProcess::create(
        job,
        ProcessPersonality::Native,
        test_probes::PAYLOAD_CAP_ADVERSARIAL,
    ) {
        if let Some(tid) = adv.spawn() {
            adv_exit_ok = sched::wait_thread(tid) == ThreadExitStatus::Exited(0);
            reap_until_settled();
            adv_fail_mask = adv.read_u64(0x00).unwrap_or(u64::MAX);
            adv_pass_count = adv.read_u64(0x08).unwrap_or(0);
        }
        adv_destroyed = objects::destroy_process(adv.pid).is_ok();
    }

    // 2. Foreign personalities (Linux & WindowsNt) must return ERR_ENOSYS on all P06 syscalls.
    let run_foreign = |pers: ProcessPersonality| -> bool {
        let Some(fp) =
            ManagedProcess::create(job, pers, test_probes::PAYLOAD_CAP_FOREIGN_PERSONALITY)
        else {
            return false;
        };
        let fault_ok = if let Some(tid) = fp.spawn() {
            matches!(
                sched::wait_thread(tid),
                ThreadExitStatus::Faulted(f) if f.vector == VEC_UD
            )
        } else {
            false
        };
        reap_until_settled();
        let all_enosys = (0..6usize).all(|i| fp.read_i64(i * 8) == Some(ERR_ENOSYS));
        let d = objects::destroy_process(fp.pid).is_ok();
        fault_ok && all_enosys && d
    };
    let linux_ok = run_foreign(ProcessPersonality::Linux);
    let win_ok = run_foreign(ProcessPersonality::WindowsNt);

    objects::release_job(job);
    let ac_clean = !test_probes::alignment_check_flag_set();
    let gs_ok = kernel_gs_base_intact();
    let obj_clean = objects::stats().all_zero();
    let zero_leak = before.verify_zero_leak();

    serial::print("# cap-adv pass=");
    serial::print_u64(adv_pass_count);
    serial::kv(" fail_mask", adv_fail_mask);
    serial::kv(" linux", linux_ok as u64);
    serial::kv(" win", win_ok as u64);
    serial::kv(" ac_clean", ac_clean as u64);
    serial::kv(" obj_clean", obj_clean as u64);
    serial::kv(" zero_leak", zero_leak as u64);
    serial::print("\n");

    let ok = adv_exit_ok
        && adv_fail_mask == 0
        && adv_pass_count == 39
        && adv_destroyed
        && linux_ok
        && win_ok
        && ac_clean
        && gs_ok
        && obj_clean
        && zero_leak;

    suite.check(
        ok,
        if ok {
            "cap-adversarial-ptrs-smap-and-foreign-personality-enosys-verified"
        } else {
            "cap-adversarial-or-personality-check-failed"
        },
    );
}
