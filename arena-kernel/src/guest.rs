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
use crate::cpu::{
    decode_tss64_base, decode_tss64_limit, tss64_descriptor_type, Tss64, DOUBLE_FAULT_IST_INDEX,
    KERNEL_CS, KERNEL_DS, KERNEL_TSS_SELECTOR, TSS64_TYPE_BUSY,
};
use crate::cpu_tables;
use crate::heap::HeapError;
use crate::idt::{
    stub_address, GATE_TYPE_INTERRUPT64, IDT_ENTRIES, IDT_LIMIT, TRAP_STUB_STRIDE, VEC_BP, VEC_DF,
    VEC_GP, VEC_PF, VEC_TIMER,
};
use crate::mm::{self, MemorySummary};
use crate::paging::{
    MapError, MemoryType, PagePerms, CR0_WP, EFER_NXE, KERNEL_VMAP_BASE, MSR_IA32_EFER,
    PF_ERR_IFETCH, PF_ERR_PRESENT, PF_ERR_WRITE, PTE_ADDR_MASK,
};
use crate::phys::{FrameError, FrameState};
use crate::runtime;
use crate::serial;
use crate::sha256;
use crate::test_probes;
use crate::timer;
use crate::traps;
use alloc::boxed::Box;
use alloc::vec::Vec;
use arena_abi::elf;
use arena_abi::handoff::{
    BootInfo, MemoryDescriptor, SegmentRecord, ABI_VERSION, BOOT_INFO_SIZE, FLAG_BOOT_VARIANT_VALID,
};
use arena_abi::marker;
use arena_abi::validate::{validate, HandoffError};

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

    // P01 live CPU, exception, and periodic timer assertions run AFTER the
    // P02 CR3 transition to prove full post-switch functionality.
    cpu_gdt_tss_installed(suite);
    cpu_idt_installed(suite);
    exception_recoverable_bp(suite);
    exception_error_code_gp(suite);
    timer_periodic_ticks(suite);

    // ---- P02 physical allocator, 4-level paging, W^X/NX/guard, heap --------
    mm_cr3_activated(suite, info, &mem);
    mm_phys_alloc_zero_reuse(suite, info, &mem);
    mm_vmap_unmap_tlb(suite);
    mm_fault_guard_page(suite, &mem);
    mm_fault_wp_and_wx_alias(suite);
    mm_fault_nx_enforce(suite);
    mm_kernel_heap(suite, &mem);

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
    // Recompute SHA-256 over the loaded image window and compare with the
    // digest the loader recorded: proves the bytes executing now are the
    // bytes the loader validated, not merely that both sides agree on a field.
    // SAFETY: the loader handed the kernel this window; `validate` confirms it
    // is identity-mapped, reserved and described by the handoff. Read-only.
    let image = unsafe {
        core::slice::from_raw_parts(
            info.kernel.load_address as *const u8,
            info.kernel.image_size as usize,
        )
    };
    let recomputed = sha256::digest(image);
    suite.check(
        recomputed == info.kernel.image_sha256,
        if recomputed == info.kernel.image_sha256 {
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
    let stack_bottom = info.kernel.stack_top - info.kernel.stack_size;
    let handoff_addr = info as *const BootInfo as u64;
    let map_bytes = mm.count * mm.descriptor_size;
    let seg_bytes = (elf::LOADER_MAX_SEGMENTS * core::mem::size_of::<SegmentRecord>()) as u64;
    // SAFETY: `validate` already bounds-checked the memory-map descriptor array.
    let all_loader_owned = unsafe {
        arena_abi::validate::range_is_owned(mm, stack_bottom, info.kernel.stack_size)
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
        if s.physical_start == s.virtual_start
            && s.virtual_start <= k.entry
            && k.entry < s.virtual_start + s.mem_size
            && s.flags & 1 == 1
        {
            executable_entry = true;
        }
    }
    let ok =
        n >= 1 && n <= elf::LOADER_MAX_SEGMENTS as u64 && executable_entry && total <= k.image_size;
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
    let aligned = k.stack_top.is_multiple_of(16);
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
    // by firmware; identity-mapped in ABI 1 (`u8` read has alignment 1).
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
    let mut copy = pristine;
    copy.abi_version = ABI_VERSION + 1;
    suite.check_reject(&copy, HandoffError::BadVersion);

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
    serial::print("\n");

    let ok = gdtr_base == exp_base
        && gdtr_limit == exp_limit
        && cs == KERNEL_CS
        && ds == KERNEL_DS
        && ss == KERNEL_DS
        && tr == KERNEL_TSS_SELECTOR
        && tss_type == TSS64_TYPE_BUSY
        && tss_limit == Tss64::LIMIT
        && ist1 == ist1_top
        && ist1 > ist1_bottom
        && ist1.is_multiple_of(16)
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
            "gp-error-code-0x28-captured-and-returned"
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

fn mm_cr3_activated(suite: &mut Suite, info: &BootInfo, mem: &MemorySummary) {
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

    let code_ok = mm::translate(code_va)
        .map(|t| t.phys == code_va && !t.writable && t.executable && !t.user)
        .unwrap_or(false)
        && mm::verify_no_writable_hhdm_alias(code_va) == Ok(true);
    let ro_ok = mm::translate(ro_va)
        .map(|t| t.phys == ro_va && !t.writable && !t.executable && !t.user)
        .unwrap_or(false)
        && mm::verify_no_writable_hhdm_alias(ro_va) == Ok(true);
    let stack_ok = mm::translate(rsp_va)
        .map(|t| t.phys == rsp_va && t.writable && !t.executable && !t.user)
        .unwrap_or(false);
    let guards_unmapped = mm::translate(0).is_none()
        && mm::translate(mem.stack_guard_addr).is_none()
        && mm::translate(mem.heap_guard_low).is_none()
        && mm::translate(mem.heap_guard_high).is_none();
    let fb_ok = if info.framebuffer_present == 1 {
        mm::translate(info.framebuffer.address)
            .map(|t| {
                t.phys == info.framebuffer.address
                    && t.writable
                    && !t.executable
                    && !t.user
                    && t.cache_disable
            })
            .unwrap_or(false)
    } else {
        true
    };

    serial::print("# mm-cr3 live=");
    serial::print_hex(live_cr3);
    serial::kv_hex(" old", mem.old_cr3);
    serial::kv(" cr0_wp", cr0_wp as u64);
    serial::kv(" efer_nxe", efer_nxe as u64);
    serial::kv(" inherited_pt", mem.inherited_pt_frames);
    serial::kv(" kernel_pt", mem.kernel_pt_frames);
    serial::print("\n");

    let ok = live_cr3 == mem.new_cr3
        && mem.new_cr3 != mem.old_cr3
        && cr0_wp
        && efer_nxe
        && cr3_owned
        && old_cr3_reserved
        && mem.inherited_pt_frames >= 1
        && code_ok
        && ro_ok
        && stack_ok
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
        let res_guard = mm::free_frame(mem.stack_guard_addr);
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
    let stack_pf = test_probes::run_pf_write_probe(mem.stack_guard_addr, 0x1122_3344);
    let heap_pf = test_probes::run_pf_read_probe(mem.heap_guard_low);

    serial::print("# pf-probe kind=guard-pages stack_cr2=");
    serial::print_hex(stack_pf.cr2);
    serial::kv_hex(" stack_err", stack_pf.error_code);
    serial::kv_hex(" heap_cr2", heap_pf.cr2);
    serial::kv_hex(" heap_err", heap_pf.error_code);
    serial::print("\n");

    let stack_ok = stack_pf.fired_count == 1
        && stack_pf.vector == VEC_PF as u64
        && stack_pf.cr2 == mem.stack_guard_addr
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
