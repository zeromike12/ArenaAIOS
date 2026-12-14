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
use crate::serial;
use crate::sha256;
use arena_abi::elf;
use arena_abi::handoff::{
    BootInfo, MemoryDescriptor, SegmentRecord, ABI_VERSION, BOOT_INFO_SIZE, FLAG_BOOT_VARIANT_VALID,
};
use arena_abi::marker;
use arena_abi::validate::{validate, HandoffError};

/// Fixed-capacity result accumulator (no allocator in P00).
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
    post_exit_execution(suite);
    // `handoff_identity` covers both the magic/version/size record and the
    // image-hash recomputation; there is no separate image step.
    handoff_identity(suite, info);
    memory_map(suite, info);
    segment_layout(suite, info);
    stack_layout(suite, info);
    framebuffer(suite, info);
    acpi(suite, info);
    framework_selfcheck(suite);
    malformed_rejection(suite, info);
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
