//! Kernel-side handoff validation.
//!
//! [`validate`] is the *only* way the kernel may trust a [`BootInfo`]. It is
//! pure, allocation-free, and runs before any other kernel state is
//! initialised. Host unit tests in this module exercise every rejection path;
//! the `arena-kernel` integration tests apply the same rules to a synthetic
//! handoff in guest memory, and fault-injection qualification images prove
//! rejection on real hardware through OVMF.
//!
//! Every rejection maps to a stable reason token used in serial evidence
//! (`ARENAOS-KERNEL-REJECT reason=<token>`), so qualification asserts the
//! *specific* failure, not merely "something failed".
//!
//! # Unsafe invariants
//!
//! This module is the only place in `arena-abi` allowed to use `unsafe`,
//! because the memory map and segment arrays are addressed by **physical
//! address**, not by Rust references. Every unsafe block in this file relies
//! on exactly one invariant, established by the checks that precede it:
//!
//! 1. `memory_map.entries .. entries + count * descriptor_size` lies inside
//!    the validated arena bounds (`arena_start ..= arena_end`), is readable in
//!    the kernel's current (identity) address space, and `descriptor_size` is
//!    at least `size_of::<MemoryDescriptor>()` and at most
//!    [`crate::elf::MAX_DESCRIPTOR_STRIDE`].
//! 2. `kernel.segments .. + LOADER_MAX_SEGMENTS * size_of::<SegmentRecord>()`
//!    lies inside the same arena bounds and is readable.
//! 3. Both arrays were written by the loader before the jump and are never
//!    mutated by the kernel during validation.
//!
//! Nothing in this module may be called with an unvalidated [`BootInfo`]; the
//! checks that establish (1) and (2) are the first thing [`validate_in_region`]
//! does with the map and segment fields.

use crate::elf::{self, MAX_DESCRIPTOR_STRIDE};
use crate::handoff::{
    BootInfo, MemoryDescriptor, MemoryMapInfo, SegmentRecord, ABI_VERSION, BOOT_INFO_MAGIC,
    BOOT_INFO_SIZE, FLAG_BOOT_VARIANT_VALID, MAX_MAPPED_PAGES, MAX_MEMORY_MAP_ENTRIES,
    MIN_ACCEPTED_VERSION, SHA256_SIZE,
};

/// All flags defined by ABI version 1.
pub const KNOWN_FLAGS: u32 = FLAG_BOOT_VARIANT_VALID;

/// Kernel execution behaviour requested by the loader.
///
/// Only qualification images ever request anything other than [`Self::Normal`];
/// the loader writes the image's code name at build time and the kernel prints
/// what it received, so a test-only path can never masquerade as a normal boot
/// in evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestBehavior {
    /// Normal product boot: diagnose, validate, then idle as a resident kernel.
    /// No test-only termination is performed.
    Normal,
    /// Qualification image: run the guest assertions on production code paths,
    /// then terminate through the test-only exit device.
    Qualify,
    /// Qualification image: become deliberately silent after post-exit
    /// establishment so the runner must detect a timeout.
    Hang,
    /// Qualification image: take the explicit panic path immediately after
    /// handoff validation. Exists so panic detection is proven on a real
    /// guest panic, not on a fabricated log line.
    PanicProbe,
}

impl TestBehavior {
    /// Maps a raw `BootInfo::test_behavior` value.
    pub fn from_raw(v: u32) -> Option<Self> {
        match v {
            0 => Some(TestBehavior::Normal),
            1 => Some(TestBehavior::Qualify),
            2 => Some(TestBehavior::Hang),
            3 => Some(TestBehavior::PanicProbe),
            _ => None,
        }
    }

    /// Serial token.
    pub fn as_str(&self) -> &'static str {
        match self {
            TestBehavior::Normal => "normal",
            TestBehavior::Qualify => "qualify",
            TestBehavior::Hang => "hang",
            TestBehavior::PanicProbe => "panic-probe",
        }
    }
}

/// A handoff that passed every ABI version 1 rule.
#[derive(Clone, Copy, Debug)]
pub struct ValidatedHandoff {
    /// Requested kernel behaviour.
    pub behavior: TestBehavior,
    /// `crate::BOOT_VARIANT_NORMAL` or `crate::BOOT_VARIANT_TEST`.
    pub boot_variant: u32,
    /// Descriptor count from the validated memory map.
    pub memory_map_entries: u64,
    /// Memory map key (informational; UEFI services are gone after exit).
    pub memory_map_key: u64,
    /// Conventional-RAM pages proven present by the map.
    pub usable_pages: u64,
    /// Framebuffer present and self-consistent.
    pub framebuffer: bool,
    /// ACPI RSDP recorded by the loader.
    pub acpi_rsdp_present: bool,
    /// Kernel image hash as recorded by the loader.
    pub image_sha256: [u8; SHA256_SIZE],
    /// Highest end address of conventional RAM (informational).
    pub usable_top: u64,
}

/// Rejection reasons. `Copy` so callers can log the token then terminate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffError {
    /// `magic != BOOT_INFO_MAGIC`.
    BadMagic,
    /// `abi_version` outside `MIN_ACCEPTED_VERSION..=ABI_VERSION`.
    BadVersion,
    /// `size != BOOT_INFO_SIZE`.
    BadSize,
    /// Undefined flag bits set, or a required flag missing.
    BadFlags,
    /// `boot_variant` is neither normal nor test.
    BadVariant,
    /// `test_behavior` is not a defined behaviour.
    BadTestBehavior,
    /// `test_behavior != 0` but `boot_variant` is not the test variant.
    TestBehaviorInNormalImage,
    /// A must-be-zero or must-be-boolean field is invalid.
    BadReserved,
    /// Memory map count/stride/pointer outside the ABI contract.
    BadMemoryMap,
    /// Descriptor version is not the UEFI v1 layout.
    BadDescriptorVersion,
    /// A descriptor is malformed (alignment, zero pages, overflow).
    BadDescriptor,
    /// `acpi_rsdp_present`/`acpi_rsdp` inconsistent.
    BadAcpi,
    /// `framebuffer_present`/`framebuffer` inconsistent.
    BadFramebuffer,
    /// Kernel image description inconsistent.
    BadKernelImage,
    /// Entry point outside a present executable segment.
    BadEntry,
    /// Initial stack outside the owned range or misaligned.
    BadStack,
    /// Segment record array pointer/layout invalid.
    BadSegments,
    /// Image hash is all zeroes.
    BadHash,
}

impl HandoffError {
    /// Stable reason token for serial evidence and receipts.
    pub fn as_str(&self) -> &'static str {
        match self {
            HandoffError::BadMagic => "bad-magic",
            HandoffError::BadVersion => "bad-version",
            HandoffError::BadSize => "bad-size",
            HandoffError::BadFlags => "bad-flags",
            HandoffError::BadVariant => "bad-variant",
            HandoffError::BadTestBehavior => "bad-test-behavior",
            HandoffError::TestBehaviorInNormalImage => "test-behavior-in-normal-image",
            HandoffError::BadReserved => "bad-reserved",
            HandoffError::BadMemoryMap => "bad-memory-map",
            HandoffError::BadDescriptorVersion => "bad-descriptor-version",
            HandoffError::BadDescriptor => "bad-descriptor",
            HandoffError::BadAcpi => "bad-acpi",
            HandoffError::BadFramebuffer => "bad-framebuffer",
            HandoffError::BadKernelImage => "bad-kernel-image",
            HandoffError::BadEntry => "bad-entry",
            HandoffError::BadStack => "bad-stack",
            HandoffError::BadSegments => "bad-segments",
            HandoffError::BadHash => "bad-hash",
        }
    }
}

/// True when `[start, start+len)` lies fully inside one descriptor of memory
/// the kernel owns ([`is_kernel_owned_type`]).
///
/// Both `validate` and the loader's pre-flight check use this; it is kept
/// separate so the ordering of checks in `validate` stays readable.
///
/// # Safety
///
/// `mm` must come from a [`BootInfo`] whose memory-map bounds already passed
/// the checks in [`validate`]; the descriptor array must be readable and
/// mapped in the current address space.
pub unsafe fn range_is_owned(mm: &MemoryMapInfo, start: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    let mut cursor = mm.entries as usize;
    for _ in 0..mm.count {
        // SAFETY: caller guarantees the validated descriptor bounds/stride.
        let d = unsafe { core::ptr::read(cursor as *const MemoryDescriptor) };
        let bytes = d.number_of_pages.saturating_mul(elf::PAGE_SIZE);
        if is_kernel_owned_type(d.type_id)
            && d.physical_start <= start
            && end <= d.physical_start.saturating_add(bytes)
        {
            return true;
        }
        cursor += mm.descriptor_size as usize;
    }
    false
}

/// UEFI `EfiConventionalMemory`.
pub const MEMORY_TYPE_CONVENTIONAL: u32 = 7;

/// UEFI `EfiLoaderData` — what `AllocatePages` returns for the regions the
/// loader reserves (image window, stack, handoff page, arena).
///
/// The specification numbers the memory types as
/// `Reserved=0, LoaderCode=1, LoaderData=2, BootServicesCode=3,
/// BootServicesData=4, ...`, so `EfiLoaderData` is **2**, not 4. An earlier
/// value of 4 named `EfiBootServicesData` and made the kernel reject every
/// real map with `bad-memory-map`, because no reserved region was ever of the
/// type it was looking for.
pub const MEMORY_TYPE_LOADER_DATA: u32 = 2;

/// True when a descriptor type is memory the loader reserved and handed to the
/// kernel (type 4) or free conventional RAM (type 7).
///
/// The loader always reserves its four regions with `AllocatePages`, so in a
/// real firmware map they appear as `EfiLoaderData`. Type 7 is accepted because
/// P00 makes no claim that firmware must keep them typed as loader data; the
/// invariant that matters is "owned, not firmware-reserved, not MMIO".
pub fn is_kernel_owned_type(type_id: u32) -> bool {
    type_id == MEMORY_TYPE_LOADER_DATA || type_id == MEMORY_TYPE_CONVENTIONAL
}

/// Minimum acceptable initial stack size (16 KiB).
pub const MIN_STACK_SIZE: u64 = 16 * 1024;

/// Validate a boot handoff against the ABI version 1 contract.
///
/// Reads only the structure itself and the memory-map/segment arrays it
/// points at, all of which ABI version 1 guarantees are identity-mapped
/// inside the loader arena.
pub fn validate(info: &BootInfo) -> Result<ValidatedHandoff, HandoffError> {
    validate_in_region(
        info,
        elf::LOADER_ARENA_BASE,
        elf::LOADER_ARENA_BASE + elf::LOADER_ARENA_SIZE,
    )
}

/// [`validate`] with an explicit "structural arena" region.
///
/// Production calls [`validate`], which pins the region to the fixed loader
/// arena from `arena_abi::elf`. Host unit tests call this with the region
/// holding their synthetic arrays, so the *same* checks run there; the region
/// substitution is the only difference and it is asserted by the tests
/// themselves (a descriptor array outside the region is rejected, which is
/// exactly the production rule).
pub fn validate_in_region(
    info: &BootInfo,
    arena_start: u64,
    arena_end: u64,
) -> Result<ValidatedHandoff, HandoffError> {
    if info.magic != BOOT_INFO_MAGIC {
        return Err(HandoffError::BadMagic);
    }
    if info.abi_version < MIN_ACCEPTED_VERSION || info.abi_version > ABI_VERSION {
        return Err(HandoffError::BadVersion);
    }
    if info.size as usize != BOOT_INFO_SIZE {
        return Err(HandoffError::BadSize);
    }
    if info.flags & !KNOWN_FLAGS != 0 || info.flags & FLAG_BOOT_VARIANT_VALID == 0 {
        return Err(HandoffError::BadFlags);
    }
    if info.boot_variant != crate::BOOT_VARIANT_NORMAL
        && info.boot_variant != crate::BOOT_VARIANT_TEST
    {
        return Err(HandoffError::BadVariant);
    }
    let behavior =
        TestBehavior::from_raw(info.test_behavior).ok_or(HandoffError::BadTestBehavior)?;
    if behavior != TestBehavior::Normal && info.boot_variant != crate::BOOT_VARIANT_TEST {
        return Err(HandoffError::TestBehaviorInNormalImage);
    }
    if info.reserved != [0; 3] || info.acpi_rsdp_present > 1 || info.framebuffer_present > 1 {
        return Err(HandoffError::BadReserved);
    }

    // ---- memory map ------------------------------------------------------
    let mm = &info.memory_map;
    if mm.count == 0
        || mm.count > MAX_MEMORY_MAP_ENTRIES
        || mm.entries == 0
        || !mm.entries.is_multiple_of(8)
        || mm.descriptor_size < core::mem::size_of::<MemoryDescriptor>() as u64
        || mm.descriptor_size > MAX_DESCRIPTOR_STRIDE as u64
        || !mm.descriptor_size.is_multiple_of(8)
    {
        return Err(HandoffError::BadMemoryMap);
    }
    if mm.descriptor_version != 1 {
        return Err(HandoffError::BadDescriptorVersion);
    }
    let desc_end = mm
        .count
        .checked_mul(mm.descriptor_size)
        .and_then(|bytes| mm.entries.checked_add(bytes))
        .ok_or(HandoffError::BadMemoryMap)?;
    if mm.entries < arena_start || desc_end > arena_end {
        return Err(HandoffError::BadMemoryMap);
    }

    let mut usable_pages = 0u64;
    let mut usable_top = 0u64;
    let mut cursor = mm.entries as usize;
    for _ in 0..mm.count {
        // SAFETY: the descriptor range was bounds-checked against the loader
        // arena just above; ABI 1 identity-maps that arena and hands it to the
        // kernel, and the kernel has not created aliases or freed it. The
        // stride is at least the descriptor size, so each read is in bounds.
        let d = unsafe { core::ptr::read(cursor as *const MemoryDescriptor) };
        if d.number_of_pages == 0 || !d.physical_start.is_multiple_of(elf::PAGE_SIZE) {
            return Err(HandoffError::BadDescriptor);
        }
        let bytes = d
            .number_of_pages
            .checked_mul(elf::PAGE_SIZE)
            .ok_or(HandoffError::BadDescriptor)?;
        let end = d
            .physical_start
            .checked_add(bytes)
            .ok_or(HandoffError::BadDescriptor)?;
        if d.type_id == MEMORY_TYPE_CONVENTIONAL {
            usable_pages = usable_pages.saturating_add(d.number_of_pages);
            usable_top = usable_top.max(end);
        }
        cursor += mm.descriptor_size as usize;
    }
    if usable_pages == 0 {
        return Err(HandoffError::BadMemoryMap);
    }
    // The kernel image, its stack, the handoff and the arena must all sit in
    // memory the kernel owns according to the map the loader captured
    // (loader-reserved pages, or still-conventional RAM).
    for &(start, len) in &[
        (elf::KERNEL_STACK_BASE, elf::KERNEL_STACK_SIZE),
        (elf::HANDOFF_PHYS, BOOT_INFO_SIZE as u64),
        (elf::LOADER_ARENA_BASE, elf::LOADER_ARENA_SIZE),
    ] {
        // SAFETY: descriptor bounds were validated above.
        if !unsafe { range_is_owned(mm, start, len) } {
            return Err(HandoffError::BadMemoryMap);
        }
    }

    // ---- ACPI ------------------------------------------------------------
    //
    // The only ABI invariant is that the presence flag and the pointer agree.
    // *Alignment* is deliberately not checked: the ACPI specification requires
    // a 16-byte-aligned RSDP only for the legacy search window
    // (EBDA/0xE0000..0xFFFFF). An RSDP found through the UEFI configuration
    // table may be anywhere — OVMF reports 0xFB7E014 — and rejecting it would
    // fail every real boot over a rule the specification does not state.
    if info.acpi_rsdp_present == 1 {
        if info.acpi_rsdp == 0 {
            return Err(HandoffError::BadAcpi);
        }
    } else if info.acpi_rsdp != 0 {
        return Err(HandoffError::BadAcpi);
    }

    // ---- framebuffer -----------------------------------------------------
    if info.framebuffer_present == 1 {
        if !info.framebuffer.is_usable() {
            return Err(HandoffError::BadFramebuffer);
        }
    } else if info.framebuffer != crate::handoff::FramebufferInfo::NONE {
        return Err(HandoffError::BadFramebuffer);
    }

    // ---- kernel image ----------------------------------------------------
    let k = &info.kernel;
    let image_end = k
        .load_address
        .checked_add(k.image_size)
        .ok_or(HandoffError::BadKernelImage)?;
    if k.image_size == 0
        || k.image_size > elf::KERNEL_WINDOW_SIZE
        || !k.load_address.is_multiple_of(elf::PAGE_SIZE)
        || !k.image_size.is_multiple_of(elf::PAGE_SIZE)
        || k.entry != k.entry_phys
        || k.reserved0 != 0
        || k.reserved1 != 0
        || k.reserved2 != 0
        || image_end > elf::KERNEL_LOAD_BASE + elf::KERNEL_WINDOW_SIZE
    {
        return Err(HandoffError::BadKernelImage);
    }
    // SAFETY: descriptor bounds were validated above.
    if !unsafe { range_is_owned(mm, k.load_address, k.image_size) } {
        return Err(HandoffError::BadKernelImage);
    }
    if k.entry < k.load_address || k.entry >= image_end {
        return Err(HandoffError::BadEntry);
    }
    if k.image_sha256 == [0u8; SHA256_SIZE] {
        return Err(HandoffError::BadHash);
    }

    // ---- stack -----------------------------------------------------------
    let stack_bottom = k
        .stack_top
        .checked_sub(k.stack_size)
        .ok_or(HandoffError::BadStack)?;
    if k.stack_size < MIN_STACK_SIZE
        || !k.stack_top.is_multiple_of(16)
        || !stack_bottom.is_multiple_of(elf::PAGE_SIZE)
        || stack_bottom < elf::KERNEL_STACK_BASE
        || k.stack_top > elf::KERNEL_STACK_BASE + elf::KERNEL_STACK_SIZE
        // SAFETY: descriptor bounds were validated above.
        || !unsafe { range_is_owned(mm, stack_bottom, k.stack_size) }
    {
        return Err(HandoffError::BadStack);
    }

    // ---- segments --------------------------------------------------------
    let seg_bytes = (elf::LOADER_MAX_SEGMENTS * core::mem::size_of::<SegmentRecord>()) as u64;
    let seg_end = k
        .segments
        .checked_add(seg_bytes)
        .ok_or(HandoffError::BadSegments)?;
    if !k.segments.is_multiple_of(8)
        || k.segments < arena_start
        || seg_end > arena_end
        || k.mapped_pages == 0
        || k.mapped_pages > MAX_MAPPED_PAGES
    {
        return Err(HandoffError::BadSegments);
    }
    let mut entry_ok = false;
    let mut any = false;
    let mut ranges = [(0u64, 0u64); elf::LOADER_MAX_SEGMENTS];
    let mut ranges_n = 0usize;
    let mut cursor = k.segments as usize;
    for _ in 0..elf::LOADER_MAX_SEGMENTS {
        // SAFETY: the record array lies inside the identity-mapped loader
        // arena bounds-checked above; the kernel owns that memory.
        let s = unsafe { core::ptr::read(cursor as *const SegmentRecord) };
        cursor += core::mem::size_of::<SegmentRecord>();
        if s.mem_size == 0 {
            continue;
        }
        any = true;
        let send = s
            .virtual_start
            .checked_add(s.mem_size)
            .ok_or(HandoffError::BadSegments)?;
        if s.physical_start != s.virtual_start
            || !s.virtual_start.is_multiple_of(elf::PAGE_SIZE)
            || !s.mem_size.is_multiple_of(elf::PAGE_SIZE)
            || s.virtual_start < k.load_address
            || send > image_end
            || s.reserved != 0
        {
            return Err(HandoffError::BadSegments);
        }
        // Loader contract: records are page-aligned and non-overlapping.
        for &(rs, re) in ranges.iter().take(ranges_n) {
            if s.virtual_start < re && send > rs {
                return Err(HandoffError::BadSegments);
            }
        }
        ranges[ranges_n] = (s.virtual_start, send);
        ranges_n += 1;
        if s.virtual_start <= k.entry && k.entry < send {
            if s.flags & 1 == 0 {
                return Err(HandoffError::BadEntry);
            }
            entry_ok = true;
        }
    }
    if !any || !entry_ok {
        return Err(HandoffError::BadSegments);
    }
    // Loader contract: mapped_pages = image window pages + stack pages.
    let expected_pages = (k.image_size / elf::PAGE_SIZE) + (k.stack_size / elf::PAGE_SIZE);
    if k.mapped_pages as u64 != expected_pages {
        return Err(HandoffError::BadSegments);
    }

    Ok(ValidatedHandoff {
        behavior,
        boot_variant: info.boot_variant,
        memory_map_entries: mm.count,
        memory_map_key: mm.key,
        usable_pages,
        framebuffer: info.framebuffer_present == 1,
        acpi_rsdp_present: info.acpi_rsdp_present == 1,
        image_sha256: k.image_sha256,
        usable_top,
    })
}

#[cfg(test)]
mod tests;
