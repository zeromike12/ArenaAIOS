//! Pure UEFI memory-map validation, reservation splitting, and deterministic
//! region-indexed physical frame allocator (host-testable, `#![forbid(unsafe_code)]`).
//!
//! # Design summary (ADR-0008)
//!
//! * Only verified `EfiConventionalMemory` (`type_id == 7`) descriptors within
//!   the CPU's architectural physical address width (`MAXPHYSADDR`) are eligible
//!   for management. All other UEFI types (`EfiLoader*`, `EfiBootServices*`,
//!   `EfiRuntimeServices*`, `EfiACPI*`, `EfiMemoryMappedIO*`, reserved) remain
//!   permanently unallocatable in P02 — never reclaimed automatically merely
//!   because `ExitBootServices` completed.
//! * Explicit reservations (page 0, kernel image, segments, initial stack,
//!   `BootInfo`, loader arena, GDT/TSS/IDT/IST1, ACPI, framebuffer, active
//!   inherited firmware page tables, and allocator metadata frames) are
//!   subtracted/locked so they can never be allocated and attempting to free
//!   them returns [`FrameError::ReservedFrame`].
//! * Physical address holes consume zero bitmap storage because the metadata
//!   buffer (`reserved_bits` + `allocated_bits` + 1-byte per-frame
//!   [`FrameMapState`] table = 320 KiB per 1 GiB of usable RAM) indexes only
//!   the coalesced usable regions.
//! * Complexity: `alloc_frame` is O(1) amortized / O(N/64) worst-case
//!   deterministic word scan; `free_frame` is O(log R) region binary search +
//!   O(1) bitmap and mapping-state check.

use arena_abi::elf::PAGE_SIZE;
use arena_abi::handoff::MemoryDescriptor;
use arena_abi::validate::MEMORY_TYPE_CONVENTIONAL;

/// Shift for 4 KiB physical page frames (`log2(4096)`).
pub const PAGE_SHIFT: u32 = 12;

/// Minimum x86-64 architectural `MAXPHYSADDR` width accepted (36 bits = 64 GiB).
pub const MIN_PHYS_ADDR_BITS: u8 = 36;

/// Maximum x86-64 architectural `MAXPHYSADDR` width accepted (52 bits = 4 PiB).
pub const MAX_PHYS_ADDR_BITS: u8 = 52;

/// Maximum number of disjoint coalesced usable RAM spans tracked by
/// [`FrameTracker`].
///
/// Firmware maps are capped at `MAX_MEMORY_MAP_ENTRIES = 1024`, and most
/// descriptors are non-conventional or coalesce into contiguous spans.
/// Individual frame reservations (such as active inherited firmware page-table
/// frames) mark `reserved_bits` in place without splitting regions.
pub const MAX_USABLE_REGIONS: usize = 256;

/// A half-open physical byte range `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysRange {
    /// Inclusive physical start byte address.
    pub start: u64,
    /// Exclusive physical end byte address (`end >= start`).
    pub end: u64,
}

impl PhysRange {
    /// Construct a validated half-open range `[start, end)`.
    pub const fn new(start: u64, end: u64) -> Option<Self> {
        if start <= end {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Construct a half-open range `[start, start + len)` with overflow check.
    pub const fn from_len(start: u64, len: u64) -> Option<Self> {
        match start.checked_add(len) {
            Some(end) => Some(Self { start, end }),
            None => None,
        }
    }

    /// Expand `[start, end)` outward to 4 KiB page boundaries, checking for
    /// arithmetic overflow. Empty ranges return `Ok(PhysRange { start: 0, end: 0 })`.
    pub const fn page_aligned(self) -> Result<Self, PhysError> {
        if self.start == self.end {
            return Ok(Self { start: 0, end: 0 });
        }
        let s = self.start & !(PAGE_SIZE - 1);
        let e = match self.end.checked_add(PAGE_SIZE - 1) {
            Some(v) => v & !(PAGE_SIZE - 1),
            None => return Err(PhysError::ArithmeticOverflow),
        };
        Ok(Self { start: s, end: e })
    }

    /// True when the range has zero length.
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }

    /// True when `self` and `other` share at least one byte.
    pub const fn overlaps(self, other: Self) -> bool {
        !self.is_empty() && !other.is_empty() && self.start < other.end && other.start < self.end
    }
}

/// One contiguous, 4 KiB-aligned, non-overlapping span of managed conventional
/// physical frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsableRegion {
    /// First 4 KiB page frame number (`physical_start >> 12`).
    pub base_frame: u64,
    /// Number of contiguous 4 KiB frames in this span (`> 0`).
    pub frame_count: u64,
    /// Starting bit index inside the flat `reserved_bits` and `allocated_bits`
    /// bitmaps.
    pub bit_offset: u64,
}

impl UsableRegion {
    /// Empty sentinel region.
    pub const EMPTY: Self = Self {
        base_frame: 0,
        frame_count: 0,
        bit_offset: 0,
    };

    /// Exclusive ending page frame number (`base_frame + frame_count`).
    pub const fn end_frame(self) -> u64 {
        self.base_frame + self.frame_count
    }

    /// Inclusive physical byte start address.
    pub const fn start_addr(self) -> u64 {
        self.base_frame << PAGE_SHIFT
    }

    /// Exclusive physical byte end address.
    pub const fn end_addr(self) -> u64 {
        self.end_frame() << PAGE_SHIFT
    }
}

/// Errors produced while validating the UEFI memory map or constructing the
/// physical frame allocator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhysError {
    /// CPU `MAXPHYSADDR` width is outside architectural bounds `36..=52`.
    UnsupportedPhysWidth,
    /// Memory map has zero descriptors or zero usable conventional frames.
    NoUsableMemory,
    /// A descriptor has zero pages or an unaligned physical start.
    MalformedDescriptor,
    /// Byte length or end address calculation overflowed `u64`.
    ArithmeticOverflow,
    /// A descriptor or reservation exceeds the CPU's supported physical width.
    ExceedsPhysicalWidth,
    /// Two firmware memory-map descriptors overlap in physical address space.
    OverlappingDescriptors,
    /// Coalesced/split conventional spans exceeded [`MAX_USABLE_REGIONS`].
    TooManyRegions,
    /// Provided metadata bitmap slice is too small for the managed frame count.
    BitmapTooSmall,
    /// No clean contiguous conventional window could hold allocator metadata.
    MetadataPlacementFailed,
}

impl PhysError {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            PhysError::UnsupportedPhysWidth => "unsupported-phys-width",
            PhysError::NoUsableMemory => "no-usable-memory",
            PhysError::MalformedDescriptor => "malformed-descriptor",
            PhysError::ArithmeticOverflow => "arithmetic-overflow",
            PhysError::ExceedsPhysicalWidth => "exceeds-physical-width",
            PhysError::OverlappingDescriptors => "overlapping-descriptors",
            PhysError::TooManyRegions => "too-many-regions",
            PhysError::BitmapTooSmall => "bitmap-too-small",
            PhysError::MetadataPlacementFailed => "metadata-placement-failed",
        }
    }
}

/// Runtime errors returned by physical frame allocation and deallocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// No free physical frames remain.
    OutOfMemory,
    /// Physical address is not 4 KiB aligned.
    Unaligned,
    /// Physical address meets or exceeds the CPU's supported physical limit.
    OutOfPhysicalBounds,
    /// Frame is reserved, non-conventional, page 0, metadata, or unmapped hole.
    ReservedFrame,
    /// Managed frame is already free.
    DoubleFree,
    /// Managed frame is still referenced by at least one live dynamic
    /// non-HHDM virtual mapping and cannot be released or reused yet.
    FrameStillMapped,
    /// Bitmap backing slice was shorter than required.
    BitmapTooSmall,
}

impl FrameError {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            FrameError::OutOfMemory => "out-of-memory",
            FrameError::Unaligned => "unaligned-frame",
            FrameError::OutOfPhysicalBounds => "out-of-physical-bounds",
            FrameError::ReservedFrame => "reserved-frame",
            FrameError::DoubleFree => "double-free",
            FrameError::FrameStillMapped => "frame-still-mapped",
            FrameError::BitmapTooSmall => "bitmap-too-small",
        }
    }
}

/// Maximum number of simultaneous protected (`RO` or `RX`) non-HHDM virtual
/// mappings permitted for one managed physical frame (`1..=126`).
pub const MAX_PROTECTED_ALIASES: u8 = 126;

/// Maximum number of simultaneous shared non-executable (`USER_RW`/`USER_RO`)
/// VMO mappings permitted for one managed physical frame (`1..=126`).
pub const MAX_SHARED_RW_ALIASES: u8 = 126;

/// Base wire offset for [`FrameMapState::SharedRw`] (`0x80..=0xFD` encodes
/// `1..=126` shared non-executable VMO mappings).
const FRAME_MAP_STATE_SHARED_RW_BASE: u8 = 0x7F;

/// Wire encoding for [`FrameMapState::Infrastructure`] (active kernel
/// page-table frames owned by paging infrastructure).
const FRAME_MAP_STATE_INFRASTRUCTURE: u8 = 0xFE;

/// Dynamic non-HHDM virtual mapping ownership state for one managed 4 KiB
/// physical frame (packed as 1 byte per managed frame inside [`FrameTracker`]'s
/// dynamically placed metadata buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameMapState {
    /// Zero dynamic non-HHDM mappings reference this frame; its HHDM slot (if
    /// present) is `RW + NX`.
    Unmapped,
    /// Exactly one dynamic non-HHDM writable (`RW + NX`) mapping references
    /// this frame; no other non-HHDM mapping (neither writable nor protected)
    /// is permitted.
    ExclusiveRw,
    /// `count` (`1..=MAX_SHARED_RW_ALIASES`) live non-executable VMO mappings
    /// (`USER_RW` and/or `USER_RO`, strictly `NX = 1`) reference this frame;
    /// no executable (`RX`) or `ExclusiveRw` mapping is permitted until `count`
    /// reaches 0.
    SharedRw(u8),
    /// `count` (`1..=MAX_PROTECTED_ALIASES`) live non-HHDM protected (`RO` or
    /// `RX`) mappings reference this frame; its HHDM slot MUST remain `RO + NX`
    /// and no writable mapping is permitted until `count` reaches 0.
    Protected(u8),
    /// Active kernel paging-structure frame (PML4, PDPT, PD, or PT) owned by
    /// the kernel memory subsystem. Cannot be mapped as ordinary dynamic
    /// thread/kernel memory or freed while active.
    Infrastructure,
}

impl FrameMapState {
    /// Encode to the 1-byte wire representation stored in the metadata array.
    pub const fn to_u8(self) -> u8 {
        match self {
            FrameMapState::Unmapped => 0,
            FrameMapState::Protected(n) => n,
            FrameMapState::SharedRw(n) => FRAME_MAP_STATE_SHARED_RW_BASE + n,
            FrameMapState::Infrastructure => FRAME_MAP_STATE_INFRASTRUCTURE,
            FrameMapState::ExclusiveRw => 0xFF,
        }
    }

    /// Decode from the 1-byte wire representation stored in the metadata array.
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => FrameMapState::Unmapped,
            1..=MAX_PROTECTED_ALIASES => FrameMapState::Protected(raw),
            0x80..=0xFD => FrameMapState::SharedRw(raw - FRAME_MAP_STATE_SHARED_RW_BASE),
            FRAME_MAP_STATE_INFRASTRUCTURE => FrameMapState::Infrastructure,
            0xFF => FrameMapState::ExclusiveRw,
            // Defensive fallback for reserved wire value 0x7F.
            _ => FrameMapState::Infrastructure,
        }
    }

    /// True when at least one dynamic non-HHDM mapping or active paging
    /// infrastructure owns the frame.
    pub const fn is_mapped(self) -> bool {
        !matches!(self, FrameMapState::Unmapped)
    }
}

/// Current ownership state of one 4 KiB physical frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameState {
    /// Not allocatable (page 0, kernel/loader/firmware/PT/metadata/hole).
    Reserved,
    /// Managed conventional RAM currently free.
    Free,
    /// Managed conventional RAM currently allocated.
    Allocated,
}

/// Summary accounting for diagnostics and verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameStats {
    /// Total 4 KiB frames in the coalesced usable regions (before in-bitmap
    /// reservations).
    pub total_managed_frames: u64,
    /// Frames permanently locked via in-bitmap reservations (e.g. inherited PT
    /// frames and allocator metadata).
    pub reserved_frames: u64,
    /// Dynamically allocated frames currently live.
    pub allocated_frames: u64,
    /// Free allocatable frames currently available.
    pub free_frames: u64,
    /// Number of disjoint coalesced usable RAM spans.
    pub region_count: usize,
    /// Total metadata size in bytes (page-aligned: dual bitmap + per-frame
    /// dynamic mapping-state table).
    pub metadata_bytes: u64,
}

/// Compute the exclusive upper physical address limit (`1 << phys_bits`) after
/// validating `MIN_PHYS_ADDR_BITS <= phys_bits <= MAX_PHYS_ADDR_BITS`.
pub const fn max_phys_addr_for_bits(phys_bits: u8) -> Result<u64, PhysError> {
    if phys_bits < MIN_PHYS_ADDR_BITS || phys_bits > MAX_PHYS_ADDR_BITS {
        return Err(PhysError::UnsupportedPhysWidth);
    }
    Ok(1u64 << phys_bits)
}

/// Compute the page-aligned metadata byte size needed for `total_frames`
/// managed frames: 2 bitmap bits (`reserved_bits` + `allocated_bits`) plus
/// 1 `FrameMapState` byte per frame (`320 KiB` per `1 GiB` of managed RAM).
pub const fn metadata_bytes_for_frames(total_frames: u64) -> Result<u64, PhysError> {
    let words_per_bitmap = total_frames.div_ceil(64);
    let map_state_words = total_frames.div_ceil(8);
    let Some(bitmap_words) = words_per_bitmap.checked_mul(2) else {
        return Err(PhysError::ArithmeticOverflow);
    };
    let Some(total_words) = bitmap_words.checked_add(map_state_words) else {
        return Err(PhysError::ArithmeticOverflow);
    };
    let Some(raw_bytes) = total_words.checked_mul(8) else {
        return Err(PhysError::ArithmeticOverflow);
    };
    if raw_bytes == 0 {
        return Ok(PAGE_SIZE);
    }
    match raw_bytes.checked_add(PAGE_SIZE - 1) {
        Some(v) => Ok(v & !(PAGE_SIZE - 1)),
        None => Err(PhysError::ArithmeticOverflow),
    }
}

/// Pure, allocation-free tracker for physical RAM regions and dual-bitmap state.
///
/// The backing bitmap slice (`&[u64]` / `&mut [u64]`) is passed explicitly to
/// operations so the runtime can place the bitmap in dynamically chosen
/// conventional RAM and re-base its virtual pointer from identity mapping to
/// the higher-half direct map upon `CR3` activation without unsafe
/// self-references.
#[derive(Clone, Debug)]
pub struct FrameTracker {
    regions: [UsableRegion; MAX_USABLE_REGIONS],
    region_count: usize,
    total_frames: u64,
    reserved_frames: u64,
    allocated_frames: u64,
    words_per_bitmap: usize,
    map_state_words: usize,
    max_phys_addr: u64,
    cursor_region: usize,
    cursor_word: usize,
}

impl FrameTracker {
    /// Validate a UEFI memory map slice, subtract explicit `reservations`
    /// (always including page 0), coalesce adjacent conventional regions, and
    /// build a [`FrameTracker`].
    ///
    /// Fails closed on malformed descriptors, arithmetic overflow, descriptors
    /// exceeding `max_phys_bits`, or overlapping firmware descriptors.
    pub fn from_memory_map(
        descriptors: &[MemoryDescriptor],
        reservations: &[PhysRange],
        max_phys_bits: u8,
    ) -> Result<Self, PhysError> {
        Self::from_descriptor_fn(
            descriptors.len(),
            |i| descriptors[i],
            reservations,
            max_phys_bits,
        )
    }

    /// Allocation-free variant of [`Self::from_memory_map`] reading `count`
    /// descriptors via `get(index)` (for UEFI memory maps whose runtime stride
    /// `descriptor_size` may exceed `size_of::<MemoryDescriptor>()`).
    pub fn from_descriptor_fn(
        count: usize,
        get: impl Fn(usize) -> MemoryDescriptor,
        reservations: &[PhysRange],
        max_phys_bits: u8,
    ) -> Result<Self, PhysError> {
        let max_phys_addr = max_phys_addr_for_bits(max_phys_bits)?;
        if count == 0 {
            return Err(PhysError::NoUsableMemory);
        }

        // 1. Validate every descriptor and verify pairwise non-overlap.
        // Descriptors are bounded by MAX_MEMORY_MAP_ENTRIES (1024), so an
        // allocation-free O(N^2) check over validated [start, end) ranges is
        // tiny (< 100 us) and makes no ordering assumption about firmware.
        let mut conv = [PhysRange { start: 0, end: 0 }; MAX_USABLE_REGIONS];
        let mut conv_count = 0usize;

        for i in 0..count {
            let d = get(i);
            let (start_i, end_i) = validate_descriptor(&d, max_phys_addr)?;
            for j in (i + 1)..count {
                let other = get(j);
                let (start_j, end_j) = validate_descriptor(&other, max_phys_addr)?;
                if start_i < end_j && start_j < end_i {
                    return Err(PhysError::OverlappingDescriptors);
                }
            }
            if d.type_id == MEMORY_TYPE_CONVENTIONAL {
                if conv_count >= MAX_USABLE_REGIONS {
                    return Err(PhysError::TooManyRegions);
                }
                conv[conv_count] = PhysRange {
                    start: start_i,
                    end: end_i,
                };
                conv_count += 1;
            }
        }

        if conv_count == 0 {
            return Err(PhysError::NoUsableMemory);
        }

        // 2. Sort conventional ranges by start address and coalesce contiguous
        // spans so adjacent EfiConventionalMemory descriptors form one region.
        sort_ranges(&mut conv[..conv_count]);
        conv_count = coalesce_ranges(&mut conv, conv_count);

        // 3. Always subtract page zero (`0x0..0x1000`) plus every caller
        // reservation (splitting regions cleanly around interior reservations).
        subtract_range_from_list(
            &mut conv,
            &mut conv_count,
            PhysRange {
                start: 0,
                end: PAGE_SIZE,
            },
        )?;
        for &res in reservations {
            let aligned = res.page_aligned()?;
            if aligned.is_empty() {
                continue;
            }
            if aligned.end > max_phys_addr {
                return Err(PhysError::ExceedsPhysicalWidth);
            }
            subtract_range_from_list(&mut conv, &mut conv_count, aligned)?;
        }

        if conv_count == 0 {
            return Err(PhysError::NoUsableMemory);
        }

        // 4. Build indexed UsableRegion table and compute metadata geometry.
        let mut regions = [UsableRegion::EMPTY; MAX_USABLE_REGIONS];
        let mut total_frames = 0u64;
        for i in 0..conv_count {
            let r = conv[i];
            let base_frame = r.start >> PAGE_SHIFT;
            let frame_count = (r.end - r.start) >> PAGE_SHIFT;
            let bit_offset = total_frames;
            total_frames = total_frames
                .checked_add(frame_count)
                .ok_or(PhysError::ArithmeticOverflow)?;
            regions[i] = UsableRegion {
                base_frame,
                frame_count,
                bit_offset,
            };
        }

        let words_per_bitmap = usize::try_from(total_frames.div_ceil(64))
            .map_err(|_| PhysError::ArithmeticOverflow)?;
        let map_state_words =
            usize::try_from(total_frames.div_ceil(8)).map_err(|_| PhysError::ArithmeticOverflow)?;
        // Verify metadata byte computation does not overflow.
        let _ = metadata_bytes_for_frames(total_frames)?;

        Ok(Self {
            regions,
            region_count: conv_count,
            total_frames,
            reserved_frames: 0,
            allocated_frames: 0,
            words_per_bitmap,
            map_state_words,
            max_phys_addr,
            cursor_region: 0,
            cursor_word: 0,
        })
    }

    /// Number of `u64` words required in the backing metadata buffer
    /// (`reserved_bits`, `allocated_bits`, then packed per-frame
    /// [`FrameMapState`] bytes).
    pub const fn required_bitmap_words(&self) -> usize {
        self.words_per_bitmap * 2 + self.map_state_words
    }

    /// Page-aligned metadata size in bytes required for the dual bitmap plus
    /// per-frame dynamic mapping-state table.
    pub const fn metadata_bytes(&self) -> u64 {
        let raw = (self.required_bitmap_words() as u64) * 8;
        if raw == 0 {
            PAGE_SIZE
        } else {
            (raw + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
        }
    }

    /// Number of 4 KiB pages required for the dual bitmap.
    pub const fn metadata_pages(&self) -> u64 {
        self.metadata_bytes() >> PAGE_SHIFT
    }

    /// Exclusive physical address upper bound enforced by this tracker.
    pub const fn max_phys_addr(&self) -> u64 {
        self.max_phys_addr
    }

    /// Slice of coalesced, sorted, disjoint usable RAM regions.
    pub fn regions(&self) -> &[UsableRegion] {
        &self.regions[..self.region_count]
    }

    /// Current frame accounting snapshot.
    pub const fn stats(&self) -> FrameStats {
        let used = self.reserved_frames + self.allocated_frames;
        let free = self.total_frames.saturating_sub(used);
        FrameStats {
            total_managed_frames: self.total_frames,
            reserved_frames: self.reserved_frames,
            allocated_frames: self.allocated_frames,
            free_frames: free,
            region_count: self.region_count,
            metadata_bytes: self.metadata_bytes(),
        }
    }

    /// Find the lowest 4 KiB-aligned contiguous window of `page_count` frames
    /// inside a usable region for which `is_forbidden(start, end)` returns
    /// `false`.
    ///
    /// Used during bootstrap before the bitmap exists to place the bitmap
    /// itself without overlapping any active inherited firmware page-table
    /// frame.
    pub fn find_bootstrap_window(
        &self,
        page_count: u64,
        mut is_forbidden: impl FnMut(u64, u64) -> bool,
    ) -> Result<u64, PhysError> {
        if page_count == 0 {
            return Err(PhysError::MetadataPlacementFailed);
        }
        let needed_bytes = page_count
            .checked_mul(PAGE_SIZE)
            .ok_or(PhysError::ArithmeticOverflow)?;
        for r in self.regions() {
            if r.frame_count < page_count {
                continue;
            }
            let mut run_start = r.base_frame;
            let mut run_len = 0u64;
            for f in r.base_frame..r.end_frame() {
                let p_start = f << PAGE_SHIFT;
                let p_end = p_start + PAGE_SIZE;
                if is_forbidden(p_start, p_end) {
                    run_start = f + 1;
                    run_len = 0;
                    continue;
                }
                if run_len == 0 {
                    run_start = f;
                }
                run_len += 1;
                if run_len == page_count {
                    let cand_start = run_start << PAGE_SHIFT;
                    let cand_end = cand_start
                        .checked_add(needed_bytes)
                        .ok_or(PhysError::ArithmeticOverflow)?;
                    if !is_forbidden(cand_start, cand_end) {
                        return Ok(cand_start);
                    }
                    run_start = f + 1;
                    run_len = 0;
                }
            }
        }
        Err(PhysError::MetadataPlacementFailed)
    }

    /// Permanently lock a single 4 KiB physical frame inside the bitmap so it
    /// can never be allocated and freeing it returns
    /// [`FrameError::ReservedFrame`].
    ///
    /// If `phys` already lies outside the managed usable regions (for example
    /// inside `EfiBootServicesData` or `EfiLoaderData`), this is a safe no-op
    /// because unmanaged frames are inherently reserved.
    pub fn reserve_frame(&mut self, bitmap: &mut [u64], phys: u64) -> Result<(), PhysError> {
        if bitmap.len() < self.required_bitmap_words() {
            return Err(PhysError::BitmapTooSmall);
        }
        if !phys.is_multiple_of(PAGE_SIZE) || phys >= self.max_phys_addr {
            return Err(PhysError::ExceedsPhysicalWidth);
        }
        let frame = phys >> PAGE_SHIFT;
        let Some(bit_idx) = self.frame_to_bit(frame) else {
            return Ok(());
        };
        let word = (bit_idx / 64) as usize;
        let mask = 1u64 << (bit_idx % 64);
        let res_off = word;
        let alloc_off = self.words_per_bitmap + word;
        let was_reserved = (bitmap[res_off] & mask) != 0;
        let was_allocated = (bitmap[alloc_off] & mask) != 0;
        if !was_reserved {
            bitmap[res_off] |= mask;
            self.reserved_frames += 1;
            if was_allocated {
                bitmap[alloc_off] &= !mask;
                self.allocated_frames -= 1;
            }
        }
        Ok(())
    }

    /// Permanently lock every 4 KiB frame intersecting `[start, end)` in the
    /// bitmap.
    pub fn reserve_range(
        &mut self,
        bitmap: &mut [u64],
        start: u64,
        end: u64,
    ) -> Result<(), PhysError> {
        if bitmap.len() < self.required_bitmap_words() {
            return Err(PhysError::BitmapTooSmall);
        }
        let Some(raw) = PhysRange::new(start, end) else {
            return Err(PhysError::MalformedDescriptor);
        };
        let aligned = raw.page_aligned()?;
        if aligned.is_empty() {
            return Ok(());
        }
        if aligned.end > self.max_phys_addr {
            return Err(PhysError::ExceedsPhysicalWidth);
        }
        let req_start_f = aligned.start >> PAGE_SHIFT;
        let req_end_f = aligned.end >> PAGE_SHIFT;

        for i in 0..self.region_count {
            let r = self.regions[i];
            let r_start = r.base_frame;
            let r_end = r.end_frame();
            if req_end_f <= r_start || req_start_f >= r_end {
                continue;
            }
            let ov_start = req_start_f.max(r_start);
            let ov_end = req_end_f.min(r_end);
            for f in ov_start..ov_end {
                let bit_idx = r.bit_offset + (f - r.base_frame);
                let word = (bit_idx / 64) as usize;
                let mask = 1u64 << (bit_idx % 64);
                let res_off = word;
                let alloc_off = self.words_per_bitmap + word;
                let was_reserved = (bitmap[res_off] & mask) != 0;
                let was_allocated = (bitmap[alloc_off] & mask) != 0;
                if !was_reserved {
                    bitmap[res_off] |= mask;
                    self.reserved_frames += 1;
                    if was_allocated {
                        bitmap[alloc_off] &= !mask;
                        self.allocated_frames -= 1;
                    }
                }
            }
        }
        Ok(())
    }

    /// Deterministically allocate one 4 KiB physical frame.
    ///
    /// Callers in the kernel runtime MUST zero the returned 4 KiB frame before
    /// handing it to any consumer (`AGENTS.md` #8).
    pub fn alloc_frame(&mut self, bitmap: &mut [u64]) -> Result<u64, FrameError> {
        if bitmap.len() < self.required_bitmap_words() {
            return Err(FrameError::BitmapTooSmall);
        }
        if self.region_count == 0
            || self.reserved_frames + self.allocated_frames >= self.total_frames
        {
            return Err(FrameError::OutOfMemory);
        }

        // Scan starting at the rolling cursor and wrap at most once across all
        // usable regions.
        for pass in 0..2 {
            let start_reg = if pass == 0 { self.cursor_region } else { 0 };
            let end_reg = if pass == 0 {
                self.region_count
            } else {
                (self.cursor_region + 1).min(self.region_count)
            };

            for reg_idx in start_reg..end_reg {
                let r = self.regions[reg_idx];
                let first_bit = r.bit_offset;
                let last_bit = r.bit_offset + r.frame_count; // exclusive
                let first_word = (first_bit / 64) as usize;
                let last_word = last_bit.div_ceil(64) as usize;

                let scan_start_word = if pass == 0 && reg_idx == self.cursor_region {
                    self.cursor_word.clamp(first_word, last_word)
                } else {
                    first_word
                };

                for word in scan_start_word..last_word {
                    let word_bit_base = (word as u64) * 64;
                    let valid_mask = valid_bit_mask_for_word(word_bit_base, first_bit, last_bit);
                    let used = bitmap[word] | bitmap[self.words_per_bitmap + word];
                    let free_bits = (!used) & valid_mask;
                    if free_bits != 0 {
                        let bit_in_word = free_bits.trailing_zeros() as u64;
                        let bit_idx = word_bit_base + bit_in_word;
                        let frame = r.base_frame + (bit_idx - first_bit);
                        bitmap[self.words_per_bitmap + word] |= 1u64 << bit_in_word;
                        self.allocated_frames += 1;
                        self.cursor_region = reg_idx;
                        self.cursor_word = word;
                        return Ok(frame << PAGE_SHIFT);
                    }
                }
            }
        }

        Err(FrameError::OutOfMemory)
    }

    /// Release a previously allocated 4 KiB physical frame.
    ///
    /// Rejects unaligned addresses, out-of-bounds addresses, page 0, reserved
    /// or unmanaged frames, and double frees.
    pub fn free_frame(&mut self, bitmap: &mut [u64], phys: u64) -> Result<(), FrameError> {
        if bitmap.len() < self.required_bitmap_words() {
            return Err(FrameError::BitmapTooSmall);
        }
        if !phys.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        if phys == 0 {
            return Err(FrameError::ReservedFrame);
        }
        if phys >= self.max_phys_addr {
            return Err(FrameError::OutOfPhysicalBounds);
        }
        let frame = phys >> PAGE_SHIFT;
        let Some((reg_idx, bit_idx)) = self.find_region_and_bit(frame) else {
            return Err(FrameError::ReservedFrame);
        };
        let word = (bit_idx / 64) as usize;
        let mask = 1u64 << (bit_idx % 64);
        if (bitmap[word] & mask) != 0 {
            return Err(FrameError::ReservedFrame);
        }
        let alloc_off = self.words_per_bitmap + word;
        if (bitmap[alloc_off] & mask) == 0 {
            return Err(FrameError::DoubleFree);
        }
        if self.read_map_state_at(bitmap, bit_idx).is_mapped() {
            return Err(FrameError::FrameStillMapped);
        }
        bitmap[alloc_off] &= !mask;
        self.allocated_frames -= 1;
        if reg_idx < self.cursor_region
            || (reg_idx == self.cursor_region && word < self.cursor_word)
        {
            self.cursor_region = reg_idx;
            self.cursor_word = word;
        }
        Ok(())
    }

    /// Read the dynamic non-HHDM mapping state for a managed 4 KiB frame.
    ///
    /// Returns `None` if `phys` is unaligned, out-of-bounds, or outside the
    /// managed usable regions (for example kernel image, stack, `BootInfo`,
    /// ACPI, framebuffer, or MMIO).
    pub fn frame_map_state(&self, bitmap: &[u64], phys: u64) -> Option<FrameMapState> {
        if !phys.is_multiple_of(PAGE_SIZE)
            || phys == 0
            || phys >= self.max_phys_addr
            || bitmap.len() < self.required_bitmap_words()
        {
            return None;
        }
        let bit_idx = self.frame_to_bit(phys >> PAGE_SHIFT)?;
        Some(self.read_map_state_at(bitmap, bit_idx))
    }

    /// Update the dynamic non-HHDM mapping state for a managed 4 KiB frame.
    pub fn set_frame_map_state(
        &self,
        bitmap: &mut [u64],
        phys: u64,
        state: FrameMapState,
    ) -> Result<(), FrameError> {
        if bitmap.len() < self.required_bitmap_words() {
            return Err(FrameError::BitmapTooSmall);
        }
        if let FrameMapState::Protected(n) = state {
            if n == 0 || n > MAX_PROTECTED_ALIASES {
                return Err(FrameError::ReservedFrame);
            }
        }
        if !phys.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        if phys == 0 {
            return Err(FrameError::ReservedFrame);
        }
        if phys >= self.max_phys_addr {
            return Err(FrameError::OutOfPhysicalBounds);
        }
        let Some(bit_idx) = self.frame_to_bit(phys >> PAGE_SHIFT) else {
            return Err(FrameError::ReservedFrame);
        };
        let word_idx = self.words_per_bitmap * 2 + (bit_idx / 8) as usize;
        let shift = ((bit_idx % 8) * 8) as u32;
        bitmap[word_idx] =
            (bitmap[word_idx] & !(0xFFu64 << shift)) | ((state.to_u8() as u64) << shift);
        Ok(())
    }

    /// Mark an exclusively allocated, unmapped frame as active paging
    /// infrastructure (`FrameMapState::Infrastructure`).
    ///
    /// Prevents the frame from being mapped through ordinary dynamic mapping
    /// interfaces or freed while active.
    pub fn mark_infrastructure_frame(
        &self,
        bitmap: &mut [u64],
        phys: u64,
    ) -> Result<(), FrameError> {
        if self.frame_state(bitmap, phys) != FrameState::Allocated {
            return Err(FrameError::ReservedFrame);
        }
        match self.frame_map_state(bitmap, phys) {
            Some(FrameMapState::Unmapped) => {
                self.set_frame_map_state(bitmap, phys, FrameMapState::Infrastructure)
            }
            Some(_) => Err(FrameError::FrameStillMapped),
            None => Err(FrameError::ReservedFrame),
        }
    }

    /// Reclaim a paging-structure frame previously marked
    /// [`FrameMapState::Infrastructure`] after all page-table references to it
    /// have been detached.
    ///
    /// Preserves the P03 invariant that ordinary [`Self::free_frame`] rejects
    /// `Infrastructure` frames while permitting explicit user address-space
    /// teardown to reclaim unreferenced user page-table frames without leaks.
    /// Rejects non-`Infrastructure` frames (`Unmapped`, `ExclusiveRw`,
    /// `Protected(_)`) with [`FrameError::FrameStillMapped`].
    pub fn free_infrastructure_frame(
        &mut self,
        bitmap: &mut [u64],
        phys: u64,
    ) -> Result<(), FrameError> {
        if bitmap.len() < self.required_bitmap_words() {
            return Err(FrameError::BitmapTooSmall);
        }
        if !phys.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::Unaligned);
        }
        if phys == 0 {
            return Err(FrameError::ReservedFrame);
        }
        if phys >= self.max_phys_addr {
            return Err(FrameError::OutOfPhysicalBounds);
        }
        let frame = phys >> PAGE_SHIFT;
        let Some((reg_idx, bit_idx)) = self.find_region_and_bit(frame) else {
            return Err(FrameError::ReservedFrame);
        };
        let word = (bit_idx / 64) as usize;
        let mask = 1u64 << (bit_idx % 64);
        if (bitmap[word] & mask) != 0 {
            return Err(FrameError::ReservedFrame);
        }
        let alloc_off = self.words_per_bitmap + word;
        if (bitmap[alloc_off] & mask) == 0 {
            return Err(FrameError::DoubleFree);
        }
        if self.read_map_state_at(bitmap, bit_idx) != FrameMapState::Infrastructure {
            return Err(FrameError::FrameStillMapped);
        }
        self.write_map_state_at(bitmap, bit_idx, FrameMapState::Unmapped);
        bitmap[alloc_off] &= !mask;
        self.allocated_frames -= 1;
        if reg_idx < self.cursor_region
            || (reg_idx == self.cursor_region && word < self.cursor_word)
        {
            self.cursor_region = reg_idx;
            self.cursor_word = word;
        }
        Ok(())
    }

    fn read_map_state_at(&self, bitmap: &[u64], bit_idx: u64) -> FrameMapState {
        let word_idx = self.words_per_bitmap * 2 + (bit_idx / 8) as usize;
        let shift = ((bit_idx % 8) * 8) as u32;
        let raw = ((bitmap[word_idx] >> shift) & 0xFF) as u8;
        FrameMapState::from_u8(raw)
    }

    fn write_map_state_at(&self, bitmap: &mut [u64], bit_idx: u64, state: FrameMapState) {
        let word_idx = self.words_per_bitmap * 2 + (bit_idx / 8) as usize;
        let shift = ((bit_idx % 8) * 8) as u32;
        bitmap[word_idx] =
            (bitmap[word_idx] & !(0xFFu64 << shift)) | ((state.to_u8() as u64) << shift);
    }

    /// Inspect the ownership state of one 4 KiB-aligned physical address.
    pub fn frame_state(&self, bitmap: &[u64], phys: u64) -> FrameState {
        if !phys.is_multiple_of(PAGE_SIZE)
            || phys == 0
            || phys >= self.max_phys_addr
            || bitmap.len() < self.required_bitmap_words()
        {
            return FrameState::Reserved;
        }
        let frame = phys >> PAGE_SHIFT;
        let Some(bit_idx) = self.frame_to_bit(frame) else {
            return FrameState::Reserved;
        };
        let word = (bit_idx / 64) as usize;
        let mask = 1u64 << (bit_idx % 64);
        if (bitmap[word] & mask) != 0 {
            FrameState::Reserved
        } else if (bitmap[self.words_per_bitmap + word] & mask) != 0 {
            FrameState::Allocated
        } else {
            FrameState::Free
        }
    }

    /// True if `phys` belongs to one of the managed usable regions (including
    /// frames that may be locked via in-bitmap reservations).
    pub fn is_in_usable_regions(&self, phys: u64) -> bool {
        if !phys.is_multiple_of(PAGE_SIZE) || phys == 0 || phys >= self.max_phys_addr {
            return false;
        }
        self.frame_to_bit(phys >> PAGE_SHIFT).is_some()
    }

    fn frame_to_bit(&self, frame: u64) -> Option<u64> {
        self.find_region_and_bit(frame).map(|(_, b)| b)
    }

    fn find_region_and_bit(&self, frame: u64) -> Option<(usize, u64)> {
        let mut lo = 0usize;
        let mut hi = self.region_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let r = self.regions[mid];
            if frame < r.base_frame {
                hi = mid;
            } else if frame >= r.end_frame() {
                lo = mid + 1;
            } else {
                return Some((mid, r.bit_offset + (frame - r.base_frame)));
            }
        }
        None
    }
}

fn validate_descriptor(d: &MemoryDescriptor, max_phys_addr: u64) -> Result<(u64, u64), PhysError> {
    if d.number_of_pages == 0 || !d.physical_start.is_multiple_of(PAGE_SIZE) {
        return Err(PhysError::MalformedDescriptor);
    }
    let bytes = d
        .number_of_pages
        .checked_mul(PAGE_SIZE)
        .ok_or(PhysError::ArithmeticOverflow)?;
    let end = d
        .physical_start
        .checked_add(bytes)
        .ok_or(PhysError::ArithmeticOverflow)?;
    if end > max_phys_addr {
        return Err(PhysError::ExceedsPhysicalWidth);
    }
    Ok((d.physical_start, end))
}

fn sort_ranges(ranges: &mut [PhysRange]) {
    // Simple deterministic insertion sort (N <= MAX_USABLE_REGIONS).
    for i in 1..ranges.len() {
        let key = ranges[i];
        let mut j = i;
        while j > 0 && ranges[j - 1].start > key.start {
            ranges[j] = ranges[j - 1];
            j -= 1;
        }
        ranges[j] = key;
    }
}

fn coalesce_ranges(ranges: &mut [PhysRange; MAX_USABLE_REGIONS], count: usize) -> usize {
    if count <= 1 {
        return count;
    }
    let mut out = 0usize;
    for i in 1..count {
        if ranges[out].end == ranges[i].start {
            ranges[out].end = ranges[i].end;
        } else {
            out += 1;
            ranges[out] = ranges[i];
        }
    }
    out + 1
}

fn subtract_range_from_list(
    ranges: &mut [PhysRange; MAX_USABLE_REGIONS],
    count: &mut usize,
    res: PhysRange,
) -> Result<(), PhysError> {
    if res.is_empty() {
        return Ok(());
    }
    let mut next = [PhysRange { start: 0, end: 0 }; MAX_USABLE_REGIONS];
    let mut next_count = 0usize;

    for r in ranges.iter().take(*count) {
        if !r.overlaps(res) {
            if next_count >= MAX_USABLE_REGIONS {
                return Err(PhysError::TooManyRegions);
            }
            next[next_count] = *r;
            next_count += 1;
            continue;
        }
        // Left remainder `[r.start, res.start)`.
        if r.start < res.start {
            if next_count >= MAX_USABLE_REGIONS {
                return Err(PhysError::TooManyRegions);
            }
            next[next_count] = PhysRange {
                start: r.start,
                end: res.start,
            };
            next_count += 1;
        }
        // Right remainder `[res.end, r.end)`.
        if res.end < r.end {
            if next_count >= MAX_USABLE_REGIONS {
                return Err(PhysError::TooManyRegions);
            }
            next[next_count] = PhysRange {
                start: res.end,
                end: r.end,
            };
            next_count += 1;
        }
    }

    *ranges = next;
    *count = next_count;
    Ok(())
}

const fn valid_bit_mask_for_word(word_bit_base: u64, first_bit: u64, last_bit: u64) -> u64 {
    let lo = first_bit.saturating_sub(word_bit_base);
    let hi = if last_bit < word_bit_base + 64 {
        last_bit - word_bit_base
    } else {
        64
    };
    if hi <= lo {
        return 0;
    }
    let width = hi - lo;
    let bits = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    bits << lo
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(type_id: u32, start: u64, pages: u64) -> MemoryDescriptor {
        MemoryDescriptor {
            type_id,
            physical_start: start,
            virtual_start: start,
            number_of_pages: pages,
            attribute: 0,
        }
    }

    #[test]
    fn validates_map_excludes_non_conventional_and_splits_reservations() {
        let map = [
            // Conventional starting at 0 (page 0 must be auto-subtracted).
            desc(MEMORY_TYPE_CONVENTIONAL, 0x0, 10),
            // BootServicesData (type 4) must never be managed or reclaimed.
            desc(4, 0xA000, 4),
            // Two contiguous conventional spans that must coalesce.
            desc(MEMORY_TYPE_CONVENTIONAL, 0x10_0000, 16),
            desc(MEMORY_TYPE_CONVENTIONAL, 0x11_0000, 16),
            // LoaderData (type 2) stays unmanaged.
            desc(2, 0x20_0000, 8),
        ];
        // Interior reservation splitting [0x10_0000, 0x12_0000) into two pieces,
        // with unaligned bounds that must round outward to page boundaries.
        let res = [PhysRange::new(0x10_4123, 0x10_6001).unwrap()];

        let tracker = FrameTracker::from_memory_map(&map, &res, 40).unwrap();
        let regs = tracker.regions();
        assert_eq!(regs.len(), 3);
        // [0x1000, 0xA000) = 9 frames (page 0 stripped)
        assert_eq!(regs[0].start_addr(), 0x1000);
        assert_eq!(regs[0].end_addr(), 0xA000);
        assert_eq!(regs[0].frame_count, 9);
        // [0x10_0000, 0x10_4000) = 4 frames
        assert_eq!(regs[1].start_addr(), 0x10_0000);
        assert_eq!(regs[1].end_addr(), 0x10_4000);
        // [0x10_7000, 0x12_0000) = 25 frames (0x10_4000..0x10_7000 subtracted)
        assert_eq!(regs[2].start_addr(), 0x10_7000);
        assert_eq!(regs[2].end_addr(), 0x12_0000);
        assert_eq!(tracker.stats().total_managed_frames, 9 + 4 + 25);
        assert!(!tracker.is_in_usable_regions(0x0));
        assert!(!tracker.is_in_usable_regions(0xA000));
        assert!(!tracker.is_in_usable_regions(0x10_5000));
        assert!(!tracker.is_in_usable_regions(0x20_0000));
    }

    #[test]
    fn rejects_malformed_overflowing_overlapping_and_out_of_width_maps() {
        // Unsupported CPU physical address width.
        let good = [desc(MEMORY_TYPE_CONVENTIONAL, 0x10_0000, 4)];
        assert_eq!(
            FrameTracker::from_memory_map(&good, &[], 32).unwrap_err(),
            PhysError::UnsupportedPhysWidth
        );
        assert_eq!(
            FrameTracker::from_memory_map(&good, &[], 53).unwrap_err(),
            PhysError::UnsupportedPhysWidth
        );

        // Empty map / no conventional memory.
        assert_eq!(
            FrameTracker::from_memory_map(&[], &[], 40).unwrap_err(),
            PhysError::NoUsableMemory
        );
        assert_eq!(
            FrameTracker::from_memory_map(&[desc(4, 0x1000, 4)], &[], 40).unwrap_err(),
            PhysError::NoUsableMemory
        );

        // Zero pages and unaligned start.
        assert_eq!(
            FrameTracker::from_memory_map(&[desc(7, 0x1000, 0)], &[], 40).unwrap_err(),
            PhysError::MalformedDescriptor
        );
        assert_eq!(
            FrameTracker::from_memory_map(&[desc(7, 0x1008, 4)], &[], 40).unwrap_err(),
            PhysError::MalformedDescriptor
        );

        // Overflow in pages * PAGE_SIZE or start + bytes.
        assert_eq!(
            FrameTracker::from_memory_map(&[desc(7, 0x1000, u64::MAX)], &[], 40).unwrap_err(),
            PhysError::ArithmeticOverflow
        );
        assert_eq!(
            FrameTracker::from_memory_map(&[desc(7, u64::MAX - 0xFFF, 2)], &[], 40).unwrap_err(),
            PhysError::ArithmeticOverflow
        );

        // Descriptor exceeding MAXPHYSADDR (36 bits = 64 GiB).
        assert_eq!(
            FrameTracker::from_memory_map(&[desc(7, 1u64 << 36, 4)], &[], 36).unwrap_err(),
            PhysError::ExceedsPhysicalWidth
        );

        // Overlapping descriptors (even unsorted).
        let overlap = [desc(7, 0x20_0000, 8), desc(4, 0x20_4000, 4)];
        assert_eq!(
            FrameTracker::from_memory_map(&overlap, &[], 40).unwrap_err(),
            PhysError::OverlappingDescriptors
        );

        // Overflowing reservation alignment.
        assert_eq!(
            FrameTracker::from_memory_map(&good, &[PhysRange::new(0x1000, u64::MAX).unwrap()], 40)
                .unwrap_err(),
            PhysError::ArithmeticOverflow
        );
    }

    #[test]
    fn alloc_exhaustion_reuse_and_invalid_free_detection() {
        let map = [
            desc(MEMORY_TYPE_CONVENTIONAL, 0x10_0000, 4),
            desc(MEMORY_TYPE_CONVENTIONAL, 0x20_0000, 3),
        ];
        let mut tracker = FrameTracker::from_memory_map(&map, &[], 40).unwrap();
        let mut bitmap = vec![0u64; tracker.required_bitmap_words()];

        // Reserve one interior frame (simulating an active inherited PT frame
        // mislabeled as conventional memory by firmware).
        tracker.reserve_frame(&mut bitmap, 0x10_2000).unwrap();
        assert_eq!(
            tracker.frame_state(&bitmap, 0x10_2000),
            FrameState::Reserved
        );
        assert_eq!(tracker.stats().free_frames, 6);

        // Allocate all 6 remaining frames deterministically.
        let expected = [
            0x10_0000, 0x10_1000, 0x10_3000, 0x20_0000, 0x20_1000, 0x20_2000,
        ];
        for &want in &expected {
            let got = tracker.alloc_frame(&mut bitmap).unwrap();
            assert_eq!(got, want);
            assert_eq!(tracker.frame_state(&bitmap, got), FrameState::Allocated);
        }
        assert_eq!(tracker.stats().free_frames, 0);
        assert_eq!(tracker.stats().allocated_frames, 6);
        assert_eq!(
            tracker.alloc_frame(&mut bitmap),
            Err(FrameError::OutOfMemory)
        );

        // Invalid free checks.
        assert_eq!(
            tracker.free_frame(&mut bitmap, 0x10_0001),
            Err(FrameError::Unaligned)
        );
        assert_eq!(
            tracker.free_frame(&mut bitmap, 0),
            Err(FrameError::ReservedFrame)
        );
        assert_eq!(
            tracker.free_frame(&mut bitmap, 1u64 << 40),
            Err(FrameError::OutOfPhysicalBounds)
        );
        assert_eq!(
            tracker.free_frame(&mut bitmap, 0x10_2000),
            Err(FrameError::ReservedFrame)
        );
        assert_eq!(
            tracker.free_frame(&mut bitmap, 0x15_0000),
            Err(FrameError::ReservedFrame)
        );

        // Free two frames, reject double-free, and prove deterministic reuse.
        tracker.free_frame(&mut bitmap, 0x20_1000).unwrap();
        tracker.free_frame(&mut bitmap, 0x10_1000).unwrap();
        assert_eq!(
            tracker.free_frame(&mut bitmap, 0x10_1000),
            Err(FrameError::DoubleFree)
        );
        assert_eq!(tracker.stats().free_frames, 2);
        assert_eq!(tracker.alloc_frame(&mut bitmap).unwrap(), 0x10_1000);
        assert_eq!(tracker.alloc_frame(&mut bitmap).unwrap(), 0x20_1000);
        assert_eq!(
            tracker.alloc_frame(&mut bitmap),
            Err(FrameError::OutOfMemory)
        );
    }

    #[test]
    fn bootstrap_window_skips_forbidden_inherited_pt_frames() {
        let map = [desc(MEMORY_TYPE_CONVENTIONAL, 0x10_0000, 12)];
        let tracker = FrameTracker::from_memory_map(&map, &[], 40).unwrap();
        // Mark frames at 0x10_1000 and 0x10_5000 as active inherited PT frames;
        // a 4-page metadata window must skip past 0x10_5000 to 0x10_6000.
        let placed = tracker
            .find_bootstrap_window(4, |s, e| {
                (s < 0x10_2000 && 0x10_1000 < e) || (s < 0x10_6000 && 0x10_5000 < e)
            })
            .unwrap();
        assert_eq!(placed, 0x10_6000);
    }

    #[test]
    fn handles_multi_word_regions_across_64_bit_boundaries() {
        // Region spanning 200 frames (> 3 u64 words) + second region at non-zero
        // bit_offset (200 % 64 = 8) to exercise word boundary masks.
        let map = [
            desc(MEMORY_TYPE_CONVENTIONAL, 0x100_0000, 200),
            desc(MEMORY_TYPE_CONVENTIONAL, 0x1_0000_0000, 130),
        ];
        let mut tracker = FrameTracker::from_memory_map(&map, &[], 40).unwrap();
        let mut bitmap = vec![0u64; tracker.required_bitmap_words()];
        let mut allocated = Vec::new();
        for _ in 0..330 {
            allocated.push(tracker.alloc_frame(&mut bitmap).unwrap());
        }
        assert_eq!(
            tracker.alloc_frame(&mut bitmap),
            Err(FrameError::OutOfMemory)
        );
        // Verify all 330 addresses are strictly distinct and 4 KiB aligned.
        allocated.sort_unstable();
        allocated.dedup();
        assert_eq!(allocated.len(), 330);
        // Free every other frame and reallocate them all.
        for &addr in allocated.iter().step_by(2) {
            tracker.free_frame(&mut bitmap, addr).unwrap();
        }
        assert_eq!(tracker.stats().free_frames, 165);
        for _ in 0..165 {
            assert!(tracker.alloc_frame(&mut bitmap).is_ok());
        }
        assert_eq!(
            tracker.alloc_frame(&mut bitmap),
            Err(FrameError::OutOfMemory)
        );
    }

    #[test]
    fn rejects_freeing_frame_while_dynamic_mapping_remains() {
        let map = [desc(MEMORY_TYPE_CONVENTIONAL, 0x10_0000, 16)];
        let mut tracker = FrameTracker::from_memory_map(&map, &[], 40).unwrap();
        let mut bitmap = vec![0u64; tracker.required_bitmap_words()];

        // Round-trip wire encoding for all valid states.
        assert_eq!(
            FrameMapState::from_u8(FrameMapState::Unmapped.to_u8()),
            FrameMapState::Unmapped
        );
        assert_eq!(
            FrameMapState::from_u8(FrameMapState::ExclusiveRw.to_u8()),
            FrameMapState::ExclusiveRw
        );
        assert_eq!(
            FrameMapState::from_u8(FrameMapState::Infrastructure.to_u8()),
            FrameMapState::Infrastructure
        );
        assert!(FrameMapState::Infrastructure.is_mapped());
        for n in 1..=MAX_PROTECTED_ALIASES {
            let st = FrameMapState::Protected(n);
            assert_eq!(FrameMapState::from_u8(st.to_u8()), st);
            assert!(st.is_mapped());
        }
        assert!(!FrameMapState::Unmapped.is_mapped());
        assert!(FrameMapState::ExclusiveRw.is_mapped());

        // Allocate two adjacent frames (spanning byte slots inside the same u64 word)
        // to prove per-byte packing does not corrupt neighbors.
        let f0 = tracker.alloc_frame(&mut bitmap).unwrap();
        let f1 = tracker.alloc_frame(&mut bitmap).unwrap();
        assert_eq!(
            tracker.frame_map_state(&bitmap, f0),
            Some(FrameMapState::Unmapped)
        );
        assert_eq!(
            tracker.frame_map_state(&bitmap, f1),
            Some(FrameMapState::Unmapped)
        );
        assert_eq!(tracker.frame_map_state(&bitmap, 0), None);
        assert_eq!(tracker.frame_map_state(&bitmap, 0x90_0000), None);

        // ExclusiveRw mapping blocks release/reuse without affecting neighbor f1.
        tracker
            .set_frame_map_state(&mut bitmap, f0, FrameMapState::ExclusiveRw)
            .unwrap();
        assert_eq!(
            tracker.frame_map_state(&bitmap, f0),
            Some(FrameMapState::ExclusiveRw)
        );
        assert_eq!(
            tracker.frame_map_state(&bitmap, f1),
            Some(FrameMapState::Unmapped)
        );
        assert_eq!(
            tracker.free_frame(&mut bitmap, f0),
            Err(FrameError::FrameStillMapped)
        );
        assert_eq!(tracker.frame_state(&bitmap, f0), FrameState::Allocated);

        // Protected(n) mappings also block release until count returns to Unmapped.
        tracker
            .set_frame_map_state(&mut bitmap, f0, FrameMapState::Protected(2))
            .unwrap();
        assert_eq!(
            tracker.free_frame(&mut bitmap, f0),
            Err(FrameError::FrameStillMapped)
        );
        tracker
            .set_frame_map_state(&mut bitmap, f0, FrameMapState::Protected(1))
            .unwrap();
        assert_eq!(
            tracker.free_frame(&mut bitmap, f0),
            Err(FrameError::FrameStillMapped)
        );

        // Invalid Protected counts are rejected.
        assert_eq!(
            tracker.set_frame_map_state(&mut bitmap, f0, FrameMapState::Protected(0)),
            Err(FrameError::ReservedFrame)
        );
        assert_eq!(
            tracker.set_frame_map_state(&mut bitmap, f0, FrameMapState::Protected(255)),
            Err(FrameError::ReservedFrame)
        );

        // Infrastructure-owned frames cannot be freed while active, and unallocated
        // frames cannot be marked as infrastructure.
        let pt_frame = tracker.alloc_frame(&mut bitmap).unwrap();
        let free_frame = tracker.alloc_frame(&mut bitmap).unwrap();
        tracker.free_frame(&mut bitmap, free_frame).unwrap();
        assert_eq!(
            tracker.mark_infrastructure_frame(&mut bitmap, free_frame),
            Err(FrameError::ReservedFrame)
        );
        tracker
            .mark_infrastructure_frame(&mut bitmap, pt_frame)
            .unwrap();
        assert_eq!(
            tracker.frame_map_state(&bitmap, pt_frame),
            Some(FrameMapState::Infrastructure)
        );
        assert_eq!(
            tracker.free_frame(&mut bitmap, pt_frame),
            Err(FrameError::FrameStillMapped)
        );
        assert_eq!(
            tracker.mark_infrastructure_frame(&mut bitmap, pt_frame),
            Err(FrameError::FrameStillMapped)
        );
        assert_eq!(
            tracker.frame_state(&bitmap, pt_frame),
            FrameState::Allocated
        );

        // Once unmapped, frame release and deterministic reuse succeed.
        tracker
            .set_frame_map_state(&mut bitmap, f0, FrameMapState::Unmapped)
            .unwrap();
        tracker.free_frame(&mut bitmap, f0).unwrap();
        assert_eq!(tracker.alloc_frame(&mut bitmap).unwrap(), f0);
        tracker.free_frame(&mut bitmap, f0).unwrap();
        tracker.free_frame(&mut bitmap, f1).unwrap();
    }

    #[test]
    fn free_infrastructure_frame_reclaims_only_infrastructure_frames() {
        let map = [desc(MEMORY_TYPE_CONVENTIONAL, 0x10_0000, 16)];
        let mut tracker = FrameTracker::from_memory_map(&map, &[], 40).unwrap();
        let mut bitmap = vec![0u64; tracker.required_bitmap_words()];

        let reserved_f = 0x10_0000u64;
        tracker.reserve_frame(&mut bitmap, reserved_f).unwrap();
        let pt_f = tracker.alloc_frame(&mut bitmap).unwrap();
        let unmapped_f = tracker.alloc_frame(&mut bitmap).unwrap();
        let rw_f = tracker.alloc_frame(&mut bitmap).unwrap();
        let prot_f = tracker.alloc_frame(&mut bitmap).unwrap();

        tracker
            .mark_infrastructure_frame(&mut bitmap, pt_f)
            .unwrap();
        tracker
            .set_frame_map_state(&mut bitmap, rw_f, FrameMapState::ExclusiveRw)
            .unwrap();
        tracker
            .set_frame_map_state(&mut bitmap, prot_f, FrameMapState::Protected(1))
            .unwrap();

        // Ordinary free_frame STILL rejects Infrastructure (P03 invariant).
        assert_eq!(
            tracker.free_frame(&mut bitmap, pt_f),
            Err(FrameError::FrameStillMapped)
        );

        // free_infrastructure_frame rejects non-Infrastructure map states.
        assert_eq!(
            tracker.free_infrastructure_frame(&mut bitmap, unmapped_f),
            Err(FrameError::FrameStillMapped)
        );
        assert_eq!(
            tracker.free_infrastructure_frame(&mut bitmap, rw_f),
            Err(FrameError::FrameStillMapped)
        );
        assert_eq!(
            tracker.free_infrastructure_frame(&mut bitmap, prot_f),
            Err(FrameError::FrameStillMapped)
        );

        // Invalid addresses / reserved / unmanaged / undersized bitmap rejected.
        assert_eq!(
            tracker.free_infrastructure_frame(&mut bitmap, pt_f + 1),
            Err(FrameError::Unaligned)
        );
        assert_eq!(
            tracker.free_infrastructure_frame(&mut bitmap, 0),
            Err(FrameError::ReservedFrame)
        );
        assert_eq!(
            tracker.free_infrastructure_frame(&mut bitmap, 1u64 << 40),
            Err(FrameError::OutOfPhysicalBounds)
        );
        assert_eq!(
            tracker.free_infrastructure_frame(&mut bitmap, reserved_f),
            Err(FrameError::ReservedFrame)
        );
        assert_eq!(
            tracker.free_infrastructure_frame(&mut bitmap, 0x90_0000),
            Err(FrameError::ReservedFrame)
        );
        assert_eq!(
            tracker.free_infrastructure_frame(&mut [], pt_f),
            Err(FrameError::BitmapTooSmall)
        );

        // Reclaiming Infrastructure succeeds, resets state to Unmapped + Free,
        // decrements allocated_frames, and enables deterministic reuse.
        let alloc_before = tracker.stats().allocated_frames;
        tracker
            .free_infrastructure_frame(&mut bitmap, pt_f)
            .unwrap();
        assert_eq!(tracker.stats().allocated_frames, alloc_before - 1);
        assert_eq!(tracker.frame_state(&bitmap, pt_f), FrameState::Free);
        assert_eq!(
            tracker.frame_map_state(&bitmap, pt_f),
            Some(FrameMapState::Unmapped)
        );
        // Double-free rejected.
        assert_eq!(
            tracker.free_infrastructure_frame(&mut bitmap, pt_f),
            Err(FrameError::DoubleFree)
        );
        // Rolling cursor reuses the reclaimed frame deterministically.
        assert_eq!(tracker.alloc_frame(&mut bitmap).unwrap(), pt_f);
    }
}
