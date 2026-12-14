//! Pure bounded kernel heap allocator core (host-testable, `#![forbid(unsafe_code)]`).
//!
//! # Design summary (ADR-0008)
//!
//! * Operates strictly inside a caller-owned contiguous byte slice
//!   `&mut [u8]` backed by mapped, owned physical frames (`RW + NX`, flanked by
//!   unmapped lower and upper guard pages in the kernel virtual address space).
//! * Intrusive 32-byte boundary-tag block headers stored in little-endian wire
//!   format at 16-byte-aligned offsets inside the slice:
//!   - `magic: u64` (`MAGIC_FREE` or `MAGIC_ALLOC`) — detects corruption and
//!     double frees;
//!   - `block_size: u64` — total block byte length including this 32-byte header;
//!   - `prev_size: u64` — byte length of the immediately preceding block (`0` for
//!     the first block), enabling O(1) backward coalescing;
//!   - `req_meta: u64` — packed `(req_size: u32, req_align: u32)` for layout
//!     validation on deallocation.
//! * Supports arbitrary power-of-two alignments (by splitting off a leading free
//!   block when needed so the allocated block header always sits immediately
//!   before the aligned payload at `payload_off - HEADER_SIZE`).
//! * Performs immediate forward + backward coalescing on deallocation and
//!   zero-fills freed payload bytes before returning them to the free pool.
//! * Single-CPU (`-smp 1`): callers in `heap_runtime` guard access with a
//!   non-reentrant critical-section check; interrupt/trap handlers MUST NOT
//!   allocate from the heap.

/// Minimum alignment of every block header and payload (16 bytes).
pub const MIN_BLOCK_ALIGN: usize = 16;

/// Size of one intrusive block header in bytes (32 bytes, multiple of 16).
pub const HEADER_SIZE: usize = 32;

/// Minimum total size of a split remainder free block (header + 16 B payload).
pub const MIN_SPLIT_BLOCK: usize = HEADER_SIZE + MIN_BLOCK_ALIGN;

/// Header magic identifying a live free block.
const MAGIC_FREE: u64 = 0x4152_4E41_4652_4545; // "ARNAFREE"

/// Header magic identifying a live allocated block.
const MAGIC_ALLOC: u64 = 0x4152_4E41_414C_4C4F; // "ARNAALLO"

/// Errors returned by heap initialization, deallocation, or integrity checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeapError {
    /// Backing buffer is too small or not aligned to [`MIN_BLOCK_ALIGN`].
    InvalidRegion,
    /// Requested allocation size or alignment is invalid (e.g. non-power-of-two).
    InvalidLayout,
    /// Bounded heap has no free block large enough for the request.
    OutOfMemory,
    /// Pointer offset is outside the managed heap or improperly aligned.
    InvalidPointer,
    /// Block is already free (double free detected).
    DoubleFree,
    /// Block header magic, size, or linkage is corrupted.
    CorruptMetadata,
    /// Deallocation layout does not match the allocation's recorded layout.
    LayoutMismatch,
}

impl HeapError {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            HeapError::InvalidRegion => "heap-invalid-region",
            HeapError::InvalidLayout => "heap-invalid-layout",
            HeapError::OutOfMemory => "heap-out-of-memory",
            HeapError::InvalidPointer => "heap-invalid-pointer",
            HeapError::DoubleFree => "heap-double-free",
            HeapError::CorruptMetadata => "heap-corrupt-metadata",
            HeapError::LayoutMismatch => "heap-layout-mismatch",
        }
    }
}

/// Snapshot of bounded kernel heap accounting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapStats {
    /// Total heap span in bytes.
    pub total_bytes: usize,
    /// Total bytes inside currently allocated blocks (headers + payloads).
    pub used_bytes: usize,
    /// Total bytes inside currently free blocks (headers + payloads).
    pub free_bytes: usize,
    /// Number of currently live allocations.
    pub live_allocations: usize,
    /// Number of blocks currently present in the heap.
    pub block_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Header {
    magic: u64,
    block_size: usize,
    prev_size: usize,
    req_size: u32,
    req_align: u32,
}

impl Header {
    fn read(buf: &[u8], off: usize) -> Result<Self, HeapError> {
        let end = off
            .checked_add(HEADER_SIZE)
            .ok_or(HeapError::CorruptMetadata)?;
        if end > buf.len() || !off.is_multiple_of(MIN_BLOCK_ALIGN) {
            return Err(HeapError::CorruptMetadata);
        }
        let s = &buf[off..end];
        let magic = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        let block_size = usize::try_from(u64::from_le_bytes([
            s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15],
        ]))
        .map_err(|_| HeapError::CorruptMetadata)?;
        let prev_size = usize::try_from(u64::from_le_bytes([
            s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23],
        ]))
        .map_err(|_| HeapError::CorruptMetadata)?;
        let req_size = u32::from_le_bytes([s[24], s[25], s[26], s[27]]);
        let req_align = u32::from_le_bytes([s[28], s[29], s[30], s[31]]);
        Ok(Self {
            magic,
            block_size,
            prev_size,
            req_size,
            req_align,
        })
    }

    fn write(self, buf: &mut [u8], off: usize) -> Result<(), HeapError> {
        let end = off
            .checked_add(HEADER_SIZE)
            .ok_or(HeapError::CorruptMetadata)?;
        if end > buf.len() || !off.is_multiple_of(MIN_BLOCK_ALIGN) {
            return Err(HeapError::CorruptMetadata);
        }
        let s = &mut buf[off..end];
        s[0..8].copy_from_slice(&self.magic.to_le_bytes());
        s[8..16].copy_from_slice(&(self.block_size as u64).to_le_bytes());
        s[16..24].copy_from_slice(&(self.prev_size as u64).to_le_bytes());
        s[24..28].copy_from_slice(&self.req_size.to_le_bytes());
        s[28..32].copy_from_slice(&self.req_align.to_le_bytes());
        Ok(())
    }
}

/// Pure metadata tracker for a bounded slice-backed kernel heap.
///
/// The backing mapped slice `&mut [u8]` is supplied to every operation so the
/// core allocator contains zero `unsafe` and is host-testable directly.
#[derive(Clone, Copy, Debug)]
pub struct BoundedHeap {
    base_addr: usize,
    total_bytes: usize,
    used_bytes: usize,
    live_allocations: usize,
}

impl BoundedHeap {
    /// Initialize a fresh bounded heap over `buf` whose virtual start address
    /// is `base_addr`.
    ///
    /// Both `base_addr` and `buf.len()` must be aligned to [`MIN_BLOCK_ALIGN`]
    /// and `buf.len() >= MIN_SPLIT_BLOCK`.
    pub fn init(base_addr: usize, buf: &mut [u8]) -> Result<Self, HeapError> {
        let len = buf.len();
        if !base_addr.is_multiple_of(MIN_BLOCK_ALIGN)
            || !len.is_multiple_of(MIN_BLOCK_ALIGN)
            || len < MIN_SPLIT_BLOCK
        {
            return Err(HeapError::InvalidRegion);
        }
        buf.fill(0);
        let initial = Header {
            magic: MAGIC_FREE,
            block_size: len,
            prev_size: 0,
            req_size: 0,
            req_align: 0,
        };
        initial.write(buf, 0)?;
        Ok(Self {
            base_addr,
            total_bytes: len,
            used_bytes: 0,
            live_allocations: 0,
        })
    }

    /// Virtual base address recorded at initialization.
    pub const fn base_addr(&self) -> usize {
        self.base_addr
    }

    /// Total byte span of this bounded heap.
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Allocate a block satisfying `(size, align)` inside `buf`, returning the
    /// **byte offset** of the aligned payload from `buf[0]`.
    ///
    /// The virtual address `base_addr + payload_off` is guaranteed aligned to
    /// `align`. Zero-sized allocations receive a valid aligned non-overlapping
    /// block of minimum payload size.
    pub fn alloc(&mut self, buf: &mut [u8], size: usize, align: usize) -> Result<usize, HeapError> {
        if buf.len() != self.total_bytes {
            return Err(HeapError::InvalidRegion);
        }
        if align == 0
            || !align.is_power_of_two()
            || size > u32::MAX as usize
            || align > u32::MAX as usize
        {
            return Err(HeapError::InvalidLayout);
        }
        let eff_align = align.max(MIN_BLOCK_ALIGN);
        let eff_payload =
            align_up_usize(size.max(1), MIN_BLOCK_ALIGN).ok_or(HeapError::OutOfMemory)?;

        let mut off = 0usize;
        while off < self.total_bytes {
            let hdr = Header::read(buf, off)?;
            if hdr.block_size < HEADER_SIZE
                || !hdr.block_size.is_multiple_of(MIN_BLOCK_ALIGN)
                || off + hdr.block_size > self.total_bytes
            {
                return Err(HeapError::CorruptMetadata);
            }
            if hdr.magic != MAGIC_FREE && hdr.magic != MAGIC_ALLOC {
                return Err(HeapError::CorruptMetadata);
            }

            let blk_end = off + hdr.block_size;
            if hdr.magic == MAGIC_FREE {
                if let Some((alloc_hdr_off, payload_off, alloc_end_off)) =
                    fit_in_free_block(self.base_addr, off, blk_end, eff_payload, eff_align)
                {
                    let mut cur_prev_size = hdr.prev_size;

                    // 1. Optional leading free block when alignment skipped ahead.
                    if alloc_hdr_off > off {
                        let lead_size = alloc_hdr_off - off;
                        Header {
                            magic: MAGIC_FREE,
                            block_size: lead_size,
                            prev_size: hdr.prev_size,
                            req_size: 0,
                            req_align: 0,
                        }
                        .write(buf, off)?;
                        cur_prev_size = lead_size;
                    }

                    // 2. Optional trailing free block if remainder is large enough.
                    let trailing = blk_end - alloc_end_off;
                    let final_alloc_size = if trailing >= MIN_SPLIT_BLOCK {
                        let trail_hdr = Header {
                            magic: MAGIC_FREE,
                            block_size: trailing,
                            prev_size: alloc_end_off - alloc_hdr_off,
                            req_size: 0,
                            req_align: 0,
                        };
                        trail_hdr.write(buf, alloc_end_off)?;
                        // Patch following block's prev_size if one exists.
                        if blk_end < self.total_bytes {
                            let mut after = Header::read(buf, blk_end)?;
                            after.prev_size = trailing;
                            after.write(buf, blk_end)?;
                        }
                        alloc_end_off - alloc_hdr_off
                    } else {
                        // Absorb small remainder into allocated block; patch following block's prev_size.
                        let full = blk_end - alloc_hdr_off;
                        if blk_end < self.total_bytes {
                            let mut after = Header::read(buf, blk_end)?;
                            after.prev_size = full;
                            after.write(buf, blk_end)?;
                        }
                        full
                    };

                    // 3. Write allocated block header and zero payload.
                    Header {
                        magic: MAGIC_ALLOC,
                        block_size: final_alloc_size,
                        prev_size: cur_prev_size,
                        req_size: size as u32,
                        req_align: align as u32,
                    }
                    .write(buf, alloc_hdr_off)?;
                    buf[payload_off..alloc_hdr_off + final_alloc_size].fill(0);

                    self.used_bytes += final_alloc_size;
                    self.live_allocations += 1;
                    return Ok(payload_off);
                }
            }

            off = blk_end;
        }

        Err(HeapError::OutOfMemory)
    }

    /// Free a previously allocated block identified by its payload byte offset,
    /// validating metadata integrity and coalescing immediately with adjacent
    /// free blocks.
    pub fn dealloc(
        &mut self,
        buf: &mut [u8],
        payload_off: usize,
        size: usize,
        align: usize,
    ) -> Result<(), HeapError> {
        if buf.len() != self.total_bytes {
            return Err(HeapError::InvalidRegion);
        }
        if payload_off < HEADER_SIZE
            || payload_off >= self.total_bytes
            || !payload_off.is_multiple_of(MIN_BLOCK_ALIGN)
        {
            return Err(HeapError::InvalidPointer);
        }
        let mut hdr_off = payload_off - HEADER_SIZE;
        let hdr = Header::read(buf, hdr_off)?;
        if hdr.magic == MAGIC_FREE {
            return Err(HeapError::DoubleFree);
        }
        if hdr.magic != MAGIC_ALLOC
            || hdr.block_size < HEADER_SIZE
            || !hdr.block_size.is_multiple_of(MIN_BLOCK_ALIGN)
            || hdr_off + hdr.block_size > self.total_bytes
        {
            return Err(HeapError::CorruptMetadata);
        }
        if hdr.req_size as usize != size || hdr.req_align as usize != align {
            return Err(HeapError::LayoutMismatch);
        }

        let freed_size = hdr.block_size;
        // Zero payload on free to prevent stale data reuse across allocations.
        buf[payload_off..hdr_off + freed_size].fill(0);

        self.used_bytes = self
            .used_bytes
            .checked_sub(freed_size)
            .ok_or(HeapError::CorruptMetadata)?;
        self.live_allocations = self
            .live_allocations
            .checked_sub(1)
            .ok_or(HeapError::CorruptMetadata)?;

        let mut merged_size = freed_size;
        let mut merged_prev_size = hdr.prev_size;

        // Forward coalesce with next block if free.
        let next_off = hdr_off + merged_size;
        if next_off < self.total_bytes {
            let next_hdr = Header::read(buf, next_off)?;
            if next_hdr.magic != MAGIC_FREE && next_hdr.magic != MAGIC_ALLOC {
                return Err(HeapError::CorruptMetadata);
            }
            if next_hdr.magic == MAGIC_FREE {
                merged_size += next_hdr.block_size;
                // Clear absorbed header bytes.
                buf[next_off..next_off + HEADER_SIZE].fill(0);
            }
        }

        // Backward coalesce with previous block if free.
        if merged_prev_size > 0 {
            if merged_prev_size > hdr_off {
                return Err(HeapError::CorruptMetadata);
            }
            let prev_off = hdr_off - merged_prev_size;
            let prev_hdr = Header::read(buf, prev_off)?;
            if prev_hdr.block_size != merged_prev_size {
                return Err(HeapError::CorruptMetadata);
            }
            if prev_hdr.magic == MAGIC_FREE {
                buf[hdr_off..hdr_off + HEADER_SIZE].fill(0);
                hdr_off = prev_off;
                merged_size += prev_hdr.block_size;
                merged_prev_size = prev_hdr.prev_size;
            }
        }

        Header {
            magic: MAGIC_FREE,
            block_size: merged_size,
            prev_size: merged_prev_size,
            req_size: 0,
            req_align: 0,
        }
        .write(buf, hdr_off)?;

        // Update following block's prev_size link if one exists.
        let after_off = hdr_off + merged_size;
        if after_off < self.total_bytes {
            let mut after = Header::read(buf, after_off)?;
            after.prev_size = merged_size;
            after.write(buf, after_off)?;
        }

        Ok(())
    }

    /// Walk every block in the heap to verify magic, size sums, `prev_size`
    /// links, absence of adjacent uncoalesced free blocks, and accounting
    /// totals.
    pub fn verify_integrity(&self, buf: &[u8]) -> Result<HeapStats, HeapError> {
        if buf.len() != self.total_bytes {
            return Err(HeapError::InvalidRegion);
        }
        let mut off = 0usize;
        let mut prev_size = 0usize;
        let mut prev_was_free = false;
        let mut used = 0usize;
        let mut free = 0usize;
        let mut live = 0usize;
        let mut blocks = 0usize;

        while off < self.total_bytes {
            let h = Header::read(buf, off)?;
            if h.block_size < HEADER_SIZE
                || !h.block_size.is_multiple_of(MIN_BLOCK_ALIGN)
                || h.prev_size != prev_size
                || off + h.block_size > self.total_bytes
            {
                return Err(HeapError::CorruptMetadata);
            }
            match h.magic {
                MAGIC_FREE => {
                    if prev_was_free {
                        return Err(HeapError::CorruptMetadata);
                    }
                    prev_was_free = true;
                    free += h.block_size;
                }
                MAGIC_ALLOC => {
                    prev_was_free = false;
                    used += h.block_size;
                    live += 1;
                }
                _ => return Err(HeapError::CorruptMetadata),
            }
            prev_size = h.block_size;
            off += h.block_size;
            blocks += 1;
        }

        if off != self.total_bytes || used != self.used_bytes || live != self.live_allocations {
            return Err(HeapError::CorruptMetadata);
        }

        Ok(HeapStats {
            total_bytes: self.total_bytes,
            used_bytes: used,
            free_bytes: free,
            live_allocations: live,
            block_count: blocks,
        })
    }
}

fn align_up_usize(val: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    val.checked_add(mask).map(|v| v & !mask)
}

/// Compute `(alloc_hdr_off, payload_off, alloc_end_off)` inside free block
/// `[blk_off, blk_end)` if it can hold `eff_payload` aligned to `eff_align`.
fn fit_in_free_block(
    base_addr: usize,
    blk_off: usize,
    blk_end: usize,
    eff_payload: usize,
    eff_align: usize,
) -> Option<(usize, usize, usize)> {
    let direct_payload = blk_off.checked_add(HEADER_SIZE)?;
    let direct_addr = base_addr.checked_add(direct_payload)?;
    let (hdr_off, payload_off) = if direct_addr.is_multiple_of(eff_align) {
        (blk_off, direct_payload)
    } else {
        // Must leave at least HEADER_SIZE bytes for a valid leading free block
        // before the allocated block's header.
        let min_payload_off = blk_off.checked_add(2 * HEADER_SIZE)?;
        let min_addr = base_addr.checked_add(min_payload_off)?;
        let aligned_addr = align_up_usize(min_addr, eff_align)?;
        let payload_off = aligned_addr - base_addr;
        let hdr_off = payload_off - HEADER_SIZE;
        (hdr_off, payload_off)
    };
    let end_off = payload_off.checked_add(eff_payload)?;
    if end_off <= blk_end {
        Some((hdr_off, payload_off, end_off))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_non_overlap_coalescing_and_reuse() {
        const BASE: usize = 0x1000_0000;
        let mut buf = vec![0u8; 64 * 1024];
        let mut heap = BoundedHeap::init(BASE, &mut buf).unwrap();

        let initial = heap.verify_integrity(&buf).unwrap();
        assert_eq!(initial.block_count, 1);
        assert_eq!(initial.free_bytes, 64 * 1024);

        // Allocate mixed sizes and power-of-two alignments up to 4096 bytes.
        let mut live: Vec<(usize, usize, usize)> = Vec::new();
        for &(sz, al) in &[
            (1usize, 1usize),
            (24, 8),
            (64, 64),
            (128, 256),
            (512, 4096),
            (4096, 4096),
            (37, 16),
        ] {
            let off = heap.alloc(&mut buf, sz, al).unwrap();
            assert_eq!((BASE + off) % al, 0, "alignment {al} violated");
            // Fill each payload with a unique byte tag to detect overlap.
            let tag = (live.len() as u8) + 0x11;
            buf[off..off + sz].fill(tag);
            live.push((off, sz, al));
        }

        // Verify pairwise non-overlap and preserved payload tags.
        for (i, &(off, sz, _)) in live.iter().enumerate() {
            let tag = (i as u8) + 0x11;
            assert!(buf[off..off + sz].iter().all(|&b| b == tag));
            for &(o2, s2, _) in live.iter().skip(i + 1) {
                assert!(off + sz <= o2 || o2 + s2 <= off, "allocations overlapped");
            }
        }
        assert_eq!(
            heap.verify_integrity(&buf).unwrap().live_allocations,
            live.len()
        );

        // Free in alternating order to exercise forward, backward, and 3-way coalescing.
        for &(off, sz, al) in live.iter().step_by(2) {
            heap.dealloc(&mut buf, off, sz, al).unwrap();
            heap.verify_integrity(&buf).unwrap();
        }
        for &(off, sz, al) in live.iter().skip(1).step_by(2) {
            heap.dealloc(&mut buf, off, sz, al).unwrap();
            heap.verify_integrity(&buf).unwrap();
        }

        // After freeing all allocations, the heap must coalesce back to 1 block.
        let end = heap.verify_integrity(&buf).unwrap();
        assert_eq!(end.live_allocations, 0);
        assert_eq!(end.used_bytes, 0);
        assert_eq!(end.block_count, 1);
        assert_eq!(end.free_bytes, 64 * 1024);

        // Reuse: large allocation spanning nearly the whole heap must succeed.
        let big = heap.alloc(&mut buf, 60 * 1024, 64).unwrap();
        assert_eq!((BASE + big) % 64, 0);
        heap.dealloc(&mut buf, big, 60 * 1024, 64).unwrap();
        assert_eq!(heap.verify_integrity(&buf).unwrap().block_count, 1);
    }

    #[test]
    fn detects_exhaustion_double_free_invalid_layout_and_corruption() {
        const BASE: usize = 0x2000_0000;
        let mut buf = vec![0u8; 4096];
        let mut heap = BoundedHeap::init(BASE, &mut buf).unwrap();

        // Invalid layouts rejected.
        assert_eq!(heap.alloc(&mut buf, 16, 0), Err(HeapError::InvalidLayout));
        assert_eq!(heap.alloc(&mut buf, 16, 3), Err(HeapError::InvalidLayout));

        // Exhaustion returns OutOfMemory cleanly.
        assert_eq!(heap.alloc(&mut buf, 8192, 16), Err(HeapError::OutOfMemory));

        let a = heap.alloc(&mut buf, 1024, 16).unwrap();
        let b = heap.alloc(&mut buf, 1024, 16).unwrap();
        assert_eq!(heap.alloc(&mut buf, 2048, 16), Err(HeapError::OutOfMemory));

        // Layout mismatch and double free rejected.
        assert_eq!(
            heap.dealloc(&mut buf, a, 512, 16),
            Err(HeapError::LayoutMismatch)
        );
        assert_eq!(
            heap.dealloc(&mut buf, 0, 1024, 16),
            Err(HeapError::InvalidPointer)
        );
        heap.dealloc(&mut buf, a, 1024, 16).unwrap();
        assert_eq!(
            heap.dealloc(&mut buf, a, 1024, 16),
            Err(HeapError::DoubleFree)
        );

        // Corrupting a live block header is caught by verify_integrity and dealloc.
        buf[b - HEADER_SIZE] ^= 0xFF;
        assert_eq!(heap.verify_integrity(&buf), Err(HeapError::CorruptMetadata));
        assert_eq!(
            heap.dealloc(&mut buf, b, 1024, 16),
            Err(HeapError::CorruptMetadata)
        );
    }
}
