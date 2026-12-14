//! Host-side Rust aliasing and pointer-provenance regression tests for
//! [`arena_kernel::heap::BoundedHeap`] backed by a raw-pointer [`HeapMemory`]
//! implementation mirroring the kernel runtime's `RawHeapMemory`.
//!
//! Designed so that any regression re-introducing a whole-heap `&mut [u8]`
//! slice spanning live caller allocations would be caught immediately under
//! Stacked/Tree Borrows (e.g. Miri: `cargo miri test -p arena-kernel --test heap_aliasing`).

use arena_kernel::heap::{BoundedHeap, HeapError, HeapMemory, HEADER_SIZE};
use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::ptr;

/// Raw-pointer-backed [`HeapMemory`] mirroring `arena-kernel/src/mm.rs::RawHeapMemory`.
///
/// Never constructs a Rust slice spanning the complete heap; accesses only the
/// exact `[off, off + len)` byte subranges requested by [`BoundedHeap`]
/// (32-byte block headers or unowned/free payload ranges).
struct RawHeapMemory {
    base: *mut u8,
    len: usize,
    backing_layout: Layout,
}

impl RawHeapMemory {
    fn new(size: usize, align: usize) -> Self {
        let backing_layout = Layout::from_size_align(size, align).expect("valid heap layout");
        // SAFETY: `backing_layout` has non-zero size and power-of-two alignment.
        let base = unsafe { alloc_zeroed(backing_layout) };
        assert!(!base.is_null(), "host backing allocation failed");
        Self {
            base,
            len: size,
            backing_layout,
        }
    }

    fn base_addr(&self) -> usize {
        self.base as usize
    }

    /// Derive a raw payload pointer preserving original allocation provenance.
    fn payload_ptr(&self, off: usize) -> *mut u8 {
        assert!(off <= self.len);
        // SAFETY: `off` is within `[0, self.len]` of the allocated backing region.
        unsafe { self.base.add(off) }
    }
}

impl Drop for RawHeapMemory {
    fn drop(&mut self) {
        // SAFETY: `self.base` was allocated with `self.backing_layout` in `Self::new`,
        // and all live payload references have ended before `RawHeapMemory` drops.
        unsafe {
            dealloc(self.base, self.backing_layout);
        }
    }
}

impl HeapMemory for RawHeapMemory {
    fn len(&self) -> usize {
        self.len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), HeapError> {
        let end = off
            .checked_add(dst.len())
            .ok_or(HeapError::CorruptMetadata)?;
        if end > self.len {
            return Err(HeapError::CorruptMetadata);
        }
        // SAFETY: `[off, end)` lies within `[0, self.len)`, `dst` is a disjoint
        // stack buffer, and `BoundedHeap` only reads 32-byte block headers that
        // never overlap live caller payloads.
        unsafe {
            ptr::copy_nonoverlapping(self.base.add(off), dst.as_mut_ptr(), dst.len());
        }
        Ok(())
    }

    fn write_bytes(&mut self, off: usize, src: &[u8]) -> Result<(), HeapError> {
        let end = off
            .checked_add(src.len())
            .ok_or(HeapError::CorruptMetadata)?;
        if end > self.len {
            return Err(HeapError::CorruptMetadata);
        }
        // SAFETY: `[off, end)` lies within `[0, self.len)`, `src` is a disjoint
        // stack buffer, and `BoundedHeap` only writes 32-byte block headers
        // disjoint from all live caller payloads.
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), self.base.add(off), src.len());
        }
        Ok(())
    }

    fn zero_range(&mut self, off: usize, len: usize) -> Result<(), HeapError> {
        let end = off.checked_add(len).ok_or(HeapError::CorruptMetadata)?;
        if end > self.len {
            return Err(HeapError::CorruptMetadata);
        }
        // SAFETY: `[off, end)` lies within `[0, self.len)` and `BoundedHeap`
        // zeroes only unowned/newly-allocated/just-freed ranges, never live
        // caller payloads.
        unsafe {
            ptr::write_bytes(self.base.add(off), 0, len);
        }
        Ok(())
    }
}

#[test]
fn multiple_live_mut_allocations_survive_interleaved_alloc_dealloc_and_verify() {
    let mut mem = RawHeapMemory::new(64 * 1024, 4096);
    let mut heap = BoundedHeap::init(mem.base_addr(), &mut mem).unwrap();

    // Allocate 3 live blocks and hold simultaneous `&mut [u8]` references across
    // subsequent allocations, deallocations, coalescing, exhaustion, and
    // integrity verification.
    let off_a = heap.alloc(&mut mem, 128, 64).unwrap();
    let ptr_a = mem.payload_ptr(off_a);
    let off_b = heap.alloc(&mut mem, 512, 256).unwrap();
    let ptr_b = mem.payload_ptr(off_b);
    let off_c = heap.alloc(&mut mem, 4096, 4096).unwrap();
    let ptr_c = mem.payload_ptr(off_c);

    // SAFETY: `off_a`, `off_b`, and `off_c` are disjoint allocated payloads
    // returned exclusively by `BoundedHeap::alloc`; `RawHeapMemory` never
    // creates any slice aliasing these payload ranges while they are live.
    let (live_a, live_b, live_c) = unsafe {
        (
            std::slice::from_raw_parts_mut(ptr_a, 128),
            std::slice::from_raw_parts_mut(ptr_b, 512),
            std::slice::from_raw_parts_mut(ptr_c, 4096),
        )
    };
    assert!(live_a.iter().all(|&b| b == 0));
    assert!(live_b.iter().all(|&b| b == 0));
    assert!(live_c.iter().all(|&b| b == 0));
    live_a.fill(0x11);
    live_b.fill(0x22);
    live_c.fill(0x33);

    // Perform interleaved allocations, mutations, exhaustion, integrity checks,
    // and forward/backward/3-way coalescing while `live_a`, `live_b`, `live_c`
    // remain borrowed as active `&mut [u8]`.
    let off_t1 = heap.alloc(&mut mem, 256, 32).unwrap();
    let off_t2 = heap.alloc(&mut mem, 1024, 128).unwrap();
    let off_t3 = heap.alloc(&mut mem, 64, 16).unwrap();
    assert_eq!(
        heap.alloc(&mut mem, 128 * 1024, 16),
        Err(HeapError::OutOfMemory)
    );

    // Mutate through the long-lived `&mut [u8]` references AFTER new allocations.
    live_a[0] = 0xAA;
    live_b[511] = 0xBB;
    live_c[2048] = 0xCC;

    // Integrity check walks every header without invalidating live `&mut [u8]`.
    let stats_mid = heap.verify_integrity(&mem).unwrap();
    assert_eq!(stats_mid.live_allocations, 6);

    // Free temporaries in alternating order to exercise 3-way coalescing.
    heap.dealloc(&mut mem, off_t2, 1024, 128).unwrap();
    heap.dealloc(&mut mem, off_t1, 256, 32).unwrap();
    heap.dealloc(&mut mem, off_t3, 64, 16).unwrap();
    heap.verify_integrity(&mem).unwrap();

    // Allocate into the coalesced space and release again.
    let off_reuse = heap.alloc(&mut mem, 1200, 64).unwrap();
    // SAFETY: `off_reuse` is exclusively allocated and disjoint from `live_a/b/c`.
    unsafe {
        let reuse = std::slice::from_raw_parts_mut(mem.payload_ptr(off_reuse), 1200);
        assert!(reuse.iter().all(|&b| b == 0));
        reuse.fill(0x77);
    }
    heap.dealloc(&mut mem, off_reuse, 1200, 64).unwrap();

    // Read & verify the long-lived `&mut [u8]` references AFTER all intervening
    // allocations, deallocations, coalescing, and integrity walks!
    assert_eq!(live_a[0], 0xAA);
    assert!(live_a[1..].iter().all(|&b| b == 0x11));
    assert_eq!(live_b[511], 0xBB);
    assert!(live_b[..511].iter().all(|&b| b == 0x22));
    assert_eq!(live_c[2048], 0xCC);
    assert!(live_c[..2048].iter().all(|&b| b == 0x33));
    assert!(live_c[2049..].iter().all(|&b| b == 0x33));

    // End live borrows before freeing `a`, `b`, `c`.
    let _ = (live_a, live_b, live_c);
    heap.dealloc(&mut mem, off_b, 512, 256).unwrap();
    heap.dealloc(&mut mem, off_a, 128, 64).unwrap();
    heap.dealloc(&mut mem, off_c, 4096, 4096).unwrap();

    let stats_end = heap.verify_integrity(&mem).unwrap();
    assert_eq!(stats_end.live_allocations, 0);
    assert_eq!(stats_end.used_bytes, 0);
    assert_eq!(stats_end.block_count, 1);
    assert_eq!(stats_end.free_bytes, 64 * 1024);

    // Also prove header corruption detection still works over RawHeapMemory.
    let off_d = heap.alloc(&mut mem, 64, 16).unwrap();
    // SAFETY: corrupting the first byte of the block header directly via raw pointer.
    unsafe {
        let hdr_byte = mem.payload_ptr(off_d - HEADER_SIZE);
        *hdr_byte ^= 0xFF;
    }
    assert_eq!(heap.verify_integrity(&mem), Err(HeapError::CorruptMetadata));
    assert_eq!(
        heap.dealloc(&mut mem, off_d, 64, 16),
        Err(HeapError::CorruptMetadata)
    );
}
