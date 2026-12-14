//! Pure guarded kernel-thread stack virtual-slot allocator and atomic
//! allocation/rollback lifecycle (host-testable, `#![forbid(unsafe_code)]`).
//!
//! Each allocated thread stack occupies one fixed 32 KiB virtual slot inside
//! [`THREAD_STACK_VMAP_BASE`]:
//!
//! ```text
//! slot_base + 0x0000 .. +0x1000   4 KiB  UNMAPPED lower guard page
//! slot_base + 0x1000 .. +0x5000  16 KiB  RW + NX mapped thread stack (4 frames)
//! slot_base + 0x5000 .. +0x8000  12 KiB  UNMAPPED upper cushion
//! ```
//!
//! Every stack page is backed by an exclusively allocated, zeroed physical
//! frame mapped through the ordinary runtime dynamic mapping interface.
//! If any frame allocation or page mapping fails mid-creation,
//! [`alloc_guarded_stack`] rolls back every already-mapped page, frees every
//! already-allocated frame, and releases the virtual slot.

use crate::paging::{MapError, KERNEL_VMAP_BASE, KERNEL_VMAP_LIMIT};
use crate::phys::FrameError;
use arena_abi::elf::PAGE_SIZE;

/// Base virtual address for dynamically allocated guarded kernel-thread stacks
/// inside `KERNEL_VMAP_BASE` (offset `+16 MiB` so low vmap test addresses never
/// collide with thread stacks).
pub const THREAD_STACK_VMAP_BASE: u64 = KERNEL_VMAP_BASE + 0x0100_0000;

/// Number of mapped 4 KiB pages per kernel-thread stack (`16 KiB` usable).
pub const THREAD_STACK_PAGES: usize = 4;

/// Usable mapped byte size of one kernel-thread stack (`16 KiB`).
pub const THREAD_STACK_SIZE: u64 = (THREAD_STACK_PAGES as u64) * PAGE_SIZE;

/// Virtual byte stride per stack slot (`32 KiB`: 1 lower guard page + 4 stack
/// pages + 3 unmapped upper cushion pages).
pub const THREAD_STACK_SLOT_STRIDE: u64 = 8 * PAGE_SIZE;

/// Bounded maximum number of concurrent dynamic kernel-thread stack slots.
pub const MAX_STACK_SLOTS: usize = 64;

const _: () = assert!(
    THREAD_STACK_VMAP_BASE + (MAX_STACK_SLOTS as u64) * THREAD_STACK_SLOT_STRIDE
        <= KERNEL_VMAP_LIMIT
);
const _: () = assert!(THREAD_STACK_SIZE.is_multiple_of(16));
const _: () = assert!(THREAD_STACK_SLOT_STRIDE >= (THREAD_STACK_PAGES as u64 + 1) * PAGE_SIZE);

/// Descriptor for one live dynamically allocated guarded kernel-thread stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedStack {
    /// Virtual slot index (`0..MAX_STACK_SLOTS`).
    pub slot: u16,
    /// Virtual address of the unmapped 4 KiB guard page immediately below `bottom`.
    pub guard_addr: u64,
    /// Inclusive lowest mapped writable byte address of the stack (`guard_addr + 4 KiB`).
    pub bottom: u64,
    /// Exclusive highest mapped byte address (16-byte-aligned initial stack top).
    pub top: u64,
}

impl GuardedStack {
    /// Compute the deterministic virtual layout for `slot` (`0..MAX_STACK_SLOTS`).
    pub const fn layout_for_slot(slot: u16) -> Option<Self> {
        if (slot as usize) >= MAX_STACK_SLOTS {
            return None;
        }
        let guard_addr = THREAD_STACK_VMAP_BASE + (slot as u64) * THREAD_STACK_SLOT_STRIDE;
        let bottom = guard_addr + PAGE_SIZE;
        let top = bottom + THREAD_STACK_SIZE;
        Some(Self {
            slot,
            guard_addr,
            bottom,
            top,
        })
    }

    /// True when `rsp` lies strictly inside the mapped writable stack `(bottom, top]`.
    pub const fn contains_rsp(&self, rsp: u64) -> bool {
        rsp > self.bottom && rsp <= self.top
    }
}

/// Errors returned by guarded kernel-stack creation or reclamation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackError {
    /// All [`MAX_STACK_SLOTS`] virtual stack slots are in use.
    NoVirtualSlots,
    /// Attempted to release an out-of-range, mismatched, or already-free slot.
    InvalidSlot,
    /// Physical frame allocation or release failed.
    Frame(FrameError),
    /// Dynamic page mapping or unmapping failed.
    Map(MapError),
}

impl StackError {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            StackError::NoVirtualSlots => "no-stack-virtual-slots",
            StackError::InvalidSlot => "invalid-stack-slot",
            StackError::Frame(e) => e.as_str(),
            StackError::Map(e) => e.as_str(),
        }
    }
}

/// Bounded 64-slot virtual address allocator for guarded kernel-thread stacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackSlotAllocator {
    in_use: u64,
}

impl StackSlotAllocator {
    /// Create an empty slot allocator with all [`MAX_STACK_SLOTS`] free.
    pub const fn new() -> Self {
        Self { in_use: 0 }
    }

    /// Allocate the lowest-numbered free stack slot.
    pub fn alloc_slot(&mut self) -> Result<GuardedStack, StackError> {
        let free = !self.in_use;
        if free == 0 {
            return Err(StackError::NoVirtualSlots);
        }
        let bit = free.trailing_zeros() as u16;
        self.in_use |= 1u64 << bit;
        GuardedStack::layout_for_slot(bit).ok_or(StackError::NoVirtualSlots)
    }

    /// Release a previously allocated stack slot.
    pub fn free_slot(&mut self, stack: GuardedStack) -> Result<(), StackError> {
        let Some(expected) = GuardedStack::layout_for_slot(stack.slot) else {
            return Err(StackError::InvalidSlot);
        };
        if stack != expected {
            return Err(StackError::InvalidSlot);
        }
        let mask = 1u64 << stack.slot;
        if (self.in_use & mask) == 0 {
            return Err(StackError::InvalidSlot);
        }
        self.in_use &= !mask;
        Ok(())
    }

    /// Number of currently allocated stack slots.
    pub const fn active_slots(&self) -> usize {
        self.in_use.count_ones() as usize
    }
}

impl Default for StackSlotAllocator {
    fn default() -> Self {
        Self::new()
    }
}

/// Minimal memory operations required to back and tear down a [`GuardedStack`].
///
/// Implemented in host tests with an in-memory mock/tracker and in the kernel
/// runtime via `mm`.
pub trait StackBackend {
    /// Allocate one exclusively owned, zero-filled 4 KiB physical frame.
    fn alloc_frame(&mut self) -> Result<u64, FrameError>;
    /// Free one unmapped 4 KiB physical frame.
    fn free_frame(&mut self, phys: u64) -> Result<(), FrameError>;
    /// Map `vaddr -> paddr` as supervisor `RW + NX` through the ordinary
    /// runtime dynamic mapping interface (flushing TLB as needed).
    fn map_rw_nx(&mut self, vaddr: u64, paddr: u64) -> Result<(), MapError>;
    /// Unmap `vaddr` (flushing TLB) and return its backing physical frame.
    fn unmap_page(&mut self, vaddr: u64) -> Result<u64, MapError>;
}

/// Allocate a guarded kernel stack (`1` unmapped guard page + `4` mapped `RW+NX`
/// pages), rolling back ALL acquired frames, mappings, and the virtual slot on
/// any failure.
pub fn alloc_guarded_stack<B: StackBackend>(
    slots: &mut StackSlotAllocator,
    backend: &mut B,
) -> Result<GuardedStack, StackError> {
    let stack = slots.alloc_slot()?;
    let mut frames = [0u64; THREAD_STACK_PAGES];

    for (i, frame_slot) in frames.iter_mut().enumerate() {
        let phys = match backend.alloc_frame() {
            Ok(p) => p,
            Err(e) => {
                rollback_stack(slots, backend, stack, &frames, i, None);
                return Err(StackError::Frame(e));
            }
        };
        let vaddr = stack.bottom + (i as u64) * PAGE_SIZE;
        if let Err(e) = backend.map_rw_nx(vaddr, phys) {
            rollback_stack(slots, backend, stack, &frames, i, Some(phys));
            return Err(StackError::Map(e));
        }
        *frame_slot = phys;
    }

    Ok(stack)
}

/// Unmap all mapped stack pages BEFORE freeing their backing physical frames,
/// then release the virtual stack slot.
///
/// Caller MUST NOT be executing on `stack`.
pub fn free_guarded_stack<B: StackBackend>(
    slots: &mut StackSlotAllocator,
    backend: &mut B,
    stack: GuardedStack,
) -> Result<(), StackError> {
    // Validate slot ownership before mutating mappings.
    let Some(expected) = GuardedStack::layout_for_slot(stack.slot) else {
        return Err(StackError::InvalidSlot);
    };
    if stack != expected || (slots.in_use & (1u64 << stack.slot)) == 0 {
        return Err(StackError::InvalidSlot);
    }

    let mut frames = [0u64; THREAD_STACK_PAGES];
    for (i, frame_slot) in frames.iter_mut().enumerate() {
        let vaddr = stack.bottom + (i as u64) * PAGE_SIZE;
        *frame_slot = backend.unmap_page(vaddr).map_err(StackError::Map)?;
    }
    for phys in frames {
        backend.free_frame(phys).map_err(StackError::Frame)?;
    }
    slots.free_slot(stack)
}

fn rollback_stack<B: StackBackend>(
    slots: &mut StackSlotAllocator,
    backend: &mut B,
    stack: GuardedStack,
    frames: &[u64; THREAD_STACK_PAGES],
    mapped: usize,
    unmapped_extra_frame: Option<u64>,
) {
    // Unmap mapped pages first, then free frames (unmap-before-free invariant).
    for i in (0..mapped).rev() {
        let vaddr = stack.bottom + (i as u64) * PAGE_SIZE;
        let _ = backend.unmap_page(vaddr);
        let _ = backend.free_frame(frames[i]);
    }
    if let Some(extra) = unmapped_extra_frame {
        let _ = backend.free_frame(extra);
    }
    let _ = slots.free_slot(stack);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paging::{PagePerms, PageTableMemory, PageTableRoot, PT_ENTRIES};
    use crate::phys::{FrameMapState, FrameState, FrameTracker};
    use arena_abi::handoff::MemoryDescriptor;
    use arena_abi::validate::MEMORY_TYPE_CONVENTIONAL;
    use std::collections::BTreeMap;

    struct RealBackedEnv {
        tracker: FrameTracker,
        bitmap: Vec<u64>,
        tables: BTreeMap<u64, [u64; PT_ENTRIES]>,
        root: PageTableRoot,
        fail_alloc_at: Option<usize>,
        fail_map_at: Option<usize>,
        alloc_calls: usize,
        map_calls: usize,
    }

    impl RealBackedEnv {
        fn new(pages: u64) -> Self {
            let map = [MemoryDescriptor {
                type_id: MEMORY_TYPE_CONVENTIONAL,
                physical_start: 0x10_0000,
                virtual_start: 0x10_0000,
                number_of_pages: pages,
                attribute: 0,
            }];
            let mut tracker = FrameTracker::from_memory_map(&map, &[], 40).unwrap();
            let mut bitmap = vec![0u64; tracker.required_bitmap_words()];
            let pml4 = tracker.alloc_frame(&mut bitmap).unwrap();
            tracker
                .mark_infrastructure_frame(&mut bitmap, pml4)
                .unwrap();
            let mut tables = BTreeMap::new();
            tables.insert(pml4, [0u64; PT_ENTRIES]);
            let root = PageTableRoot::new(pml4, 1u64 << 40).unwrap();
            Self {
                tracker,
                bitmap,
                tables,
                root,
                fail_alloc_at: None,
                fail_map_at: None,
                alloc_calls: 0,
                map_calls: 0,
            }
        }
    }

    struct EnvMem<'a> {
        tracker: &'a mut FrameTracker,
        bitmap: &'a mut [u64],
        tables: &'a mut BTreeMap<u64, [u64; PT_ENTRIES]>,
    }

    impl PageTableMemory for EnvMem<'_> {
        fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
            self.tables[&table_phys][index]
        }

        fn write_entry(&mut self, table_phys: u64, index: usize, value: u64) {
            self.tables.get_mut(&table_phys).unwrap()[index] = value;
        }

        fn alloc_zeroed_table(&mut self) -> Result<u64, MapError> {
            let p = self
                .tracker
                .alloc_frame(self.bitmap)
                .map_err(|_| MapError::OutOfMemory)?;
            self.tracker
                .mark_infrastructure_frame(self.bitmap, p)
                .map_err(|_| MapError::InfrastructureFrame)?;
            self.tables.insert(p, [0u64; PT_ENTRIES]);
            Ok(p)
        }

        fn frame_state(&self, paddr: u64) -> FrameState {
            self.tracker.frame_state(self.bitmap, paddr)
        }

        fn frame_map_state(&self, paddr: u64) -> Option<FrameMapState> {
            self.tracker.frame_map_state(self.bitmap, paddr)
        }

        fn set_frame_map_state(&mut self, paddr: u64, state: FrameMapState) {
            self.tracker
                .set_frame_map_state(self.bitmap, paddr, state)
                .unwrap();
        }
    }

    impl StackBackend for RealBackedEnv {
        fn alloc_frame(&mut self) -> Result<u64, FrameError> {
            let idx = self.alloc_calls;
            self.alloc_calls += 1;
            if self.fail_alloc_at == Some(idx) {
                return Err(FrameError::OutOfMemory);
            }
            self.tracker.alloc_frame(&mut self.bitmap)
        }

        fn free_frame(&mut self, phys: u64) -> Result<(), FrameError> {
            self.tracker.free_frame(&mut self.bitmap, phys)
        }

        fn map_rw_nx(&mut self, vaddr: u64, paddr: u64) -> Result<(), MapError> {
            let idx = self.map_calls;
            self.map_calls += 1;
            if self.fail_map_at == Some(idx) {
                return Err(MapError::OutOfMemory);
            }
            let mut mem = EnvMem {
                tracker: &mut self.tracker,
                bitmap: &mut self.bitmap,
                tables: &mut self.tables,
            };
            self.root
                .map_page(&mut mem, vaddr, paddr, PagePerms::KERNEL_RW)
                .map(|_| ())
        }

        fn unmap_page(&mut self, vaddr: u64) -> Result<u64, MapError> {
            let mut mem = EnvMem {
                tracker: &mut self.tracker,
                bitmap: &mut self.bitmap,
                tables: &mut self.tables,
            };
            self.root.unmap_page(&mut mem, vaddr).map(|(phys, _)| phys)
        }
    }

    #[test]
    fn stack_alloc_free_preserves_guard_page_perms_and_exact_accounting() {
        let mut env = RealBackedEnv::new(128);
        let mut slots = StackSlotAllocator::new();

        // Warm slot 0 page tables so we can check exact frame delta across cycles.
        let s0 = alloc_guarded_stack(&mut slots, &mut env).unwrap();
        assert_eq!(s0.slot, 0);
        assert_eq!(s0.bottom, s0.guard_addr + PAGE_SIZE);
        assert_eq!(s0.top, s0.bottom + THREAD_STACK_SIZE);
        assert_eq!(s0.top % 16, 0);
        assert!(s0.contains_rsp(s0.top));
        assert!(!s0.contains_rsp(s0.bottom));
        assert!(!s0.contains_rsp(s0.guard_addr));

        // Guard page MUST remain unmapped; all stack pages MUST be RW+NX.
        {
            let mem = EnvMem {
                tracker: &mut env.tracker,
                bitmap: &mut env.bitmap,
                tables: &mut env.tables,
            };
            assert!(env.root.translate(&mem, s0.guard_addr).is_none());
            for i in 0..THREAD_STACK_PAGES {
                let va = s0.bottom + (i as u64) * PAGE_SIZE;
                let t = env.root.translate(&mem, va).unwrap();
                assert!(t.writable && !t.executable && !t.user);
            }
            assert!(env.root.translate(&mem, s0.top).is_none());
        }

        free_guarded_stack(&mut slots, &mut env, s0).unwrap();
        assert_eq!(slots.active_slots(), 0);
        assert_eq!(
            free_guarded_stack(&mut slots, &mut env, s0),
            Err(StackError::InvalidSlot)
        );

        let baseline = env.tracker.stats();
        for _ in 0..16 {
            let s = alloc_guarded_stack(&mut slots, &mut env).unwrap();
            assert_eq!(s.slot, 0);
            free_guarded_stack(&mut slots, &mut env, s).unwrap();
        }
        assert_eq!(env.tracker.stats().free_frames, baseline.free_frames);
        assert_eq!(
            env.tracker.stats().allocated_frames,
            baseline.allocated_frames
        );
    }

    #[test]
    fn stack_creation_failure_rolls_back_every_frame_mapping_and_slot() {
        for fail_idx in 0..THREAD_STACK_PAGES {
            // Test frame allocation failure at step `fail_idx`.
            let mut env = RealBackedEnv::new(128);
            let mut slots = StackSlotAllocator::new();
            // Warm page tables for slot 0 so PT frames don't obscure frame delta.
            let warm = alloc_guarded_stack(&mut slots, &mut env).unwrap();
            free_guarded_stack(&mut slots, &mut env, warm).unwrap();

            let before = env.tracker.stats();
            env.alloc_calls = 0;
            env.map_calls = 0;
            env.fail_alloc_at = Some(fail_idx);

            assert_eq!(
                alloc_guarded_stack(&mut slots, &mut env),
                Err(StackError::Frame(FrameError::OutOfMemory))
            );
            assert_eq!(slots.active_slots(), 0, "virtual slot must roll back");
            assert_eq!(
                env.tracker.stats().free_frames,
                before.free_frames,
                "frame alloc rollback at {fail_idx} leaked frames"
            );
            let layout = GuardedStack::layout_for_slot(0).unwrap();
            let mem = EnvMem {
                tracker: &mut env.tracker,
                bitmap: &mut env.bitmap,
                tables: &mut env.tables,
            };
            for i in 0..THREAD_STACK_PAGES {
                assert!(env
                    .root
                    .translate(&mem, layout.bottom + (i as u64) * PAGE_SIZE)
                    .is_none());
            }
        }

        for fail_idx in 0..THREAD_STACK_PAGES {
            // Test page mapping failure at step `fail_idx`.
            let mut env = RealBackedEnv::new(128);
            let mut slots = StackSlotAllocator::new();
            let warm = alloc_guarded_stack(&mut slots, &mut env).unwrap();
            free_guarded_stack(&mut slots, &mut env, warm).unwrap();

            let before = env.tracker.stats();
            env.alloc_calls = 0;
            env.map_calls = 0;
            env.fail_map_at = Some(fail_idx);

            assert_eq!(
                alloc_guarded_stack(&mut slots, &mut env),
                Err(StackError::Map(MapError::OutOfMemory))
            );
            assert_eq!(slots.active_slots(), 0, "virtual slot must roll back");
            assert_eq!(
                env.tracker.stats().free_frames,
                before.free_frames,
                "map failure rollback at {fail_idx} leaked frames"
            );
            let layout = GuardedStack::layout_for_slot(0).unwrap();
            let mem = EnvMem {
                tracker: &mut env.tracker,
                bitmap: &mut env.bitmap,
                tables: &mut env.tables,
            };
            for i in 0..THREAD_STACK_PAGES {
                assert!(env
                    .root
                    .translate(&mem, layout.bottom + (i as u64) * PAGE_SIZE)
                    .is_none());
            }
        }
    }

    #[test]
    fn stack_slot_exhaustion_and_reuse() {
        let mut slots = StackSlotAllocator::new();
        let mut allocated = Vec::new();
        for i in 0..MAX_STACK_SLOTS {
            let s = slots.alloc_slot().unwrap();
            assert_eq!(s.slot as usize, i);
            allocated.push(s);
        }
        assert_eq!(slots.active_slots(), MAX_STACK_SLOTS);
        assert_eq!(slots.alloc_slot(), Err(StackError::NoVirtualSlots));

        // Release slot 17 and verify exact reuse.
        slots.free_slot(allocated[17]).unwrap();
        assert_eq!(slots.active_slots(), MAX_STACK_SLOTS - 1);
        let reused = slots.alloc_slot().unwrap();
        assert_eq!(reused.slot, 17);

        // Tampered descriptor is rejected.
        let mut bad = reused;
        bad.top += PAGE_SIZE;
        assert_eq!(slots.free_slot(bad), Err(StackError::InvalidSlot));
    }
}
