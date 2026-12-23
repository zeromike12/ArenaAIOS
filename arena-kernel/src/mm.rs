//! Kernel physical & virtual memory runtime, safe `CR3` switch, and bounded
//! `#[global_allocator]` kernel heap (P02).
//!
//! # Initialization ordering (ADR-0008)
//!
//! 1. `BootInfo` validated (`arena_abi::validate`, zero allocations).
//! 2. Kernel GDT/TSS/IST1/IDT/PIC/PIT installed (`runtime::init_cpu_and_interrupts`,
//!    static `.bss`, `IF = 0`, zero allocations).
//! 3. [`init_memory`] executes with `IF = 0`:
//!    - inspects CPU paging capabilities (`MAXPHYSADDR`, `MAXLINADDR >= 48`,
//!      `NX`, 4-level PAE, fail closed on `LA57`);
//!    - collects explicit physical reservations (page 0, kernel image,
//!      segments, initial stack + guard page, `BootInfo`, loader arena,
//!      GDT/TSS/IDT/IST1, ACPI, framebuffer) and walks the active inherited
//!      `CR3` page-table tree so no inherited PT frame can ever be allocated;
//!    - places the dual bitmap dynamically in a clean conventional RAM window,
//!      zeroes it, and locks the metadata frames + every inherited PT frame;
//!    - builds and validates a complete 4-level kernel page-table hierarchy
//!      (strict W^X, filtered HHDM with zero writable aliases for protected
//!      kernel pages, unmapped stack guard page, conservative UC framebuffer);
//!    - enables and verifies `EFER.NXE` and `CR0.WP`;
//!    - rebases internal metadata access to HHDM and activates the new `CR3`;
//!    - allocates backing frames, maps the bounded higher-half kernel heap
//!      flanked by unmapped lower and upper guard pages, and initializes
//!      [`BoundedHeap`].
//!
//! # Single-CPU & interrupt-context invariants
//!
//! * P02 is strictly single-CPU (`-smp 1`).
//! * [`with_mm`] masks interrupts while holding `MM_LOCKED` and fails closed on
//!   reentrancy. Interrupt and exception handlers MUST NOT allocate from the
//!   heap or mutate page tables in P02.

use crate::arch;
use crate::cpu_tables;
use crate::heap::{BoundedHeap, HeapError, HeapMemory, HeapStats};
use crate::paging::{
    is_canonical_48, kernel_va_to_phys, phys_to_hhdm, pte_is_huge, pte_is_present, pte_phys_addr,
    validate_cpu_paging_caps, DestroyStats, MapError, PagePerms, PageTableMemory, PageTableRoot,
    TlbInvalidations, Translation, CR0_WP, EFER_NXE, HHDM_BASE, KERNEL_BOOT_DATA_BASE,
    KERNEL_BOOT_STACK_VIRT_TOP, KERNEL_HEAP_BASE, KERNEL_HEAP_DEFAULT_SIZE, KERNEL_HEAP_GUARD_LOW,
    KERNEL_HEAP_MIN_SIZE, KERNEL_VIRT_BASE, MSR_IA32_EFER, PTE_ADDR_MASK, PT_ENTRIES,
};
#[cfg(feature = "test-exit")]
use crate::phys::FrameStats;
use crate::phys::{FrameError, FrameMapState, FrameState, FrameTracker, PhysRange};
use crate::runtime;
use crate::serial;
use crate::stack::{
    alloc_guarded_stack, free_guarded_stack, GuardedStack, StackBackend, StackError,
    StackSlotAllocator,
};
use crate::sync::IrqLock;
use crate::traps;
use arena_abi::elf::{align_down, LOADER_ARENA_SIZE, LOADER_MAX_SEGMENTS, PAGE_SIZE};
use arena_abi::handoff::{BootInfo, MemoryDescriptor, SegmentRecord};
use core::alloc::{GlobalAlloc, Layout};

/// Read-only sentinel placed in `.rodata` so pre-CR3 validation and guest W^X
/// tests have a known, immutable read-only kernel address.
pub static RODATA_SENTINEL: u64 = 0x524F_4441_5441_5345; // "RODATASE"

/// Maximum inherited PT frames cached in a fast stack array during bootstrap
/// placement; if firmware somehow exceeds this count, placement falls back to
/// re-walking `old_cr3` so there is no arbitrary firmware PT cap.
const INHERITED_PT_CACHE_CAP: usize = 128;

/// Snapshot of initialized kernel memory subsystem state for diagnostics,
/// higher-half boot-data access, and guest qualification tests.
#[derive(Clone, Copy, Debug)]
pub struct MemorySummary {
    /// Physical address width in bits reported by CPUID `0x8000_0008`.
    pub phys_bits: u8,
    /// Inherited bootstrap `CR3` physical PML4 address (preserved, never freed).
    pub old_cr3: u64,
    /// Active kernel-owned `CR3` physical PML4 address (zero lower-half mappings).
    pub new_cr3: u64,
    /// Number of active inherited PT frames discovered and locked.
    pub inherited_pt_frames: u64,
    /// Number of 4 KiB page-table frames allocated for the kernel address space.
    pub kernel_pt_frames: u64,
    /// Physical address of dynamically placed frame-allocator metadata.
    pub meta_phys: u64,
    /// Metadata size in bytes (page-aligned).
    pub meta_bytes: u64,
    /// Permanent higher-half virtual address of the `RO + NX` [`BootInfo`] page.
    pub boot_info_va: u64,
    /// Permanent higher-half virtual address of the GOP framebuffer (`DEVICE_RW`), if present.
    pub framebuffer_va: Option<u64>,
    /// Permanent higher-half virtual address of the ACPI RSDP (`RO + NX`), if present.
    pub acpi_rsdp_va: Option<u64>,
    /// Higher-half virtual address of the unmapped kernel boot stack guard page.
    pub stack_guard_va: u64,
    /// Physical address of the reserved kernel boot stack guard frame.
    pub stack_guard_phys: u64,
    /// True iff all 256 lower-half PML4 entries (`0..256`) in `new_cr3` are zero.
    pub lower_half_empty: bool,
    /// Virtual base address of the bounded kernel heap.
    pub heap_base: u64,
    /// Mapped byte span of the bounded kernel heap.
    pub heap_size: u64,
    /// Virtual address of the unmapped lower heap guard page.
    #[cfg(feature = "test-exit")]
    pub heap_guard_low: u64,
    /// Virtual address of the unmapped upper heap guard page.
    #[cfg(feature = "test-exit")]
    pub heap_guard_high: u64,
}

impl MemorySummary {
    /// Borrow the validated [`BootInfo`] through its permanent higher-half
    /// `RO + NX` mapping in `new_cr3`.
    ///
    /// Callers MUST switch to this reference after [`init_memory`] returns,
    /// because the loader's original lower-half identity mapping is unmapped
    /// once `new_cr3` is activated.
    pub fn boot_info(&self) -> &'static BootInfo {
        // SAFETY: `init_memory` validated `BootInfo`, mapped `self.boot_info_va`
        // permanently `RO + NX` over the reserved `EfiLoaderData` handoff page
        // in `new_cr3`, and activated `new_cr3` before returning `self`. The
        // backing page is never unmapped, mutated, or freed.
        unsafe { &*(self.boot_info_va as *const BootInfo) }
    }
}

/// Range-scoped raw-pointer [`HeapMemory`] over the mapped higher-half kernel
/// heap.
///
/// Never constructs a Rust slice (`&[u8]` or `&mut [u8]`) spanning the complete
/// heap, preventing Stacked/Tree Borrows aliasing violations with live
/// allocations returned to callers of [`ArenaGlobalAllocator`] or
/// [`heap_try_alloc`].
struct RawHeapMemory {
    base: *mut u8,
    len: usize,
}

impl HeapMemory for RawHeapMemory {
    fn len(&self) -> usize {
        self.len
    }

    fn read_bytes(&self, off: usize, dst: &mut [u8]) -> Result<(), HeapError> {
        let end = off
            .checked_add(dst.len())
            .ok_or(HeapError::CorruptMetadata)?;
        if self.base.is_null() || end > self.len {
            return Err(HeapError::CorruptMetadata);
        }
        // SAFETY: `self.base..+self.len` is mapped `RW + NX` over owned frames
        // inside the exclusive `with_mm` critical section, `dst` is a disjoint
        // stack buffer, and `BoundedHeap` reads only 32-byte block headers
        // strictly disjoint from live caller payloads.
        unsafe {
            core::ptr::copy_nonoverlapping(self.base.add(off), dst.as_mut_ptr(), dst.len());
        }
        Ok(())
    }

    fn write_bytes(&mut self, off: usize, src: &[u8]) -> Result<(), HeapError> {
        let end = off
            .checked_add(src.len())
            .ok_or(HeapError::CorruptMetadata)?;
        if self.base.is_null() || end > self.len {
            return Err(HeapError::CorruptMetadata);
        }
        // SAFETY: `self.base..+self.len` is mapped `RW + NX` over owned frames
        // inside the exclusive `with_mm` critical section, `src` is a disjoint
        // stack buffer, and `BoundedHeap` writes only 32-byte block headers
        // strictly disjoint from live caller payloads.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), self.base.add(off), src.len());
        }
        Ok(())
    }

    fn zero_range(&mut self, off: usize, len: usize) -> Result<(), HeapError> {
        let end = off.checked_add(len).ok_or(HeapError::CorruptMetadata)?;
        if self.base.is_null() || end > self.len {
            return Err(HeapError::CorruptMetadata);
        }
        // SAFETY: `self.base..+self.len` is mapped `RW + NX` over owned frames
        // inside the exclusive `with_mm` critical section, and `BoundedHeap`
        // zeroes only unowned/newly-allocated/just-freed ranges, never live
        // caller payloads.
        unsafe {
            core::ptr::write_bytes(self.base.add(off), 0, len);
        }
        Ok(())
    }
}

/// Maximum number of concurrent per-process user address spaces managed by
/// [`MmState`].
pub const MAX_ADDRESS_SPACES: usize = 32;

/// Lowest permitted ordinary user-space virtual address (page 0 is forbidden).
pub const USER_VA_MIN: u64 = PAGE_SIZE;

/// Exclusive upper bound for ordinary user-space virtual mappings (leaves the
/// top canonical user page `0x0000_7FFF_FFFF_F000` unmapped as a `SYSRETQ`
/// non-canonical boundary guard).
pub const USER_VA_MAX_EXCLUSIVE: u64 = 0x0000_7FFF_FFFF_F000;

/// Generation-checked opaque identifier for a kernel-managed user address
/// space (`CR3` / lower-half page-table tree).
///
/// Packs the slot index in bits `0..16` and a non-zero monotonic generation
/// counter in bits `16..64` so stale handles after destruction cannot alias a
/// reused slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressSpaceId(u64);

impl AddressSpaceId {
    const fn new(slot: usize, generation: u64) -> Self {
        Self((generation << 16) | ((slot as u64) & 0xFFFF))
    }

    const fn slot(self) -> usize {
        (self.0 & 0xFFFF) as usize
    }

    const fn generation(self) -> u64 {
        self.0 >> 16
    }

    /// Raw packed 64-bit representation for diagnostics and logging.
    #[allow(dead_code)]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy)]
struct AddressSpaceSlot {
    generation: u64,
    root: Option<PageTableRoot>,
}

impl AddressSpaceSlot {
    const EMPTY: Self = Self {
        generation: 0,
        root: None,
    };
}

struct MmState {
    initialized: bool,
    hhdm_active: bool,
    phys_bits: u8,
    max_phys_addr: u64,
    old_cr3: u64,
    inherited_pt_frames: u64,
    meta_phys: u64,
    meta_vaddr: u64,
    meta_words: usize,
    stack_guard_va: u64,
    heap_ptr: *mut u8,
    heap_size: u64,
    tracker: Option<FrameTracker>,
    root: Option<PageTableRoot>,
    heap: Option<BoundedHeap>,
    stack_slots: StackSlotAllocator,
    address_spaces: [AddressSpaceSlot; MAX_ADDRESS_SPACES],
    next_as_generation: u64,
}

// SAFETY: `MmState` is accessed exclusively through `MM: IrqLock<MmState>` on a
// single CPU (`-smp 1`) with interrupts masked and IRQ-context entry forbidden;
// `heap_ptr` points to the permanently mapped higher-half kernel heap.
unsafe impl Send for MmState {}

impl MmState {
    const UNINIT: Self = Self {
        initialized: false,
        hhdm_active: false,
        phys_bits: 0,
        max_phys_addr: 0,
        old_cr3: 0,
        inherited_pt_frames: 0,
        meta_phys: 0,
        meta_vaddr: 0,
        meta_words: 0,
        stack_guard_va: 0,
        heap_ptr: core::ptr::null_mut(),
        heap_size: 0,
        tracker: None,
        root: None,
        heap: None,
        stack_slots: StackSlotAllocator::new(),
        address_spaces: [AddressSpaceSlot::EMPTY; MAX_ADDRESS_SPACES],
        next_as_generation: 1,
    };

    fn lookup_address_space(&self, id: AddressSpaceId) -> Option<&PageTableRoot> {
        let gen = id.generation();
        let slot_idx = id.slot();
        if gen == 0 || slot_idx >= MAX_ADDRESS_SPACES {
            return None;
        }
        let slot = &self.address_spaces[slot_idx];
        if slot.generation != gen {
            return None;
        }
        slot.root.as_ref()
    }

    fn alloc_generation(&mut self) -> u64 {
        let g = self.next_as_generation;
        let next = g.wrapping_add(1) & 0x0000_FFFF_FFFF_FFFF;
        self.next_as_generation = if next == 0 { 1 } else { next };
        g
    }

    fn phys_to_access(&self, phys: u64) -> u64 {
        if self.hhdm_active {
            HHDM_BASE + phys
        } else {
            phys
        }
    }

    /// Borrow the dynamically placed dual bitmap + mapping-state metadata slice.
    ///
    /// # Safety
    ///
    /// Caller holds exclusive access via `MM` (`IrqLock`, single CPU, `IF = 0`),
    /// and `meta_vaddr..meta_vaddr + meta_words * 8` is mapped `RW + NX`.
    unsafe fn bitmap_mut(&self) -> &'static mut [u64] {
        // SAFETY: delegated to exclusive critical-section invariant.
        unsafe { core::slice::from_raw_parts_mut(self.meta_vaddr as *mut u64, self.meta_words) }
    }

    /// Borrow the dynamically placed metadata slice read-only.
    ///
    /// # Safety
    ///
    /// Caller holds exclusive access via `MM`.
    unsafe fn bitmap(&self) -> &'static [u64] {
        // SAFETY: delegated to exclusive critical-section invariant.
        unsafe { core::slice::from_raw_parts(self.meta_vaddr as *const u64, self.meta_words) }
    }

    /// Construct a range-scoped raw-pointer handle to the mapped kernel heap.
    ///
    /// # Safety
    ///
    /// Caller holds exclusive access via `MM`, and
    /// `heap_ptr..heap_ptr + heap_size` is mapped `RW + NX` over owned frames.
    unsafe fn heap_mem(&self) -> RawHeapMemory {
        RawHeapMemory {
            base: self.heap_ptr,
            len: self.heap_size as usize,
        }
    }

    /// Allocate one zero-filled 4 KiB physical frame.
    fn alloc_zeroed_frame_inner(&mut self) -> Result<u64, FrameError> {
        let access_base = if self.hhdm_active { HHDM_BASE } else { 0 };
        let bitmap = unsafe { self.bitmap_mut() };
        let tracker = self.tracker.as_mut().ok_or(FrameError::OutOfMemory)?;
        let phys = tracker.alloc_frame(bitmap)?;
        let dst = (access_base + phys) as *mut u8;
        // SAFETY: `phys` was just exclusively allocated from managed
        // conventional RAM and is mapped `RW + NX` (identity pre-CR3 or HHDM
        // post-CR3). Zeroing satisfies AGENTS.md #8 before any consumer sees it.
        unsafe {
            core::ptr::write_bytes(dst, 0, PAGE_SIZE as usize);
        }
        Ok(phys)
    }
}

/// Non-reentrant, IRQ-forbidden memory subsystem lock (`MM`).
///
/// Interrupt and exception handlers MUST NEVER allocate heap memory, free
/// stacks, or enter memory-management critical sections (P03 invariant).
static MM: IrqLock<MmState> = IrqLock::new(
    MmState::UNINIT,
    true,
    "mm-reentrant-access",
    "mm-in-irq-context",
);

/// Execute `f` with exclusive access to [`MM`], masking interrupts across the
/// critical section and failing closed on reentrant or IRQ-context entry.
fn with_mm<R>(f: impl FnOnce(&mut MmState) -> R) -> R {
    let mut guard = MM.lock();
    f(&mut guard)
}

/// Concrete [`PageTableMemory`] implementation backed by the live kernel
/// physical allocator and either identity mapping (pre-CR3) or HHDM (post-CR3).
struct KernelTableMem<'a> {
    tracker: &'a mut FrameTracker,
    bitmap: &'a mut [u64],
    phys_offset: u64,
}

impl PageTableMemory for KernelTableMem<'_> {
    fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
        debug_assert!(index < PT_ENTRIES);
        let ptr = (self.phys_offset + table_phys) as *const u64;
        // SAFETY: `table_phys` is a validated 4 KiB-aligned page-table frame
        // mapped via `phys_offset` (`0` pre-CR3, `HHDM_BASE` post-CR3).
        unsafe { core::ptr::read_volatile(ptr.add(index)) }
    }

    fn write_entry(&mut self, table_phys: u64, index: usize, value: u64) {
        debug_assert!(index < PT_ENTRIES);
        let ptr = (self.phys_offset + table_phys) as *mut u64;
        // SAFETY: `table_phys` is a kernel-owned page-table frame mapped
        // writable via `phys_offset` (`RW + NX`).
        unsafe { core::ptr::write_volatile(ptr.add(index), value) }
    }

    fn alloc_zeroed_table(&mut self) -> Result<u64, MapError> {
        let phys = self
            .tracker
            .alloc_frame(self.bitmap)
            .map_err(|_| MapError::OutOfMemory)?;
        if self
            .tracker
            .mark_infrastructure_frame(self.bitmap, phys)
            .is_err()
        {
            let _ = self.tracker.free_frame(self.bitmap, phys);
            return Err(MapError::InfrastructureFrame);
        }
        let dst = (self.phys_offset + phys) as *mut u8;
        // SAFETY: `phys` was exclusively allocated from managed conventional
        // RAM and is mapped writable via `phys_offset`.
        unsafe {
            core::ptr::write_bytes(dst, 0, PAGE_SIZE as usize);
        }
        Ok(phys)
    }

    fn frame_state(&self, paddr: u64) -> FrameState {
        self.tracker.frame_state(self.bitmap, paddr)
    }

    fn frame_map_state(&self, paddr: u64) -> Option<FrameMapState> {
        self.tracker.frame_map_state(self.bitmap, paddr)
    }

    fn set_frame_map_state(&mut self, paddr: u64, state: FrameMapState) {
        if let Err(e) = self.tracker.set_frame_map_state(self.bitmap, paddr, state) {
            runtime::fault_fail(e.as_str());
        }
    }

    fn free_leaf_frame(&mut self, paddr: u64) -> Result<(), MapError> {
        if self.tracker.frame_state(self.bitmap, paddr) != FrameState::Allocated {
            return Err(MapError::UnownedFrame);
        }
        if self.tracker.frame_map_state(self.bitmap, paddr) != Some(FrameMapState::Unmapped) {
            return Err(MapError::AliasWxConflict);
        }
        let dst = (self.phys_offset + paddr) as *mut u8;
        // SAFETY: `paddr` is an exclusively allocated, unmapped managed frame
        // whose HHDM mapping has already been restored to `RW + NX` and TLB-
        // invalidated. Zeroing before free satisfies AGENTS.md #8.
        unsafe {
            core::ptr::write_bytes(dst, 0, PAGE_SIZE as usize);
        }
        self.tracker
            .free_frame(self.bitmap, paddr)
            .map_err(|_| MapError::AliasWxConflict)
    }

    fn free_table_frame(&mut self, table_phys: u64) -> Result<(), MapError> {
        if self.tracker.frame_state(self.bitmap, table_phys) != FrameState::Allocated {
            return Err(MapError::UnownedFrame);
        }
        if self.tracker.frame_map_state(self.bitmap, table_phys)
            != Some(FrameMapState::Infrastructure)
        {
            return Err(MapError::InfrastructureFrame);
        }
        let dst = (self.phys_offset + table_phys) as *mut u8;
        // SAFETY: `table_phys` is a detached, exclusively owned paging-
        // structure frame mapped `RW + NX` via `phys_offset`. Zeroing before
        // returning to the allocator prevents stale PTE disclosure (AGENTS.md #8).
        unsafe {
            core::ptr::write_bytes(dst, 0, PAGE_SIZE as usize);
        }
        self.tracker
            .free_infrastructure_frame(self.bitmap, table_phys)
            .map_err(|_| MapError::InfrastructureFrame)
    }

    fn invalidate_tlb_page(&mut self, vaddr: u64) {
        arch::invlpg(vaddr);
    }
}

/// Read-only [`PageTableMemory`] view for translations and pre-CR3 validation.
struct ReadOnlyTableMem<'a> {
    tracker: &'a FrameTracker,
    bitmap: &'a [u64],
    phys_offset: u64,
}

impl PageTableMemory for ReadOnlyTableMem<'_> {
    fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
        debug_assert!(index < PT_ENTRIES);
        let ptr = (self.phys_offset + table_phys) as *const u64;
        // SAFETY: `table_phys` is a validated 4 KiB-aligned page-table frame
        // mapped via `phys_offset`.
        unsafe { core::ptr::read_volatile(ptr.add(index)) }
    }

    fn write_entry(&mut self, _table_phys: u64, _index: usize, _value: u64) {
        unreachable!("ReadOnlyTableMem cannot mutate entries");
    }

    fn alloc_zeroed_table(&mut self) -> Result<u64, MapError> {
        Err(MapError::OutOfMemory)
    }

    fn frame_state(&self, paddr: u64) -> FrameState {
        self.tracker.frame_state(self.bitmap, paddr)
    }

    fn frame_map_state(&self, paddr: u64) -> Option<FrameMapState> {
        self.tracker.frame_map_state(self.bitmap, paddr)
    }

    fn set_frame_map_state(&mut self, _paddr: u64, _state: FrameMapState) {
        unreachable!("ReadOnlyTableMem cannot mutate map state");
    }
}

/// Walk the active 4-level inherited UEFI page-table hierarchy rooted at
/// `old_cr3` (while identity mapping is still active) and invoke `visit` with
/// the 4 KiB physical address of every active paging-structure frame.
///
/// Respects 1 GiB (`PDPT` `PS`) and 2 MiB (`PD` `PS`) huge-page entries so only
/// real paging-structure frames are visited.
///
/// # Safety
///
/// Must execute before switching `CR3` while inherited UEFI identity mappings
/// cover all active paging-structure frames referenced by `old_cr3`.
unsafe fn visit_inherited_pt_frames(old_cr3: u64, max_phys_addr: u64, mut visit: impl FnMut(u64)) {
    let pml4_phys = old_cr3 & PTE_ADDR_MASK;
    if pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_SIZE) || pml4_phys >= max_phys_addr {
        return;
    }
    visit(pml4_phys);
    let read_table = |phys: u64, idx: usize| -> u64 {
        // SAFETY: inherited active paging structure is readable in identity space.
        unsafe { core::ptr::read_volatile((phys as *const u64).add(idx)) }
    };

    for i4 in 0..PT_ENTRIES {
        let e4 = read_table(pml4_phys, i4);
        if !pte_is_present(e4) {
            continue;
        }
        let pdpt_phys = pte_phys_addr(e4);
        if pdpt_phys == 0 || pdpt_phys >= max_phys_addr || pdpt_phys == pml4_phys {
            continue;
        }
        visit(pdpt_phys);

        for i3 in 0..PT_ENTRIES {
            let e3 = read_table(pdpt_phys, i3);
            if !pte_is_present(e3) || pte_is_huge(e3) {
                continue;
            }
            let pd_phys = pte_phys_addr(e3);
            if pd_phys == 0 || pd_phys >= max_phys_addr || pd_phys == pdpt_phys {
                continue;
            }
            visit(pd_phys);

            for i2 in 0..PT_ENTRIES {
                let e2 = read_table(pd_phys, i2);
                if !pte_is_present(e2) || pte_is_huge(e2) {
                    continue;
                }
                let pt_phys = pte_phys_addr(e2);
                if pt_phys == 0 || pt_phys >= max_phys_addr || pt_phys == pd_phys {
                    continue;
                }
                visit(pt_phys);
            }
        }
    }
}

struct InheritedPtSet {
    frames: [u64; INHERITED_PT_CACHE_CAP],
    count: usize,
    overflowed: bool,
    old_cr3: u64,
    max_phys_addr: u64,
}

impl InheritedPtSet {
    /// Collect active inherited page-table frames while `old_cr3` is active.
    ///
    /// # Safety
    ///
    /// Must be called before switching `CR3`.
    unsafe fn capture(old_cr3: u64, max_phys_addr: u64) -> Self {
        let mut set = Self {
            frames: [0; INHERITED_PT_CACHE_CAP],
            count: 0,
            overflowed: false,
            old_cr3,
            max_phys_addr,
        };
        // SAFETY: inherited identity paging active.
        unsafe {
            visit_inherited_pt_frames(old_cr3, max_phys_addr, |phys| {
                // Deduplicate in the cached slice.
                for &existing in &set.frames[..set.count] {
                    if existing == phys {
                        return;
                    }
                }
                if set.count < INHERITED_PT_CACHE_CAP {
                    set.frames[set.count] = phys;
                    set.count += 1;
                } else {
                    set.overflowed = true;
                }
            });
        }
        set
    }

    /// True if any active inherited PT frame intersects `[start, end)`.
    ///
    /// # Safety
    ///
    /// If `self.overflowed`, must only be called before switching `CR3`.
    unsafe fn overlaps_range(&self, start: u64, end: u64) -> bool {
        for &f in &self.frames[..self.count] {
            if f < end && start < f + PAGE_SIZE {
                return true;
            }
        }
        if !self.overflowed {
            return false;
        }
        let mut hit = false;
        // SAFETY: fallback walk before CR3 switch.
        unsafe {
            visit_inherited_pt_frames(self.old_cr3, self.max_phys_addr, |f| {
                if f < end && start < f + PAGE_SIZE {
                    hit = true;
                }
            });
        }
        hit
    }
}

/// Align `val` up to a 4 KiB page boundary, failing closed on overflow.
fn page_align_up(val: u64) -> u64 {
    match val.checked_add(PAGE_SIZE - 1) {
        Some(v) => v & !(PAGE_SIZE - 1),
        None => runtime::fault_fail("mm-page-align-overflow"),
    }
}

/// Apply `invlpg` for all virtual pages affected by a page-table mutation.
fn flush_tlb(inv: TlbInvalidations) {
    arch::invlpg(inv.primary);
    if let Some(alias) = inv.hhdm_alias {
        arch::invlpg(alias);
    }
}

/// Initialize the complete P02 physical allocator, kernel-owned 4-level page
/// tables, safe `CR3` switch, unmapped stack/heap guard pages, and bounded
/// kernel heap.
///
/// Interrupts remain masked (`IF = 0`) throughout and upon return. Fails closed
/// via [`runtime::fault_fail`] on any hardware capability gap, malformed map,
/// or pre-switch validation error.
pub fn init_memory(info: &BootInfo) -> MemorySummary {
    arch::cli();

    // 1. Inspect and validate CPU paging capabilities (fail closed on LA57,
    //    missing NX, or unsupported physical/linear width).
    let caps = match arch::inspect_cpu_paging_caps() {
        Ok(c) => c,
        Err(e) => runtime::fault_fail(e.as_str()),
    };
    let max_phys_addr = match validate_cpu_paging_caps(caps) {
        Ok(limit) => limit,
        Err(e) => runtime::fault_fail(e.as_str()),
    };

    // Enable and verify EFER.NXE and CR0.WP before constructing/activating tables.
    if (caps.efer & EFER_NXE) == 0 {
        // SAFETY: `nx_supported` was verified via CPUID `0x8000_0001` EDX[20].
        unsafe { arch::wrmsr(MSR_IA32_EFER, caps.efer | EFER_NXE) };
    }
    // SAFETY: architectural MSR read in long mode.
    let efer_now = unsafe { arch::rdmsr(MSR_IA32_EFER) };
    if (efer_now & EFER_NXE) == 0 {
        runtime::fault_fail("efer-nxe-verify-failed");
    }

    if (caps.cr0 & CR0_WP) == 0 {
        // SAFETY: preserving all active CR0 bits while enabling supervisor WP.
        unsafe { arch::write_cr0(caps.cr0 | CR0_WP) };
    }
    let cr0_now = arch::read_cr0();
    if (cr0_now & CR0_WP) == 0 {
        runtime::fault_fail("cr0-wp-verify-failed");
    }

    let old_cr3 = arch::read_cr3() & PTE_ADDR_MASK;
    if old_cr3 == 0 || !old_cr3.is_multiple_of(PAGE_SIZE) || old_cr3 >= max_phys_addr {
        runtime::fault_fail("invalid-inherited-cr3");
    }

    // 2. Capture active inherited firmware page-table frames BEFORE touching
    //    any conventional RAM.
    // SAFETY: inherited UEFI identity page tables are still active.
    let inherited_pts = unsafe { InheritedPtSet::capture(old_cr3, max_phys_addr) };

    // 3. Build explicit physical reservation list (defense-in-depth over the
    //    UEFI memory type filter).
    let k = &info.kernel;
    let mm_info = &info.memory_map;
    let handoff_phys = info as *const BootInfo as u64;
    if k.virtual_base != KERNEL_VIRT_BASE || k.stack_top != KERNEL_BOOT_STACK_VIRT_TOP {
        runtime::fault_fail("bad-higher-half-handoff");
    }
    let stack_virt_top = k.stack_top;
    let stack_virt_bottom = stack_virt_top
        .checked_sub(k.stack_size)
        .unwrap_or_else(|| runtime::fault_fail("bad-stack-bounds"));
    let stack_phys_base = info.stack_phys_base;
    if stack_phys_base.checked_add(k.stack_size).is_none() {
        runtime::fault_fail("bad-stack-phys-bounds");
    }
    if k.stack_size < 2 * PAGE_SIZE {
        runtime::fault_fail("stack-too-small-for-guard");
    }
    let stack_guard_va = stack_virt_bottom;
    let stack_guard_phys = stack_phys_base;
    let cur_rsp = arch::read_rsp();
    if cur_rsp < stack_virt_bottom + 2 * PAGE_SIZE || cur_rsp > stack_virt_top {
        runtime::fault_fail("rsp-too-close-to-guard");
    }

    let mm_bytes = mm_info
        .count
        .checked_mul(mm_info.descriptor_size)
        .unwrap_or_else(|| runtime::fault_fail("mm-size-overflow"));
    let seg_bytes = (LOADER_MAX_SEGMENTS * core::mem::size_of::<SegmentRecord>()) as u64;

    let mut reservations = [PhysRange { start: 0, end: 0 }; 24];
    let mut res_n = 0usize;
    let mut push_res = |start: u64, len: u64| {
        if len == 0 {
            return;
        }
        let r = PhysRange::from_len(start, len)
            .unwrap_or_else(|| runtime::fault_fail("reservation-overflow"));
        if res_n >= reservations.len() {
            runtime::fault_fail("reservation-list-full");
        }
        reservations[res_n] = r;
        res_n += 1;
    };

    // Page zero, kernel image window, physical boot stack (incl. guard frame),
    // BootInfo, and loader arena.
    push_res(0, PAGE_SIZE);
    push_res(k.load_address, k.image_size);
    push_res(stack_phys_base, k.stack_size);
    push_res(handoff_phys, PAGE_SIZE);
    push_res(mm_info.entries, mm_bytes);
    push_res(k.segments, seg_bytes);
    // Reserve full 1 MiB loader arena when owned as EfiLoaderData.
    // SAFETY: `info` already passed `arena_abi::validate`.
    if unsafe { arena_abi::validate::range_is_owned(mm_info, mm_info.entries, LOADER_ARENA_SIZE) } {
        push_res(mm_info.entries, LOADER_ARENA_SIZE);
    }
    // Explicit GDT, TSS, IDT, IST1 stack reservations (defense-in-depth):
    // static tables live in higher-half `.bss`, so translate VA -> PA first.
    for (va_start, va_end) in cpu_tables::table_byte_ranges() {
        let len = va_end.saturating_sub(va_start);
        if len == 0 {
            continue;
        }
        let pa_start = kernel_va_to_phys(va_start, k.virtual_base, k.load_address, k.image_size)
            .unwrap_or_else(|| runtime::fault_fail("cpu-table-va-out-of-image"));
        if kernel_va_to_phys(va_end - 1, k.virtual_base, k.load_address, k.image_size).is_none() {
            runtime::fault_fail("cpu-table-va-out-of-image");
        }
        push_res(pa_start, len);
    }
    // ACPI RSDP and GOP framebuffer (when present).
    if info.acpi_rsdp_present == 1 {
        push_res(info.acpi_rsdp, 64);
    }
    if info.framebuffer_present == 1 {
        push_res(info.framebuffer.address, info.framebuffer.size);
    }

    // 4. Validate UEFI memory map and build FrameTracker (without allocating a
    //    40 KiB stack copy).
    let desc_count =
        usize::try_from(mm_info.count).unwrap_or_else(|_| runtime::fault_fail("mm-count-overflow"));
    let desc_stride = usize::try_from(mm_info.descriptor_size)
        .unwrap_or_else(|_| runtime::fault_fail("mm-stride-overflow"));
    let entries_base = mm_info.entries as usize;

    let mut tracker = match FrameTracker::from_descriptor_fn(
        desc_count,
        |idx| {
            let ptr = (entries_base + idx * desc_stride) as *const MemoryDescriptor;
            // SAFETY: `arena_abi::validate` bounds-checked `[entries, entries + count * stride)`.
            unsafe { core::ptr::read(ptr) }
        },
        &reservations[..res_n],
        caps.phys_bits,
    ) {
        Ok(t) => t,
        Err(e) => runtime::fault_fail(e.as_str()),
    };

    // 5. Place dual-bitmap metadata dynamically inside a clean conventional
    //    window that does NOT overlap any active inherited PT frame.
    let meta_pages = tracker.metadata_pages();
    let meta_bytes = tracker.metadata_bytes();
    let meta_words = tracker.required_bitmap_words();
    let meta_phys = match tracker.find_bootstrap_window(meta_pages, |s, e| {
        // SAFETY: inherited identity paging still active.
        unsafe { inherited_pts.overlaps_range(s, e) }
    }) {
        Ok(addr) => addr,
        Err(e) => runtime::fault_fail(e.as_str()),
    };

    // Zero metadata frames and lock them + every active inherited PT frame.
    // SAFETY: `meta_phys..meta_phys + meta_bytes` lies inside verified
    // `EfiConventionalMemory`, non-overlapping with all reservations and
    // inherited PT frames, and is identity-mapped writable under `old_cr3`.
    let bitmap: &mut [u64] = unsafe {
        core::ptr::write_bytes(meta_phys as *mut u8, 0, meta_bytes as usize);
        core::slice::from_raw_parts_mut(meta_phys as *mut u64, meta_words)
    };
    if let Err(e) = tracker.reserve_range(bitmap, meta_phys, meta_phys + meta_bytes) {
        runtime::fault_fail(e.as_str());
    }
    let mut inherited_pt_total = 0u64;
    // SAFETY: inherited identity paging active; locks every inherited PT frame
    // in the bitmap so it can never be allocated even if firmware mislabeled it
    // as `EfiConventionalMemory`.
    unsafe {
        visit_inherited_pt_frames(old_cr3, max_phys_addr, |pt_frame| {
            inherited_pt_total += 1;
            if let Err(e) = tracker.reserve_frame(bitmap, pt_frame) {
                runtime::fault_fail(e.as_str());
            }
        });
    }

    // 6. Allocate kernel PML4 and construct the complete 4-level page-table
    //    tree while still on `old_cr3` (`phys_offset = 0`).
    let new_cr3 = match tracker.alloc_frame(bitmap) {
        Ok(p) => p,
        Err(e) => runtime::fault_fail(e.as_str()),
    };
    if let Err(e) = tracker.mark_infrastructure_frame(bitmap, new_cr3) {
        runtime::fault_fail(e.as_str());
    }
    // SAFETY: freshly allocated owned conventional frame, identity-mapped.
    unsafe {
        core::ptr::write_bytes(new_cr3 as *mut u8, 0, PAGE_SIZE as usize);
    }
    let mut root = match PageTableRoot::new(new_cr3, max_phys_addr) {
        Ok(r) => r,
        Err(e) => runtime::fault_fail(e.as_str()),
    };

    // Snapshot usable regions before borrowing `tracker` mutably inside
    // `KernelTableMem`.
    let mut region_buf = [crate::phys::UsableRegion::EMPTY; crate::phys::MAX_USABLE_REGIONS];
    let region_count = tracker.regions().len();
    region_buf[..region_count].copy_from_slice(tracker.regions());

    {
        let mut table_mem = KernelTableMem {
            tracker: &mut tracker,
            bitmap,
            phys_offset: 0,
        };

        // 6a. Filtered higher-half direct map (HHDM): maps ONLY managed
        //     conventional RAM, allocator metadata, and kernel page tables
        //     (`RW + NX`, supervisor-only). Skips any frame belonging to
        //     inherited firmware page tables. Never maps kernel image, stack,
        //     guard pages, BootInfo, loader arena, ACPI, framebuffer, MMIO, or
        //     physical address holes.
        for r in &region_buf[..region_count] {
            let mut phys = r.start_addr();
            let end = r.end_addr();
            while phys < end {
                // SAFETY: inherited identity paging still active.
                if !unsafe { inherited_pts.overlaps_range(phys, phys + PAGE_SIZE) } {
                    let hhdm_va = phys_to_hhdm(phys, max_phys_addr)
                        .unwrap_or_else(|| runtime::fault_fail("hhdm-phys-out-of-window"));
                    if let Err(e) =
                        root.map_bootstrap_page(&mut table_mem, hhdm_va, phys, PagePerms::KERNEL_RW)
                    {
                        runtime::fault_fail(e.as_str());
                    }
                }
                phys += PAGE_SIZE;
            }
        }

        // 6b. Kernel ELF PT_LOAD segments at higher-half virtual addresses
        //     (`0xFFFF_FFFF_8000_0000+`) with strict W^X.
        for i in 0..LOADER_MAX_SEGMENTS {
            let seg_ptr = (k.segments as usize + i * core::mem::size_of::<SegmentRecord>())
                as *const SegmentRecord;
            // SAFETY: `arena_abi::validate` bounds-checked the segment array.
            let seg = unsafe { core::ptr::read(seg_ptr) };
            if !seg.is_present() {
                continue;
            }
            if let Err(e) = root.map_elf_segment(&mut table_mem, &seg) {
                runtime::fault_fail(e.as_str());
            }
        }

        // 6c. Active higher-half kernel boot stack
        //     `[stack_virt_bottom + PAGE_SIZE, stack_virt_top)` ->
        //     `[stack_phys_base + PAGE_SIZE, stack_phys_base + stack_size)` as
        //     `RW + NX`; `stack_guard_va = stack_virt_bottom` remains UNMAPPED.
        let live_stack_va = stack_virt_bottom + PAGE_SIZE;
        let live_stack_pa = stack_phys_base + PAGE_SIZE;
        let live_stack_len = k.stack_size - PAGE_SIZE;
        if let Err(e) = root.map_bootstrap_range(
            &mut table_mem,
            live_stack_va,
            live_stack_pa,
            live_stack_len,
            PagePerms::KERNEL_RW,
        ) {
            runtime::fault_fail(e.as_str());
        }
    }

    // 6d–6g. Map BootInfo, memory_map, segments, ACPI RSDP, and GOP framebuffer
    //        into non-overlapping higher-half slots under `KERNEL_BOOT_DATA_BASE`
    //        (PML4[352]), leaving `PML4[0..256]` completely zeroed.
    let (boot_info_va, mm_entries_va, segments_va, acpi_rsdp_va, framebuffer_va) = {
        let mut table_mem = KernelTableMem {
            tracker: &mut tracker,
            bitmap,
            phys_offset: 0,
        };
        let mut cursor = KERNEL_BOOT_DATA_BASE;

        let boot_info_va = map_boot_data_region(
            &mut root,
            &mut table_mem,
            &mut cursor,
            handoff_phys,
            PAGE_SIZE,
            PagePerms::KERNEL_RO,
        );
        let mm_entries_va = map_boot_data_region(
            &mut root,
            &mut table_mem,
            &mut cursor,
            mm_info.entries,
            mm_bytes,
            PagePerms::KERNEL_RO,
        );
        let segments_va = map_boot_data_region(
            &mut root,
            &mut table_mem,
            &mut cursor,
            k.segments,
            seg_bytes,
            PagePerms::KERNEL_RO,
        );
        let acpi_rsdp_va = if info.acpi_rsdp_present == 1 {
            Some(map_boot_data_region(
                &mut root,
                &mut table_mem,
                &mut cursor,
                info.acpi_rsdp,
                64,
                PagePerms::KERNEL_RO,
            ))
        } else {
            None
        };
        let framebuffer_va = if info.framebuffer_present == 1 {
            Some(map_boot_data_region(
                &mut root,
                &mut table_mem,
                &mut cursor,
                info.framebuffer.address,
                info.framebuffer.size,
                PagePerms::DEVICE_RW,
            ))
        } else {
            None
        };
        // 6h. Pre-populate supervisor-only higher-half PML4 slots (HHDM, heap,
        //     vmap/thread stacks, boot data, kernel image) BEFORE activating
        //     `new_cr3` so cloned user PML4s automatically share all dynamic
        //     kernel subtrees without runtime PML4 synchronization.
        if let Err(e) =
            root.ensure_higher_half_pml4_slots(&mut table_mem, &[256, 288, 320, 352, 511])
        {
            runtime::fault_fail(e.as_str());
        }
        (
            boot_info_va,
            mm_entries_va,
            segments_va,
            acpi_rsdp_va,
            framebuffer_va,
        )
    };

    // 7. Pre-CR3 validation BEFORE activating the new page tables!
    if new_cr3 == old_cr3 {
        runtime::fault_fail("new-cr3-equals-old-cr3");
    }
    if tracker.frame_state(bitmap, new_cr3) != FrameState::Allocated {
        runtime::fault_fail("new-cr3-not-owned");
    }
    let ro_mem = ReadOnlyTableMem {
        tracker: &tracker,
        bitmap,
        phys_offset: 0,
    };
    let boot_data = BootDataMappings {
        boot_info_va,
        mm_entries_va,
        segments_va,
        acpi_rsdp_va,
        framebuffer_va,
    };
    let lower_half_empty = validate_pre_cr3_mappings(
        &root,
        &ro_mem,
        info,
        handoff_phys,
        stack_guard_va,
        meta_phys,
        new_cr3,
        max_phys_addr,
        &boot_data,
    );

    // 8. Commit state and switch CR3 (with IF = 0)!
    let meta_hhdm = phys_to_hhdm(meta_phys, max_phys_addr)
        .unwrap_or_else(|| runtime::fault_fail("meta-hhdm-out-of-range"));

    with_mm(|mm| {
        mm.initialized = true;
        mm.hhdm_active = true;
        mm.phys_bits = caps.phys_bits;
        mm.max_phys_addr = max_phys_addr;
        mm.old_cr3 = old_cr3;
        mm.inherited_pt_frames = inherited_pt_total;
        mm.meta_phys = meta_phys;
        mm.meta_vaddr = meta_hhdm;
        mm.meta_words = meta_words;
        mm.stack_guard_va = stack_guard_va;
        mm.tracker = Some(tracker);
        mm.root = Some(root);
    });

    // SAFETY: `IF = 0`, `new_cr3` points to a kernel-owned 4 KiB-aligned PML4,
    // and `validate_pre_cr3_mappings` proved every active higher-half code,
    // stack, CPU table, boot-data, and HHDM mapping is present with exact
    // permissions and `PML4[0..256]` is completely zeroed.
    unsafe { arch::write_cr3(new_cr3) };

    let live_cr3 = arch::read_cr3() & PTE_ADDR_MASK;
    if live_cr3 != new_cr3 {
        runtime::fault_fail("cr3-switch-verify-failed");
    }

    // 9. Allocate physical backing frames, map the bounded higher-half kernel
    //    heap (flanked by unmapped lower and upper guard pages), and initialize
    //    `BoundedHeap`.
    let (heap_size, kernel_pt_frames) = init_kernel_heap();

    let summary = MemorySummary {
        phys_bits: caps.phys_bits,
        old_cr3,
        new_cr3,
        inherited_pt_frames: inherited_pt_total,
        kernel_pt_frames,
        meta_phys,
        meta_bytes,
        boot_info_va,
        framebuffer_va,
        acpi_rsdp_va,
        stack_guard_va,
        stack_guard_phys,
        lower_half_empty,
        heap_base: KERNEL_HEAP_BASE,
        heap_size,
        #[cfg(feature = "test-exit")]
        heap_guard_low: KERNEL_HEAP_GUARD_LOW,
        #[cfg(feature = "test-exit")]
        heap_guard_high: KERNEL_HEAP_BASE + heap_size,
    };

    serial::print("# mm-init");
    serial::kv(" phys_bits", summary.phys_bits as u64);
    serial::kv_hex(" old_cr3", summary.old_cr3);
    serial::kv_hex(" new_cr3", summary.new_cr3);
    serial::kv(" inherited_pt", summary.inherited_pt_frames);
    serial::kv(" kernel_pt", summary.kernel_pt_frames);
    serial::kv_hex(" meta_phys", summary.meta_phys);
    serial::kv(" meta_bytes", summary.meta_bytes);
    serial::kv_hex(" boot_info_va", summary.boot_info_va);
    serial::kv_hex(" stack_guard_va", summary.stack_guard_va);
    serial::kv_hex(" stack_guard_phys", summary.stack_guard_phys);
    serial::kv(" lower_half_empty", summary.lower_half_empty as u64);
    if let Some(fb_va) = summary.framebuffer_va {
        serial::kv_hex(" fb_va", fb_va);
    }
    if let Some(acpi_va) = summary.acpi_rsdp_va {
        serial::kv_hex(" acpi_va", acpi_va);
    }
    serial::kv_hex(" heap_base", summary.heap_base);
    serial::kv(" heap_bytes", summary.heap_size);
    serial::print("\n");

    summary
}

/// Higher-half virtual addresses assigned to boot metadata and device regions
/// under [`KERNEL_BOOT_DATA_BASE`].
struct BootDataMappings {
    boot_info_va: u64,
    mm_entries_va: u64,
    segments_va: u64,
    acpi_rsdp_va: Option<u64>,
    framebuffer_va: Option<u64>,
}

/// Map a physical boot-data range `[phys_addr, phys_addr + byte_len)` into a
/// fresh, non-overlapping page-aligned higher-half slot starting at `*cursor`,
/// preserving any sub-page offset (e.g., unaligned UEFI ACPI RSDP) and leaving
/// one unmapped guard page between consecutive slots.
fn map_boot_data_region(
    root: &mut PageTableRoot,
    mem: &mut KernelTableMem<'_>,
    cursor: &mut u64,
    phys_addr: u64,
    byte_len: u64,
    perms: PagePerms,
) -> u64 {
    let phys_page_start = align_down(phys_addr);
    let sub_page_off = phys_addr - phys_page_start;
    let phys_end = phys_addr
        .checked_add(byte_len)
        .unwrap_or_else(|| runtime::fault_fail("boot-data-range-overflow"));
    let phys_page_end = page_align_up(phys_end);
    let mapped_len = phys_page_end
        .checked_sub(phys_page_start)
        .unwrap_or_else(|| runtime::fault_fail("boot-data-len-underflow"));
    let va_page_start = *cursor;
    let next_cursor = va_page_start
        .checked_add(mapped_len)
        .and_then(|end| end.checked_add(PAGE_SIZE))
        .unwrap_or_else(|| runtime::fault_fail("boot-data-va-overflow"));
    // Stay strictly within PML4[352] (512 GiB boot-data window).
    if next_cursor > KERNEL_BOOT_DATA_BASE + (512u64 << 30) {
        runtime::fault_fail("boot-data-window-exhausted");
    }
    if let Err(e) = root.map_bootstrap_range(mem, va_page_start, phys_page_start, mapped_len, perms)
    {
        runtime::fault_fail(e.as_str());
    }
    *cursor = next_cursor;
    va_page_start + sub_page_off
}

#[allow(clippy::too_many_arguments)]
fn validate_pre_cr3_mappings(
    root: &PageTableRoot,
    mem: &ReadOnlyTableMem<'_>,
    info: &BootInfo,
    handoff_phys: u64,
    stack_guard_va: u64,
    meta_phys: u64,
    new_cr3: u64,
    max_phys_addr: u64,
    boot_data: &BootDataMappings,
) -> bool {
    // 1. Assert ZERO lower-half mappings (`PML4[0..256]` completely zeroed).
    let lower_half_empty = root.lower_half_is_empty(mem);
    if !lower_half_empty {
        runtime::fault_fail("precr3-lower-half-not-empty");
    }

    let k = &info.kernel;
    let stack_virt_bottom = k
        .stack_top
        .checked_sub(k.stack_size)
        .unwrap_or_else(|| runtime::fault_fail("precr3-bad-stack"));

    let img_pa = |va: u64| -> u64 {
        kernel_va_to_phys(va, k.virtual_base, k.load_address, k.image_size)
            .unwrap_or_else(|| runtime::fault_fail("precr3-va-out-of-image"))
    };
    let stack_pa = |va: u64| -> u64 {
        kernel_va_to_phys(va, stack_virt_bottom, info.stack_phys_base, k.stack_size)
            .unwrap_or_else(|| runtime::fault_fail("precr3-rsp-out-of-stack"))
    };

    let require_rx = |va: u64, expect_phys: u64, tag: &'static str| {
        let Some(t) = root.translate(mem, va) else {
            runtime::fault_fail(tag);
        };
        if t.phys != expect_phys || t.writable || !t.executable || t.user {
            runtime::fault_fail(tag);
        }
        if root.verify_no_writable_hhdm_alias(mem, va) != Ok(true) {
            runtime::fault_fail("wx-alias-violation-rx");
        }
    };
    let require_ro = |va: u64, expect_phys: u64, tag: &'static str| {
        let Some(t) = root.translate(mem, va) else {
            runtime::fault_fail(tag);
        };
        if t.phys != expect_phys || t.writable || t.executable || t.user {
            runtime::fault_fail(tag);
        }
        if root.verify_no_writable_hhdm_alias(mem, va) != Ok(true) {
            runtime::fault_fail("wx-alias-violation-ro");
        }
    };
    let require_rw = |va: u64, expect_phys: u64, tag: &'static str| {
        let Some(t) = root.translate(mem, va) else {
            runtime::fault_fail(tag);
        };
        if t.phys != expect_phys || !t.writable || t.executable || t.user {
            runtime::fault_fail(tag);
        }
    };

    // Unmapped guards and retired lower-half addresses.
    if root.translate(mem, 0).is_some() {
        runtime::fault_fail("page-zero-mapped");
    }
    if root.translate(mem, stack_guard_va).is_some() {
        runtime::fault_fail("stack-guard-mapped");
    }
    if root.translate(mem, handoff_phys).is_some() || root.translate(mem, k.load_address).is_some()
    {
        runtime::fault_fail("precr3-lower-half-addr-mapped");
    }

    // Active higher-half code, trap stubs, and .rodata sentinel.
    let code_va = init_memory as *const () as u64;
    require_rx(code_va, img_pa(code_va), "precr3-code-missing");
    let (stubs_start, stubs_end) = traps::stub_table_bounds();
    require_rx(
        stubs_start,
        img_pa(stubs_start),
        "precr3-stubs-start-missing",
    );
    require_rx(
        stubs_end - 1,
        img_pa(stubs_end - 1),
        "precr3-stubs-end-missing",
    );
    let ro_va = &RODATA_SENTINEL as *const u64 as u64;
    require_ro(ro_va, img_pa(ro_va), "precr3-rodata-missing");

    // Active higher-half boot stack and CPU tables (GDT, TSS, IDT, IST1 stack).
    let rsp = arch::read_rsp();
    require_rw(rsp, stack_pa(rsp), "precr3-stack-missing");
    for (s, e) in cpu_tables::table_byte_ranges() {
        require_rw(s, img_pa(s), "precr3-cpu-table-start-missing");
        require_rw(e - 1, img_pa(e - 1), "precr3-cpu-table-end-missing");
    }

    // Higher-half BootInfo and loader metadata.
    require_ro(
        boot_data.boot_info_va,
        handoff_phys,
        "precr3-handoff-missing",
    );
    require_ro(
        boot_data.mm_entries_va,
        info.memory_map.entries,
        "precr3-mmap-missing",
    );
    require_ro(
        boot_data.segments_va,
        info.kernel.segments,
        "precr3-segments-missing",
    );

    // Allocator metadata and new PML4 through HHDM.
    let meta_hhdm = phys_to_hhdm(meta_phys, max_phys_addr)
        .unwrap_or_else(|| runtime::fault_fail("precr3-meta-hhdm"));
    let cr3_hhdm = phys_to_hhdm(new_cr3, max_phys_addr)
        .unwrap_or_else(|| runtime::fault_fail("precr3-pml4-hhdm"));
    require_rw(meta_hhdm, meta_phys, "precr3-meta-missing");
    require_rw(cr3_hhdm, new_cr3, "precr3-pml4-missing");

    // Higher-half ACPI and framebuffer (if present).
    if let Some(acpi_va) = boot_data.acpi_rsdp_va {
        require_ro(acpi_va, info.acpi_rsdp, "precr3-acpi-missing");
    }
    if let Some(fb_va) = boot_data.framebuffer_va {
        let Some(t) = root.translate(mem, fb_va) else {
            runtime::fault_fail("precr3-fb-missing");
        };
        if t.phys != info.framebuffer.address
            || !t.writable
            || t.executable
            || t.user
            || !t.cache_disable
        {
            runtime::fault_fail("precr3-fb-bad-perms");
        }
    }

    lower_half_empty
}

fn init_kernel_heap() -> (u64, u64) {
    with_mm(|mm| {
        let free_frames = mm
            .tracker
            .as_ref()
            .unwrap_or_else(|| runtime::fault_fail("heap-no-tracker"))
            .stats()
            .free_frames;
        let max_by_ram = (free_frames / 4) * PAGE_SIZE;
        let heap_size = KERNEL_HEAP_DEFAULT_SIZE.min(max_by_ram) & !(PAGE_SIZE - 1);
        if heap_size < KERNEL_HEAP_MIN_SIZE {
            runtime::fault_fail("heap-insufficient-ram");
        }
        let heap_pages = heap_size / PAGE_SIZE;

        for i in 0..heap_pages {
            let phys = match mm.alloc_zeroed_frame_inner() {
                Ok(p) => p,
                Err(e) => runtime::fault_fail(e.as_str()),
            };
            let vaddr = KERNEL_HEAP_BASE + i * PAGE_SIZE;
            let inv = {
                // SAFETY: exclusive `with_mm` critical section.
                let bitmap = unsafe { mm.bitmap_mut() };
                let tracker = mm.tracker.as_mut().unwrap();
                let root = mm.root.as_mut().unwrap();
                let mut table_mem = KernelTableMem {
                    tracker,
                    bitmap,
                    phys_offset: HHDM_BASE,
                };
                match root.map_page(&mut table_mem, vaddr, phys, PagePerms::KERNEL_RW) {
                    Ok(inv) => inv,
                    Err(e) => runtime::fault_fail(e.as_str()),
                }
            };
            flush_tlb(inv);
        }

        // Verify lower and upper heap guard pages remain unmapped.
        {
            // SAFETY: exclusive `with_mm` critical section.
            let bitmap = unsafe { mm.bitmap() };
            let tracker = mm.tracker.as_ref().unwrap();
            let ro_mem = ReadOnlyTableMem {
                tracker,
                bitmap,
                phys_offset: HHDM_BASE,
            };
            let root = mm.root.as_ref().unwrap();
            if root.translate(&ro_mem, KERNEL_HEAP_GUARD_LOW).is_some()
                || root
                    .translate(&ro_mem, KERNEL_HEAP_BASE + heap_size)
                    .is_some()
            {
                runtime::fault_fail("heap-guard-page-mapped");
            }
        }

        mm.heap_ptr = KERNEL_HEAP_BASE as *mut u8;
        mm.heap_size = heap_size;
        // SAFETY: `KERNEL_HEAP_BASE..+heap_size` was just mapped `RW + NX` over
        // exclusively owned frames and TLB entries were flushed.
        let mut heap_mem = unsafe { mm.heap_mem() };
        let heap = match BoundedHeap::init(KERNEL_HEAP_BASE as usize, &mut heap_mem) {
            Ok(h) => h,
            Err(e) => runtime::fault_fail(e.as_str()),
        };
        mm.heap = Some(heap);
        (heap_size, mm.root.as_ref().unwrap().tables_allocated())
    })
}

// ---- Guarded kernel-thread stack allocation & reclamation (P03) ------------

struct MmStackBackend<'a> {
    tracker: &'a mut FrameTracker,
    root: &'a mut PageTableRoot,
    bitmap: &'a mut [u64],
    phys_offset: u64,
}

impl StackBackend for MmStackBackend<'_> {
    fn alloc_frame(&mut self) -> Result<u64, FrameError> {
        let phys = self.tracker.alloc_frame(self.bitmap)?;
        let dst = (self.phys_offset + phys) as *mut u8;
        // SAFETY: `phys` was just exclusively allocated from managed
        // conventional RAM and is mapped `RW + NX` via HHDM.
        unsafe {
            core::ptr::write_bytes(dst, 0, PAGE_SIZE as usize);
        }
        Ok(phys)
    }

    fn free_frame(&mut self, phys: u64) -> Result<(), FrameError> {
        self.tracker.free_frame(self.bitmap, phys)
    }

    fn map_rw_nx(&mut self, vaddr: u64, paddr: u64) -> Result<(), MapError> {
        let mut table_mem = KernelTableMem {
            tracker: self.tracker,
            bitmap: self.bitmap,
            phys_offset: self.phys_offset,
        };
        let inv = self
            .root
            .map_page(&mut table_mem, vaddr, paddr, PagePerms::KERNEL_RW)?;
        flush_tlb(inv);
        Ok(())
    }

    fn unmap_page(&mut self, vaddr: u64) -> Result<u64, MapError> {
        let mut table_mem = KernelTableMem {
            tracker: self.tracker,
            bitmap: self.bitmap,
            phys_offset: self.phys_offset,
        };
        let (phys, inv) = self.root.unmap_page(&mut table_mem, vaddr)?;
        flush_tlb(inv);
        Ok(phys)
    }
}

/// Allocate an independent, guarded kernel-thread stack in `KERNEL_VMAP_BASE`
/// (`1` unmapped guard page + `4` mapped `RW + NX` pages backed by exclusively
/// allocated zeroed physical frames).
///
/// Rolls back every acquired frame, mapping, and virtual slot on any failure.
/// Must NOT be called from an IRQ handler (enforced by `MM`).
pub fn alloc_kernel_stack() -> Result<GuardedStack, StackError> {
    with_mm(|mm| {
        if !mm.initialized {
            return Err(StackError::Frame(FrameError::OutOfMemory));
        }
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `MM` critical section; `bitmap` covers metadata
        // mapped via HHDM and is disjoint from `mm.tracker`, `mm.root`, and
        // `mm.stack_slots`.
        let bitmap = unsafe { mm.bitmap_mut() };
        let Some(tracker) = mm.tracker.as_mut() else {
            return Err(StackError::Frame(FrameError::OutOfMemory));
        };
        let Some(root) = mm.root.as_mut() else {
            return Err(StackError::Map(MapError::NotMapped));
        };
        let mut backend = MmStackBackend {
            tracker,
            root,
            bitmap,
            phys_offset,
        };
        let stack = alloc_guarded_stack(&mut mm.stack_slots, &mut backend)?;
        // Defense-in-depth: confirm the lower guard page remains unmapped.
        let ro_mem = ReadOnlyTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        if root.translate(&ro_mem, stack.guard_addr).is_some() {
            runtime::fault_fail("thread-stack-guard-mapped");
        }
        Ok(stack)
    })
}

/// Unmap and release a dynamically allocated guarded kernel-thread stack.
///
/// Fails closed if the current CPU stack pointer (`RSP`) lies inside `stack`
/// (a thread MUST NEVER free its own stack while executing on it). Must NOT be
/// called from an IRQ handler (enforced by `MM`).
pub fn free_kernel_stack(stack: GuardedStack) -> Result<(), StackError> {
    let cur_rsp = arch::read_rsp();
    if cur_rsp >= stack.guard_addr && cur_rsp <= stack.top {
        runtime::fault_fail("free-active-thread-stack");
    }
    with_mm(|mm| {
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `MM` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let Some(tracker) = mm.tracker.as_mut() else {
            return Err(StackError::Frame(FrameError::ReservedFrame));
        };
        let Some(root) = mm.root.as_mut() else {
            return Err(StackError::Map(MapError::NotMapped));
        };
        let mut backend = MmStackBackend {
            tracker,
            root,
            bitmap,
            phys_offset,
        };
        free_guarded_stack(&mut mm.stack_slots, &mut backend, stack)
    })
}

/// Number of currently allocated dynamic kernel-thread stack slots.
#[cfg(feature = "test-exit")]
pub fn active_stack_slots() -> usize {
    with_mm(|mm| mm.stack_slots.active_slots())
}

/// Total number of kernel page-table frames allocated in the active address space.
#[cfg(feature = "test-exit")]
pub fn tables_allocated() -> u64 {
    with_mm(|mm| {
        mm.root
            .as_ref()
            .map(PageTableRoot::tables_allocated)
            .unwrap_or(0)
    })
}

// ---- Per-process user AddressSpace lifecycle (P04) -------------------------

fn validate_user_map_args(vaddr: u64, perms: PagePerms) -> Result<(), MapError> {
    if !perms.user {
        return Err(MapError::UserMappingInHigherHalf);
    }
    let _ = perms.to_pte_flags()?;
    if vaddr == 0 {
        return Err(MapError::NullPageForbidden);
    }
    if !is_canonical_48(vaddr) {
        return Err(MapError::NonCanonical);
    }
    if !vaddr.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::UnalignedVirt);
    }
    if !(USER_VA_MIN..USER_VA_MAX_EXCLUSIVE).contains(&vaddr) {
        return Err(MapError::UserMappingInHigherHalf);
    }
    Ok(())
}

fn flush_user_tlb(target_cr3: u64, inv: TlbInvalidations) {
    if let Some(alias) = inv.hhdm_alias {
        arch::invlpg(alias);
    }
    if (arch::read_cr3() & PTE_ADDR_MASK) == target_cr3 {
        arch::invlpg(inv.primary);
    }
}

/// Physical address of the master kernel-only `CR3` PML4 (zero lower-half mappings).
#[allow(dead_code)]
pub fn kernel_cr3() -> u64 {
    with_mm(|mm| {
        mm.root
            .as_ref()
            .unwrap_or_else(|| runtime::fault_fail("mm-not-initialized"))
            .pml4_phys()
    })
}

/// Create a new isolated per-process user address space sharing the kernel's
/// supervisor-only higher-half PML4 entries (`256..512`) with an empty lower
/// half (`0..256`).
///
/// Returns `(AddressSpaceId, cr3_phys)` on success; rolls back the allocated
/// PML4 frame on any error.
#[allow(dead_code)]
pub fn create_user_address_space() -> Result<(AddressSpaceId, u64), MapError> {
    with_mm(|mm| {
        if !mm.initialized {
            return Err(MapError::NotMapped);
        }
        let slot_idx = mm
            .address_spaces
            .iter()
            .position(|s| s.root.is_none())
            .ok_or(MapError::OutOfMemory)?;
        let max_phys_addr = mm.max_phys_addr;
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
        let kernel_root = mm.root.as_ref().ok_or(MapError::NotMapped)?;
        let mut table_mem = KernelTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        let pml4_phys = table_mem.alloc_zeroed_table()?;
        let mut user_root = match PageTableRoot::new(pml4_phys, max_phys_addr) {
            Ok(r) => r,
            Err(e) => {
                let _ = table_mem.free_table_frame(pml4_phys);
                return Err(e);
            }
        };
        if let Err(e) = user_root.clone_higher_half_from(&mut table_mem, kernel_root) {
            let _ = table_mem.free_table_frame(pml4_phys);
            return Err(e);
        }
        let gen = mm.alloc_generation();
        mm.address_spaces[slot_idx] = AddressSpaceSlot {
            generation: gen,
            root: Some(user_root),
        };
        Ok((AddressSpaceId::new(slot_idx, gen), pml4_phys))
    })
}

/// Query the physical `CR3` (PML4) address of a live user address space.
#[allow(dead_code)]
pub fn address_space_cr3(id: AddressSpaceId) -> Option<u64> {
    with_mm(|mm| mm.lookup_address_space(id).map(PageTableRoot::pml4_phys))
}

/// Map an already-allocated managed physical frame `paddr` at user virtual
/// address `vaddr` inside user address space `id`.
///
/// Enforces `perms.user`, strict W^X, `USER_VA_MIN <= vaddr < USER_VA_MAX_EXCLUSIVE`,
/// and cross-alias HHDM demotion. Flushes any demoted HHDM alias TLB entry and
/// `vaddr` if `id`'s `CR3` is currently active.
#[allow(dead_code)]
pub fn map_user_page(
    id: AddressSpaceId,
    vaddr: u64,
    paddr: u64,
    perms: PagePerms,
) -> Result<(), MapError> {
    validate_user_map_args(vaddr, perms)?;
    with_mm(|mm| {
        if !mm.initialized {
            return Err(MapError::NotMapped);
        }
        let gen = id.generation();
        let slot_idx = id.slot();
        if gen == 0 || slot_idx >= MAX_ADDRESS_SPACES {
            return Err(MapError::NotMapped);
        }
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
        let slot = &mut mm.address_spaces[slot_idx];
        if slot.generation != gen {
            return Err(MapError::NotMapped);
        }
        let user_root = slot.root.as_mut().ok_or(MapError::NotMapped)?;
        let target_cr3 = user_root.pml4_phys();
        let mut table_mem = KernelTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        let inv = user_root.map_page(&mut table_mem, vaddr, paddr, perms)?;
        flush_user_tlb(target_cr3, inv);
        Ok(())
    })
}

/// Allocate one zero-filled 4 KiB managed physical frame for production kernel
/// objects (e.g. `Vmo`, P06).
pub fn alloc_frame_runtime() -> Result<u64, FrameError> {
    with_mm(|mm| mm.alloc_zeroed_frame_inner())
}

/// Zero and release an unmapped managed 4 KiB physical frame owned by a kernel
/// object (e.g. `Vmo` teardown, P06).
///
/// Fails closed if the frame still has any dynamic mapping (`FrameStillMapped`).
pub fn free_frame_runtime(phys: u64) -> Result<(), FrameError> {
    with_mm(|mm| {
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let tracker = mm.tracker.as_mut().ok_or(FrameError::ReservedFrame)?;
        if tracker.frame_state(bitmap, phys) != FrameState::Allocated {
            return Err(FrameError::InvalidFree);
        }
        if tracker.frame_map_state(bitmap, phys) != Some(FrameMapState::Unmapped) {
            return Err(FrameError::FrameStillMapped);
        }
        let dst = (phys_offset + phys) as *mut u8;
        // SAFETY: `phys` is an exclusively allocated, unmapped managed frame
        // mapped `RW + NX` via HHDM; zeroing before free enforces AGENTS.md #8.
        unsafe {
            core::ptr::write_bytes(dst, 0, PAGE_SIZE as usize);
        }
        tracker.free_frame(bitmap, phys)
    })
}

/// Map a shared `Vmo` physical frame `paddr` at user virtual address `vaddr`
/// inside user address space `id` with `perms`, enforcing global W^X across all
/// aliases via [`PageTableRoot::map_shared_page`].
pub fn map_user_shared_page(
    id: AddressSpaceId,
    vaddr: u64,
    paddr: u64,
    perms: PagePerms,
) -> Result<(), MapError> {
    validate_user_map_args(vaddr, perms)?;
    with_mm(|mm| {
        if !mm.initialized {
            return Err(MapError::NotMapped);
        }
        let gen = id.generation();
        let slot_idx = id.slot();
        if gen == 0 || slot_idx >= MAX_ADDRESS_SPACES {
            return Err(MapError::NotMapped);
        }
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
        let slot = &mut mm.address_spaces[slot_idx];
        if slot.generation != gen {
            return Err(MapError::NotMapped);
        }
        let user_root = slot.root.as_mut().ok_or(MapError::NotMapped)?;
        let target_cr3 = user_root.pml4_phys();
        let mut table_mem = KernelTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        let inv = user_root.map_shared_page(&mut table_mem, vaddr, paddr, perms)?;
        flush_user_tlb(target_cr3, inv);
        Ok(())
    })
}

/// Unmap one user page `vaddr` from user address space `id` WITHOUT freeing the
/// underlying physical frame (used by `Vmo` unmap and process teardown before
/// `destroy_user_address_space`).
pub fn unmap_user_page(id: AddressSpaceId, vaddr: u64) -> Result<u64, MapError> {
    if vaddr < USER_VA_MIN || vaddr >= USER_VA_MAX_EXCLUSIVE {
        return Err(MapError::UserMappingInHigherHalf);
    }
    with_mm(|mm| {
        if !mm.initialized {
            return Err(MapError::NotMapped);
        }
        let gen = id.generation();
        let slot_idx = id.slot();
        if gen == 0 || slot_idx >= MAX_ADDRESS_SPACES {
            return Err(MapError::NotMapped);
        }
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
        let slot = &mut mm.address_spaces[slot_idx];
        if slot.generation != gen {
            return Err(MapError::NotMapped);
        }
        let user_root = slot.root.as_mut().ok_or(MapError::NotMapped)?;
        let target_cr3 = user_root.pml4_phys();
        let mut table_mem = KernelTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        let (paddr, inv) = user_root.unmap_page(&mut table_mem, vaddr)?;
        flush_user_tlb(target_cr3, inv);
        Ok(paddr)
    })
}

/// Copy `dst.len()` bytes starting at `offset` inside a managed allocated frame
/// `paddr` via HHDM.
pub fn read_frame_bytes(paddr: u64, offset: usize, dst: &mut [u8]) -> Result<(), MapError> {
    if offset.saturating_add(dst.len()) > PAGE_SIZE as usize {
        return Err(MapError::RangeOverflow);
    }
    with_mm(|mm| {
        if !mm.initialized {
            return Err(MapError::NotMapped);
        }
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap() };
        let tracker = mm.tracker.as_ref().ok_or(MapError::NotMapped)?;
        if tracker.frame_state(bitmap, paddr) != FrameState::Allocated {
            return Err(MapError::UnownedFrame);
        }
        let src = (phys_offset + paddr + offset as u64) as *const u8;
        // SAFETY: `paddr` is a verified allocated frame mapped readable via HHDM;
        // `offset + dst.len() <= PAGE_SIZE`; `dst` is a disjoint kernel buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len());
        }
        Ok(())
    })
}

/// Copy `src.len()` bytes starting at `offset` into a managed allocated frame
/// `paddr` via HHDM.
///
/// Fails closed with [`MapError::AliasWxConflict`] if `paddr` is currently
/// mapped `Protected(_)` (e.g. `USER_RX`) or `Infrastructure`, guaranteeing
/// `SYS_VMO_WRITE` can never modify executable pages via HHDM.
pub fn write_frame_bytes(paddr: u64, offset: usize, src: &[u8]) -> Result<(), MapError> {
    if offset.saturating_add(src.len()) > PAGE_SIZE as usize {
        return Err(MapError::RangeOverflow);
    }
    with_mm(|mm| {
        if !mm.initialized {
            return Err(MapError::NotMapped);
        }
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap() };
        let tracker = mm.tracker.as_ref().ok_or(MapError::NotMapped)?;
        if tracker.frame_state(bitmap, paddr) != FrameState::Allocated {
            return Err(MapError::UnownedFrame);
        }
        match tracker.frame_map_state(bitmap, paddr) {
            Some(
                FrameMapState::Unmapped | FrameMapState::SharedRw(_) | FrameMapState::ExclusiveRw,
            ) => {}
            Some(FrameMapState::Protected(_)) => return Err(MapError::AliasWxConflict),
            Some(FrameMapState::Infrastructure) => return Err(MapError::InfrastructureFrame),
            None => return Err(MapError::UnownedFrame),
        }
        let dst = (phys_offset + paddr + offset as u64) as *mut u8;
        // SAFETY: `paddr` is a verified allocated frame whose HHDM mapping is
        // `RW + NX` (not `Protected`); `offset + src.len() <= PAGE_SIZE`; `src`
        // is a disjoint kernel buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
        }
        Ok(())
    })
}

/// Allocate a zero-filled 4 KiB managed physical frame, optionally copy
/// `initial_data` (`len <= 4096`) into it via HHDM while `RW + NX`, and map it
/// at `vaddr` in user address space `id` with `perms`.
///
/// On any mapping failure, zeroes and releases the allocated frame before
/// returning the error so zero frames leak.
#[allow(dead_code)]
pub fn alloc_and_map_user_page(
    id: AddressSpaceId,
    vaddr: u64,
    perms: PagePerms,
    initial_data: Option<&[u8]>,
) -> Result<u64, MapError> {
    validate_user_map_args(vaddr, perms)?;
    if let Some(data) = initial_data {
        if data.len() > PAGE_SIZE as usize {
            return Err(MapError::RangeOverflow);
        }
    }
    with_mm(|mm| {
        if !mm.initialized {
            return Err(MapError::NotMapped);
        }
        let gen = id.generation();
        let slot_idx = id.slot();
        if gen == 0
            || slot_idx >= MAX_ADDRESS_SPACES
            || mm.address_spaces[slot_idx].generation != gen
            || mm.address_spaces[slot_idx].root.is_none()
        {
            return Err(MapError::NotMapped);
        }
        let phys_offset = mm.phys_to_access(0);
        let paddr = mm
            .alloc_zeroed_frame_inner()
            .map_err(|_| MapError::OutOfMemory)?;
        if let Some(data) = initial_data {
            let dst = (phys_offset + paddr) as *mut u8;
            // SAFETY: `paddr` was just exclusively allocated and zeroed inside
            // `with_mm`, is mapped `RW + NX` via `phys_offset`, and
            // `data.len() <= PAGE_SIZE` was verified above. `data` cannot alias
            // the freshly allocated frame.
            unsafe {
                core::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
            }
        }
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
        let user_root = mm.address_spaces[slot_idx]
            .root
            .as_mut()
            .ok_or(MapError::NotMapped)?;
        let target_cr3 = user_root.pml4_phys();
        let mut table_mem = KernelTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        match user_root.map_page(&mut table_mem, vaddr, paddr, perms) {
            Ok(inv) => {
                flush_user_tlb(target_cr3, inv);
                Ok(paddr)
            }
            Err(e) => {
                // Roll back: zero initial data before returning frame to pool.
                let dst = (phys_offset + paddr) as *mut u8;
                // SAFETY: `paddr` is exclusively owned, unmapped, and `RW + NX`.
                unsafe {
                    core::ptr::write_bytes(dst, 0, PAGE_SIZE as usize);
                }
                let _ = tracker.free_frame(bitmap, paddr);
                Err(e)
            }
        }
    })
}

/// Translate virtual address `vaddr` through user address space `id`.
#[allow(dead_code)]
pub fn translate_user_vaddr(id: AddressSpaceId, vaddr: u64) -> Option<Translation> {
    with_mm(|mm| {
        let user_root = mm.lookup_address_space(id)?;
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap() };
        let tracker = mm.tracker.as_ref()?;
        let ro_mem = ReadOnlyTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        user_root.translate(&ro_mem, vaddr)
    })
}

/// Destroy user address space `id`, reclaiming every lower-half user leaf frame
/// (once unshared) and every lower-half page-table frame plus its PML4 after
/// zeroing each freed frame.
///
/// Fails closed with [`MapError::InfrastructureFrame`] if `id` refers to the
/// master kernel `CR3` or the CPU's currently active `CR3`.
#[allow(dead_code)]
pub fn destroy_user_address_space(id: AddressSpaceId) -> Result<DestroyStats, MapError> {
    with_mm(|mm| {
        if !mm.initialized {
            return Err(MapError::NotMapped);
        }
        let gen = id.generation();
        let slot_idx = id.slot();
        if gen == 0 || slot_idx >= MAX_ADDRESS_SPACES {
            return Err(MapError::NotMapped);
        }
        let k_cr3 = mm.root.as_ref().map(PageTableRoot::pml4_phys).unwrap_or(0);
        let active_cr3 = arch::read_cr3() & PTE_ADDR_MASK;
        {
            let slot = &mm.address_spaces[slot_idx];
            if slot.generation != gen {
                return Err(MapError::NotMapped);
            }
            let Some(root) = slot.root.as_ref() else {
                return Err(MapError::NotMapped);
            };
            let target_cr3 = root.pml4_phys();
            if target_cr3 == k_cr3 || target_cr3 == active_cr3 {
                return Err(MapError::InfrastructureFrame);
            }
        }
        let mut user_root = mm.address_spaces[slot_idx]
            .root
            .take()
            .ok_or(MapError::NotMapped)?;
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
        let mut table_mem = KernelTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        user_root.destroy_lower_half(&mut table_mem)
    })
}

/// Test-only helper (compiled ONLY with `test-exit`) that maps the top
/// canonical user boundary page `0x0000_7FFF_FFFF_F000` as `USER_RX` solely to
/// exercise the P04 non-canonical `SYSRETQ` `RCX` guard in guest qualification.
#[cfg(feature = "test-exit")]
#[no_mangle]
#[allow(dead_code)]
pub fn arena_test_map_user_boundary_page(id: AddressSpaceId, paddr: u64) -> Result<(), MapError> {
    with_mm(|mm| {
        if !mm.initialized {
            return Err(MapError::NotMapped);
        }
        let gen = id.generation();
        let slot_idx = id.slot();
        if gen == 0 || slot_idx >= MAX_ADDRESS_SPACES {
            return Err(MapError::NotMapped);
        }
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
        let slot = &mut mm.address_spaces[slot_idx];
        if slot.generation != gen {
            return Err(MapError::NotMapped);
        }
        let user_root = slot.root.as_mut().ok_or(MapError::NotMapped)?;
        let target_cr3 = user_root.pml4_phys();
        let mut table_mem = KernelTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        let inv = user_root.map_page(
            &mut table_mem,
            USER_VA_MAX_EXCLUSIVE,
            paddr,
            PagePerms::USER_RX,
        )?;
        flush_user_tlb(target_cr3, inv);
        Ok(())
    })
}

// ---- Public runtime APIs for kernel & guest qualification ------------------

/// Snapshot physical frame allocator statistics.
#[cfg(feature = "test-exit")]
pub fn phys_stats() -> FrameStats {
    with_mm(|mm| {
        mm.tracker
            .as_ref()
            .unwrap_or_else(|| runtime::fault_fail("mm-not-initialized"))
            .stats()
    })
}

/// Allocate one zero-filled 4 KiB physical frame from managed RAM.
#[cfg(feature = "test-exit")]
pub fn alloc_frame() -> Result<u64, FrameError> {
    with_mm(|mm| mm.alloc_zeroed_frame_inner())
}

/// Release a previously allocated 4 KiB physical frame.
#[cfg(feature = "test-exit")]
pub fn free_frame(phys: u64) -> Result<(), FrameError> {
    with_mm(|mm| {
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap_mut() };
        let tracker = mm.tracker.as_mut().ok_or(FrameError::ReservedFrame)?;
        tracker.free_frame(bitmap, phys)
    })
}

/// Inspect the ownership state of one physical frame.
#[cfg(feature = "test-exit")]
pub fn frame_state(phys: u64) -> FrameState {
    with_mm(|mm| {
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap() };
        mm.tracker
            .as_ref()
            .map(|t| t.frame_state(bitmap, phys))
            .unwrap_or(FrameState::Reserved)
    })
}

/// Convert a managed physical address to its HHDM virtual address.
#[cfg(feature = "test-exit")]
pub fn phys_to_virt(phys: u64) -> Option<u64> {
    with_mm(|mm| phys_to_hhdm(phys, mm.max_phys_addr))
}

/// Map a 4 KiB page in the active kernel address space with strict ownership,
/// W^X, and alias enforcement, invalidating affected TLB entries via `invlpg`.
#[cfg(feature = "test-exit")]
pub fn map_page(vaddr: u64, paddr: u64, perms: PagePerms) -> Result<TlbInvalidations, MapError> {
    with_mm(|mm| {
        let phys_offset = mm.phys_to_access(0);
        let inv = {
            // SAFETY: exclusive `with_mm` critical section.
            let bitmap = unsafe { mm.bitmap_mut() };
            let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
            let root = mm.root.as_mut().ok_or(MapError::NotMapped)?;
            let mut table_mem = KernelTableMem {
                tracker,
                bitmap,
                phys_offset,
            };
            root.map_page(&mut table_mem, vaddr, paddr, perms)?
        };
        flush_tlb(inv);
        Ok(inv)
    })
}

/// Update permissions of a mapped 4 KiB page with strict W^X and alias
/// enforcement, invalidating affected TLB entries via `invlpg`.
#[cfg(feature = "test-exit")]
pub fn protect_page(vaddr: u64, new_perms: PagePerms) -> Result<TlbInvalidations, MapError> {
    with_mm(|mm| {
        let phys_offset = mm.phys_to_access(0);
        let inv = {
            // SAFETY: exclusive `with_mm` critical section.
            let bitmap = unsafe { mm.bitmap_mut() };
            let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
            let root = mm.root.as_mut().ok_or(MapError::NotMapped)?;
            let mut table_mem = KernelTableMem {
                tracker,
                bitmap,
                phys_offset,
            };
            root.protect_page(&mut table_mem, vaddr, new_perms)?
        };
        flush_tlb(inv);
        Ok(inv)
    })
}

/// Unmap a non-HHDM 4 KiB page in the active kernel address space, restoring
/// its HHDM alias back to `RW + NX` only when the final protected mapping is
/// removed, and invalidate affected TLB entries.
#[cfg(feature = "test-exit")]
pub fn unmap_page(vaddr: u64) -> Result<u64, MapError> {
    with_mm(|mm| {
        let phys_offset = mm.phys_to_access(0);
        let (phys, inv) = {
            // SAFETY: exclusive `with_mm` critical section.
            let bitmap = unsafe { mm.bitmap_mut() };
            let tracker = mm.tracker.as_mut().ok_or(MapError::OutOfMemory)?;
            let root = mm.root.as_mut().ok_or(MapError::NotMapped)?;
            let mut table_mem = KernelTableMem {
                tracker,
                bitmap,
                phys_offset,
            };
            root.unmap_page(&mut table_mem, vaddr)?
        };
        flush_tlb(inv);
        Ok(phys)
    })
}

/// Translate any canonical virtual address in the active kernel address space.
#[cfg(feature = "test-exit")]
pub fn translate(vaddr: u64) -> Option<Translation> {
    with_mm(|mm| {
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap() };
        let tracker = mm.tracker.as_ref()?;
        let root = mm.root.as_ref()?;
        let mem = ReadOnlyTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        root.translate(&mem, vaddr)
    })
}

/// Verify that `vaddr` satisfies supervisor W^X and has no writable HHDM alias.
#[cfg(feature = "test-exit")]
pub fn verify_no_writable_hhdm_alias(vaddr: u64) -> Result<bool, MapError> {
    with_mm(|mm| {
        let phys_offset = mm.phys_to_access(0);
        // SAFETY: exclusive `with_mm` critical section.
        let bitmap = unsafe { mm.bitmap() };
        let tracker = mm.tracker.as_ref().ok_or(MapError::NotMapped)?;
        let root = mm.root.as_ref().ok_or(MapError::NotMapped)?;
        let mem = ReadOnlyTableMem {
            tracker,
            bitmap,
            phys_offset,
        };
        root.verify_no_writable_hhdm_alias(&mem, vaddr)
    })
}

/// Verify bounded kernel heap metadata integrity and return live statistics.
pub fn heap_verify_integrity() -> Result<HeapStats, HeapError> {
    with_mm(|mm| {
        let heap = mm.heap.as_ref().ok_or(HeapError::InvalidRegion)?;
        // SAFETY: exclusive `with_mm` critical section; `RawHeapMemory` reads
        // only 32-byte block headers and never constructs a whole-heap slice.
        let heap_mem = unsafe { mm.heap_mem() };
        heap.verify_integrity(&heap_mem)
    })
}

/// Try allocating raw memory directly from the bounded kernel heap without
/// triggering `alloc::alloc::handle_alloc_error` (useful for exhaustion tests).
#[cfg(feature = "test-exit")]
pub fn heap_try_alloc(size: usize, align: usize) -> Result<*mut u8, HeapError> {
    with_mm(|mm| {
        let base_ptr = mm.heap_ptr;
        // SAFETY: exclusive `with_mm` critical section; `RawHeapMemory` never
        // aliases live caller payloads.
        let mut heap_mem = unsafe { mm.heap_mem() };
        let heap = mm.heap.as_mut().ok_or(HeapError::InvalidRegion)?;
        let off = heap.alloc(&mut heap_mem, size, align)?;
        // SAFETY: `off` lies strictly inside the mapped heap `[0, heap_size)`.
        Ok(unsafe { base_ptr.add(off) })
    })
}

/// Release memory previously obtained from [`heap_try_alloc`].
#[cfg(feature = "test-exit")]
pub fn heap_try_dealloc(ptr: *mut u8, size: usize, align: usize) -> Result<(), HeapError> {
    with_mm(|mm| {
        let base = mm.heap_ptr as usize;
        let addr = ptr as usize;
        let off = addr.checked_sub(base).ok_or(HeapError::InvalidPointer)?;
        // SAFETY: exclusive `with_mm` critical section; `RawHeapMemory` never
        // aliases other live caller payloads.
        let mut heap_mem = unsafe { mm.heap_mem() };
        let heap = mm.heap.as_mut().ok_or(HeapError::InvalidRegion)?;
        heap.dealloc(&mut heap_mem, off, size, align)
    })
}

// ---- Rust `alloc` global allocator -----------------------------------------

/// Kernel `#[global_allocator]` backed by [`BoundedHeap`] over owned higher-half
/// mapped frames accessed strictly through [`RawHeapMemory`] (no whole-heap
/// mutable slice aliasing live allocations).
///
/// Single-CPU (`-smp 1`): serialized with interrupt masking and a non-reentrant
/// latch in [`with_mm`]. Must NOT be invoked from interrupt or exception
/// handlers.
pub struct ArenaGlobalAllocator;

// SAFETY: `alloc` returns a properly aligned, exclusively owned pointer derived
// from `mm.heap_ptr` inside the mapped kernel heap (or null on exhaustion /
// uninitialized heap); `RawHeapMemory` accesses only disjoint 32-byte block
// headers or unowned/free ranges and never creates a whole-heap slice aliasing
// live allocations; `dealloc` validates the pointer and layout against the
// recorded block header and coalesces free blocks cleanly.
unsafe impl GlobalAlloc for ArenaGlobalAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        with_mm(|mm| {
            if !mm.initialized || mm.heap.is_none() {
                return core::ptr::null_mut();
            }
            let base_ptr = mm.heap_ptr;
            // SAFETY: exclusive `with_mm` critical section.
            let mut heap_mem = unsafe { mm.heap_mem() };
            let Some(heap) = mm.heap.as_mut() else {
                return core::ptr::null_mut();
            };
            match heap.alloc(&mut heap_mem, layout.size(), layout.align()) {
                // SAFETY: `off` lies strictly inside `[0, mm.heap_size)`.
                Ok(off) => unsafe { base_ptr.add(off) },
                Err(_) => core::ptr::null_mut(),
            }
        })
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        with_mm(|mm| {
            if !mm.initialized || mm.heap.is_none() {
                runtime::fault_fail("heap-dealloc-before-init");
            }
            let base = mm.heap_ptr as usize;
            let addr = ptr as usize;
            let Some(off) = addr.checked_sub(base) else {
                runtime::fault_fail("heap-dealloc-out-of-range");
            };
            // SAFETY: exclusive `with_mm` critical section.
            let mut heap_mem = unsafe { mm.heap_mem() };
            let Some(heap) = mm.heap.as_mut() else {
                runtime::fault_fail("heap-dealloc-missing");
            };
            if let Err(e) = heap.dealloc(&mut heap_mem, off, layout.size(), layout.align()) {
                runtime::fault_fail(e.as_str());
            }
        });
    }
}

#[global_allocator]
static KERNEL_ALLOCATOR: ArenaGlobalAllocator = ArenaGlobalAllocator;
