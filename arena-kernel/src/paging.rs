//! Pure x86-64 4-level page-table encoding, canonical/capability validation,
//! W^X + alias policy, and generic 4-level mapper (host-testable,
//! `#![forbid(unsafe_code)]`).
//!
//! References:
//! * Intel 64 and IA-32 Architectures Software Developer's Manual, Vol. 3A:
//!   - §4.5 4-Level Paging and 5-Level Paging (Figures 4-8..4-11, Tables 4-15..4-19)
//!   - §4.6 Access Rights (CR0.WP supervisor write protection, EFER.NXE)
//!   - §4.7 Page-Fault Exceptions (Table 4-7 error-code bits)
//!   - §2.5 Control Registers (CR0.WP bit 16, CR0.PG bit 31, CR4.PAE bit 5, CR4.LA57 bit 12)
//!   - §4.10.4.1 Operations that Invalidate TLBs (MOV CR3, INVLPG)
//!
//! No inline assembly or raw pointers live here so every index calculation,
//! flag invariant, W^X alias demotion/restoration rule, and 4-level walk runs
//! identically on the host and inside the freestanding kernel.

use crate::phys::{max_phys_addr_for_bits, PAGE_SHIFT};
use arena_abi::elf::{PAGE_SIZE, PF_W, PF_X};
use arena_abi::handoff::SegmentRecord;

/// Number of 64-bit entries in one x86-64 page table (PML4, PDPT, PD, or PT).
pub const PT_ENTRIES: usize = 512;

/// Page-table entry bit 0: Present.
pub const PTE_PRESENT: u64 = 1 << 0;
/// Page-table entry bit 1: Read/Write (1 = writable).
pub const PTE_WRITABLE: u64 = 1 << 1;
/// Page-table entry bit 2: User/Supervisor (1 = CPL 3 allowed; 0 = supervisor only).
pub const PTE_USER: u64 = 1 << 2;
/// Page-table entry bit 3: Page-level Write-Through (`PWT`).
pub const PTE_WRITE_THROUGH: u64 = 1 << 3;
/// Page-table entry bit 4: Page-level Cache Disable (`PCD`).
pub const PTE_CACHE_DISABLE: u64 = 1 << 4;
/// Page-table entry bit 5: Accessed (set by CPU).
pub const PTE_ACCESSED: u64 = 1 << 5;
/// Page-table entry bit 6: Dirty (set by CPU on write to leaf page).
pub const PTE_DIRTY: u64 = 1 << 6;
/// Page-table entry bit 7: Page Size (`PS`: 1 GiB in PDPT, 2 MiB in PD).
pub const PTE_HUGE: u64 = 1 << 7;
/// Page-table entry bit 8: Global (`G`, intentionally unused in P02 so CR3
/// reloads flush all kernel TLB entries cleanly).
pub const PTE_GLOBAL: u64 = 1 << 8;
/// Page-table entry bit 63: Execute Disable (`NX` / `XD`, requires `EFER.NXE = 1`).
pub const PTE_NO_EXECUTE: u64 = 1 << 63;

/// Architectural physical frame address mask in a 4-level PTE (bits `12..52`).
pub const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Control register `CR0` bit 16: Write Protect (enforces read-only pages in CPL 0).
pub const CR0_WP: u64 = 1 << 16;
/// Control register `CR0` bit 31: Paging enabled.
pub const CR0_PG: u64 = 1 << 31;
/// Control register `CR4` bit 5: Physical Address Extension (required in long mode).
pub const CR4_PAE: u64 = 1 << 5;
/// Control register `CR4` bit 12: 57-bit 5-level paging (unsupported in P02).
pub const CR4_LA57: u64 = 1 << 12;

/// Architectural MSR address for `IA32_EFER`.
pub const MSR_IA32_EFER: u32 = 0xC000_0080;
/// `IA32_EFER` bit 8: Long Mode Enable (`LME`).
pub const EFER_LME: u64 = 1 << 8;
/// `IA32_EFER` bit 10: Long Mode Active (`LMA`).
pub const EFER_LMA: u64 = 1 << 10;
/// `IA32_EFER` bit 11: No-Execute Enable (`NXE`).
pub const EFER_NXE: u64 = 1 << 11;

/// Page-fault (`#PF`, vector 14) error code bit 0: Present (`0` = non-present, `1` = protection).
pub const PF_ERR_PRESENT: u64 = 1 << 0;
/// Page-fault error code bit 1: Write (`0` = read, `1` = write).
pub const PF_ERR_WRITE: u64 = 1 << 1;
/// Page-fault error code bit 2: User (`0` = CPL 0 supervisor, `1` = CPL 3 user).
pub const PF_ERR_USER: u64 = 1 << 2;
/// Page-fault error code bit 3: Reserved bit violation in paging structure.
pub const PF_ERR_RSVD: u64 = 1 << 3;
/// Page-fault error code bit 4: Instruction fetch (`I/D`, NX fault when `P=1`).
pub const PF_ERR_IFETCH: u64 = 1 << 4;

// ---- P02 canonical higher-half kernel virtual layout (ADR-0008) ------------

/// Base virtual address of the filtered physical direct map (PML4 index 256).
///
/// Maps **only** frame-allocator-managed conventional RAM, allocator metadata,
/// and kernel page-table frames. Excludes page 0, kernel image segments, stack
/// and guard page, `BootInfo`, loader arena, ACPI, framebuffer, MMIO, holes,
/// and active inherited firmware page-table frames.
pub const HHDM_BASE: u64 = 0xFFFF_8000_0000_0000;

/// Exclusive upper bound of the filtered physical direct map (16 TiB window,
/// PML4 indices `256..288`).
pub const HHDM_LIMIT: u64 = 0xFFFF_9000_0000_0000;

/// Unmapped lower guard page immediately below the bounded kernel heap
/// (PML4 index 288).
pub const KERNEL_HEAP_GUARD_LOW: u64 = 0xFFFF_9000_0000_0000;

/// Start virtual address of the bounded kernel heap (immediately above
/// [`KERNEL_HEAP_GUARD_LOW`]).
pub const KERNEL_HEAP_BASE: u64 = KERNEL_HEAP_GUARD_LOW + PAGE_SIZE;

/// Default bounded kernel heap size (2 MiB, capped to available RAM on tiny VMs).
pub const KERNEL_HEAP_DEFAULT_SIZE: u64 = 2 * 1024 * 1024;

/// Minimum required kernel heap size (256 KiB).
pub const KERNEL_HEAP_MIN_SIZE: u64 = 256 * 1024;

/// Start virtual address of the dynamic kernel `vmap` region (PML4 index 320,
/// 512 GiB window).
pub const KERNEL_VMAP_BASE: u64 = 0xFFFF_A000_0000_0000;

/// Exclusive upper bound of the dynamic kernel `vmap` region.
pub const KERNEL_VMAP_LIMIT: u64 = 0xFFFF_A080_0000_0000;

/// CPU paging capabilities inspected via CPUID and control registers before
/// constructing or activating kernel page tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuPagingCaps {
    /// Physical address width in bits (`CPUID 0x8000_0008 EAX[7:0]`).
    pub phys_bits: u8,
    /// Linear address width in bits (`CPUID 0x8000_0008 EAX[15:8]`).
    pub linear_bits: u8,
    /// `CPUID 0x8000_0001 EDX[20]`: Execute-Disable (`NX`) supported.
    pub nx_supported: bool,
    /// Active `CR0` value.
    pub cr0: u64,
    /// Active `CR4` value.
    pub cr4: u64,
    /// Active `IA32_EFER` value.
    pub efer: u64,
}

/// Errors from CPU paging capability checks (fail closed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagingCapError {
    /// Paging (`CR0.PG`), PAE (`CR4.PAE`), or Long Mode (`EFER.LMA`) inactive.
    NotLongMode4Level,
    /// 5-level paging (`CR4.LA57`) is active and unsupported in P02.
    FiveLevelPagingUnsupported,
    /// CPU does not advertise hardware Execute-Disable (`NX`) support.
    NxUnsupported,
    /// CPU physical address width is outside architectural bounds `36..=52`.
    UnsupportedPhysWidth,
    /// CPU linear address width is below 48 bits.
    UnsupportedLinearWidth,
}

impl PagingCapError {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            PagingCapError::NotLongMode4Level => "not-long-mode-4level",
            PagingCapError::FiveLevelPagingUnsupported => "la57-unsupported",
            PagingCapError::NxUnsupported => "nx-unsupported",
            PagingCapError::UnsupportedPhysWidth => "unsupported-phys-width",
            PagingCapError::UnsupportedLinearWidth => "unsupported-linear-width",
        }
    }
}

/// Validate inspected CPU paging capabilities before enabling `EFER.NXE` /
/// `CR0.WP` or building 4-level kernel page tables.
pub const fn validate_cpu_paging_caps(caps: CpuPagingCaps) -> Result<u64, PagingCapError> {
    if (caps.cr0 & CR0_PG) == 0 || (caps.cr4 & CR4_PAE) == 0 || (caps.efer & EFER_LMA) == 0 {
        return Err(PagingCapError::NotLongMode4Level);
    }
    if (caps.cr4 & CR4_LA57) != 0 {
        return Err(PagingCapError::FiveLevelPagingUnsupported);
    }
    if !caps.nx_supported {
        return Err(PagingCapError::NxUnsupported);
    }
    if caps.linear_bits < 48 {
        return Err(PagingCapError::UnsupportedLinearWidth);
    }
    match max_phys_addr_for_bits(caps.phys_bits) {
        Ok(limit) => Ok(limit),
        Err(_) => Err(PagingCapError::UnsupportedPhysWidth),
    }
}

/// True when `vaddr` is a canonical 48-bit x86-64 virtual address
/// (`bits 63..48` are sign-extended copies of bit 47).
pub const fn is_canonical_48(vaddr: u64) -> bool {
    let top = vaddr >> 47;
    top == 0 || top == 0x1_FFFF
}

/// Extract the 9-bit page-table indices `(pml4, pdpt, pd, pt)` for a 48-bit
/// canonical virtual address.
pub const fn table_indices(vaddr: u64) -> (usize, usize, usize, usize) {
    let pml4 = ((vaddr >> 39) & 0x1FF) as usize;
    let pdpt = ((vaddr >> 30) & 0x1FF) as usize;
    let pd = ((vaddr >> 21) & 0x1FF) as usize;
    let pt = ((vaddr >> 12) & 0x1FF) as usize;
    (pml4, pdpt, pd, pt)
}

/// Compute the filtered HHDM virtual address for a validated physical address.
///
/// Returns `None` if `phys >= (HHDM_LIMIT - HHDM_BASE)` or `phys >= max_phys_addr`.
pub const fn phys_to_hhdm(phys: u64, max_phys_addr: u64) -> Option<u64> {
    let span = HHDM_LIMIT - HHDM_BASE;
    if phys >= max_phys_addr || phys >= span {
        return None;
    }
    HHDM_BASE.checked_add(phys)
}

/// Cacheability / memory-type attribute for leaf PTEs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryType {
    /// Normal write-back cacheable RAM (`PCD = 0, PWT = 0`).
    NormalWb,
    /// Conservative strong uncacheable device/MMIO memory (`PCD = 1, PWT = 1`).
    DeviceUc,
}

/// Validated supervisor-only page permissions enforcing strict W^X.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagePerms {
    /// True if writes are permitted (`PTE_WRITABLE`).
    pub writable: bool,
    /// True if instruction fetches are permitted (`PTE_NO_EXECUTE == 0`).
    pub executable: bool,
    /// Memory cache attribute.
    pub mem_type: MemoryType,
}

impl PagePerms {
    /// Supervisor read-only + executable (`.text`).
    pub const KERNEL_RX: Self = Self {
        writable: false,
        executable: true,
        mem_type: MemoryType::NormalWb,
    };

    /// Supervisor read-only + non-executable (`.rodata`, `BootInfo`, arena, ACPI).
    pub const KERNEL_RO: Self = Self {
        writable: false,
        executable: false,
        mem_type: MemoryType::NormalWb,
    };

    /// Supervisor read-write + non-executable (`.data`, `.bss`, stack, heap, metadata, PTs).
    pub const KERNEL_RW: Self = Self {
        writable: true,
        executable: false,
        mem_type: MemoryType::NormalWb,
    };

    /// Supervisor read-write + non-executable + strong uncacheable (framebuffer/MMIO).
    pub const DEVICE_RW: Self = Self {
        writable: true,
        executable: false,
        mem_type: MemoryType::DeviceUc,
    };

    /// Construct permissions while enforcing strict W^X (`!(writable && executable)`).
    pub const fn new(
        writable: bool,
        executable: bool,
        mem_type: MemoryType,
    ) -> Result<Self, MapError> {
        if writable && executable {
            return Err(MapError::WxViolation);
        }
        if executable && matches!(mem_type, MemoryType::DeviceUc) {
            return Err(MapError::ExecutableDeviceMemory);
        }
        Ok(Self {
            writable,
            executable,
            mem_type,
        })
    }

    /// Derive strict W^X kernel permissions from an ELF `SegmentRecord::flags`.
    ///
    /// Rejects `PF_W | PF_X` (W^X violation).
    pub const fn from_elf_flags(flags: u32) -> Result<Self, MapError> {
        let w = (flags & PF_W) != 0;
        let x = (flags & PF_X) != 0;
        Self::new(w, x, MemoryType::NormalWb)
    }

    /// Encode this permission set into x86-64 leaf PTE flags (supervisor-only,
    /// `PTE_USER = 0`, `PTE_PRESENT = 1`).
    pub const fn to_pte_flags(self) -> Result<u64, MapError> {
        if self.writable && self.executable {
            return Err(MapError::WxViolation);
        }
        if self.executable && matches!(self.mem_type, MemoryType::DeviceUc) {
            return Err(MapError::ExecutableDeviceMemory);
        }
        let mut f = PTE_PRESENT;
        if self.writable {
            f |= PTE_WRITABLE;
        }
        if !self.executable {
            f |= PTE_NO_EXECUTE;
        }
        if matches!(self.mem_type, MemoryType::DeviceUc) {
            f |= PTE_CACHE_DISABLE | PTE_WRITE_THROUGH;
        }
        Ok(f)
    }

    /// True when mapping a managed physical frame with these permissions
    /// requires demoting any HHDM alias to read-only (`P | NX`) so no writable
    /// alias exists.
    pub const fn requires_hhdm_ro_demotion(self) -> bool {
        !self.writable || self.executable
    }
}

/// Encode a 4 KiB leaf PTE after validating alignment, physical width, and W^X.
pub const fn encode_leaf_pte(
    paddr: u64,
    perms: PagePerms,
    max_phys_addr: u64,
) -> Result<u64, MapError> {
    if !paddr.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::UnalignedPhys);
    }
    if paddr >= max_phys_addr || (paddr & !PTE_ADDR_MASK) != 0 {
        return Err(MapError::PhysOutOfBounds);
    }
    let flags = match perms.to_pte_flags() {
        Ok(f) => f,
        Err(e) => return Err(e),
    };
    Ok(paddr | flags)
}

/// Encode an intermediate paging-structure entry (PML4E, PDPTE, or PDE
/// pointing to a child 4 KiB page table).
///
/// Intermediate entries are supervisor-only (`USER = 0`), present, writable,
/// and executable-neutral (`NX = 0`) so effective permissions are governed
/// strictly by the leaf PTE.
pub const fn encode_table_pte(table_phys: u64, max_phys_addr: u64) -> Result<u64, MapError> {
    if !table_phys.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::UnalignedPhys);
    }
    if table_phys == 0 || table_phys >= max_phys_addr || (table_phys & !PTE_ADDR_MASK) != 0 {
        return Err(MapError::PhysOutOfBounds);
    }
    Ok(table_phys | PTE_PRESENT | PTE_WRITABLE)
}

/// Extract the 4 KiB-aligned physical address from a present PTE.
pub const fn pte_phys_addr(entry: u64) -> u64 {
    entry & PTE_ADDR_MASK
}

/// True when a PTE has its Present bit set.
pub const fn pte_is_present(entry: u64) -> bool {
    (entry & PTE_PRESENT) != 0
}

/// True when a PTE has its Writable bit set.
pub const fn pte_is_writable(entry: u64) -> bool {
    (entry & PTE_WRITABLE) != 0
}

/// True when a PTE has its User bit set.
pub const fn pte_is_user(entry: u64) -> bool {
    (entry & PTE_USER) != 0
}

/// True when a PTE has its No-Execute bit set.
pub const fn pte_is_no_execute(entry: u64) -> bool {
    (entry & PTE_NO_EXECUTE) != 0
}

/// True when a PDPTE or PDE maps a huge page (`PS` bit 7 set).
pub const fn pte_is_huge(entry: u64) -> bool {
    (entry & PTE_HUGE) != 0
}

/// Decoded translation of one mapped 4 KiB page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Translation {
    /// Translated physical address (includes page offset when querying a
    /// non-aligned virtual address).
    pub phys: u64,
    /// Raw 64-bit leaf PTE value.
    pub pte: u64,
    /// Effective supervisor permissions.
    pub writable: bool,
    /// Effective execute permission (`!NX`).
    pub executable: bool,
    /// Effective user accessibility (`U/S`).
    pub user: bool,
    /// True when `PCD` is set.
    pub cache_disable: bool,
}

/// Errors returned by page-table mapping, unmapping, and permission operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// Virtual address is non-canonical for 48-bit 4-level paging.
    NonCanonical,
    /// Virtual address is not 4 KiB aligned.
    UnalignedVirt,
    /// Physical address is not 4 KiB aligned.
    UnalignedPhys,
    /// Physical address meets or exceeds `MAXPHYSADDR`.
    PhysOutOfBounds,
    /// Requested virtual or physical byte range overflowed `u64` or crossed
    /// the canonical hole.
    RangeOverflow,
    /// Attempted to map page 0 (`0x0..0x1000`).
    NullPageForbidden,
    /// Requested both writable and executable permissions (`W^X` violation).
    WxViolation,
    /// Attempted to map uncacheable device/MMIO memory as executable.
    ExecutableDeviceMemory,
    /// Virtual page is already mapped (conflicting/duplicate mapping).
    AlreadyMapped,
    /// Target virtual page is not mapped.
    NotMapped,
    /// Encountered an unexpected huge-page entry where 4 KiB pages are expected.
    UnexpectedHugePage,
    /// Physical frame allocator ran out of frames while allocating a page table.
    OutOfMemory,
    /// Mapping a non-HHDM virtual address would violate W^X with an active
    /// writable alias that cannot be demoted.
    AliasWxConflict,
}

impl MapError {
    /// Stable diagnostic token.
    pub const fn as_str(self) -> &'static str {
        match self {
            MapError::NonCanonical => "non-canonical",
            MapError::UnalignedVirt => "unaligned-virt",
            MapError::UnalignedPhys => "unaligned-phys",
            MapError::PhysOutOfBounds => "phys-out-of-bounds",
            MapError::RangeOverflow => "range-overflow",
            MapError::NullPageForbidden => "null-page-forbidden",
            MapError::WxViolation => "wx-violation",
            MapError::ExecutableDeviceMemory => "executable-device-memory",
            MapError::AlreadyMapped => "already-mapped",
            MapError::NotMapped => "not-mapped",
            MapError::UnexpectedHugePage => "unexpected-huge-page",
            MapError::OutOfMemory => "out-of-memory",
            MapError::AliasWxConflict => "alias-wx-conflict",
        }
    }
}

/// Virtual addresses whose TLB entries must be invalidated via `invlpg` after
/// a page-table mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlbInvalidations {
    /// Primary virtual page modified.
    pub primary: u64,
    /// Optional HHDM alias page whose permissions were demoted or restored.
    pub hhdm_alias: Option<u64>,
}

/// Abstract read/write/allocate interface to physical 4 KiB page-table frames.
///
/// Implemented in host tests with an in-memory map (zero `unsafe`) and in the
/// kernel runtime with direct physical/HHDM accesses.
pub trait PageTableMemory {
    /// Read entry `index` (`0..512`) from the 4 KiB table at `table_phys`.
    fn read_entry(&self, table_phys: u64, index: usize) -> u64;
    /// Write `value` to entry `index` (`0..512`) of the 4 KiB table at `table_phys`.
    fn write_entry(&mut self, table_phys: u64, index: usize, value: u64);
    /// Allocate a fresh, zero-filled 4 KiB physical frame for a new page table.
    fn alloc_zeroed_table(&mut self) -> Result<u64, MapError>;
}

/// Pure 4-level x86-64 page-table manager rooted at `pml4_phys`.
#[derive(Clone, Copy, Debug)]
pub struct PageTableRoot {
    pml4_phys: u64,
    max_phys_addr: u64,
    tables_allocated: u64,
}

impl PageTableRoot {
    /// Wrap an already allocated, zeroed root PML4 frame.
    pub const fn new(pml4_phys: u64, max_phys_addr: u64) -> Result<Self, MapError> {
        if !pml4_phys.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::UnalignedPhys);
        }
        if pml4_phys == 0 || pml4_phys >= max_phys_addr || (pml4_phys & !PTE_ADDR_MASK) != 0 {
            return Err(MapError::PhysOutOfBounds);
        }
        Ok(Self {
            pml4_phys,
            max_phys_addr,
            tables_allocated: 1,
        })
    }

    /// Physical address of the root PML4 frame (value loaded into `CR3`).
    pub const fn pml4_phys(&self) -> u64 {
        self.pml4_phys
    }

    /// Exclusive upper physical address limit enforced on all mappings.
    pub const fn max_phys_addr(&self) -> u64 {
        self.max_phys_addr
    }

    /// Total number of 4 KiB page-table frames allocated for this address space
    /// (including the root PML4).
    pub const fn tables_allocated(&self) -> u64 {
        self.tables_allocated
    }

    /// Map one 4 KiB page `vaddr -> paddr` with strict W^X enforcement.
    ///
    /// Rejects noncanonical addresses, unaligned addresses, page 0, out-of-bounds
    /// physical addresses, `W^X` violations, and duplicate mappings.
    ///
    /// **W^X alias policy:** If `vaddr` is outside the HHDM window and `perms`
    /// is read-only or executable (`!writable || executable`), and `paddr` is
    /// mapped in the HHDM (`HHDM_BASE + paddr`), this automatically demotes the
    /// HHDM PTE to `P | NX` (read-only, non-executable) and reports the HHDM
    /// virtual address in [`TlbInvalidations::hhdm_alias`] for `invlpg`.
    pub fn map_page<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        paddr: u64,
        perms: PagePerms,
    ) -> Result<TlbInvalidations, MapError> {
        validate_page_vaddr(vaddr)?;
        let leaf_pte = encode_leaf_pte(paddr, perms, self.max_phys_addr)?;

        // Enforce W^X across aliases if mapping outside HHDM.
        let mut hhdm_alias = None;
        let is_hhdm_vaddr = (HHDM_BASE..HHDM_LIMIT).contains(&vaddr);
        if !is_hhdm_vaddr && perms.requires_hhdm_ro_demotion() {
            if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                    if pte_phys_addr(hhdm_cur) == paddr && pte_is_writable(hhdm_cur) {
                        let ro_pte =
                            encode_leaf_pte(paddr, PagePerms::KERNEL_RO, self.max_phys_addr)?;
                        self.write_existing_leaf_pte(mem, hhdm_va, ro_pte)?;
                        hhdm_alias = Some(hhdm_va);
                    }
                }
            }
        }
        // Conversely, refuse mapping a writable HHDM alias if someone tries to
        // map HHDM directly with RW on an already-mapped page (duplicate check
        // below also rejects overwriting any existing mapping).

        let (i4, i3, i2, i1) = table_indices(vaddr);
        let pdpt = self.ensure_child_table(mem, self.pml4_phys, i4)?;
        let pd = self.ensure_child_table(mem, pdpt, i3)?;
        let pt = self.ensure_child_table(mem, pd, i2)?;

        let existing = mem.read_entry(pt, i1);
        if pte_is_present(existing) {
            return Err(MapError::AlreadyMapped);
        }
        mem.write_entry(pt, i1, leaf_pte);

        Ok(TlbInvalidations {
            primary: vaddr,
            hhdm_alias,
        })
    }

    /// Map a contiguous page-aligned byte range `[vaddr, vaddr + len)` to
    /// `[paddr, paddr + len)`.
    pub fn map_range<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        paddr: u64,
        len: u64,
        perms: PagePerms,
    ) -> Result<u64, MapError> {
        if len == 0 || !len.is_multiple_of(PAGE_SIZE) {
            return Err(MapError::UnalignedVirt);
        }
        let v_end = vaddr.checked_add(len).ok_or(MapError::RangeOverflow)?;
        let p_end = paddr.checked_add(len).ok_or(MapError::RangeOverflow)?;
        if p_end > self.max_phys_addr {
            return Err(MapError::PhysOutOfBounds);
        }
        // Check canonical continuity: lower half cannot cross into noncanonical,
        // higher half cannot wrap.
        if !is_canonical_48(vaddr) || !is_canonical_48(v_end - 1) {
            return Err(MapError::NonCanonical);
        }
        if (vaddr >> 47) != ((v_end - 1) >> 47) {
            return Err(MapError::NonCanonical);
        }
        let pages = len >> PAGE_SHIFT;
        for i in 0..pages {
            let off = i << PAGE_SHIFT;
            self.map_page(mem, vaddr + off, paddr + off, perms)?;
        }
        Ok(pages)
    }

    /// Map a validated ELF `SegmentRecord` at its identity address with strict
    /// W^X derived from `seg.flags`.
    pub fn map_elf_segment<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        seg: &SegmentRecord,
    ) -> Result<u64, MapError> {
        if !seg.is_present() {
            return Ok(0);
        }
        let perms = PagePerms::from_elf_flags(seg.flags)?;
        self.map_range(
            mem,
            seg.virtual_start,
            seg.physical_start,
            seg.mem_size,
            perms,
        )
    }

    /// Unmap one mapped 4 KiB page at `vaddr`, returning its physical frame
    /// address and required TLB invalidations.
    ///
    /// If `restore_hhdm_rw` is `true` and the unmapped frame has a demoted
    /// read-only HHDM alias (`HHDM_BASE + paddr`), restores the HHDM PTE back
    /// to `RW + NX` so the physical frame allocator can zero and reuse it.
    pub fn unmap_page<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        restore_hhdm_rw: bool,
    ) -> Result<(u64, TlbInvalidations), MapError> {
        validate_page_vaddr(vaddr)?;
        let (i4, i3, i2, i1) = table_indices(vaddr);

        let e4 = mem.read_entry(self.pml4_phys, i4);
        if !pte_is_present(e4) {
            return Err(MapError::NotMapped);
        }
        let pdpt = pte_phys_addr(e4);

        let e3 = mem.read_entry(pdpt, i3);
        if !pte_is_present(e3) {
            return Err(MapError::NotMapped);
        }
        if pte_is_huge(e3) {
            return Err(MapError::UnexpectedHugePage);
        }
        let pd = pte_phys_addr(e3);

        let e2 = mem.read_entry(pd, i2);
        if !pte_is_present(e2) {
            return Err(MapError::NotMapped);
        }
        if pte_is_huge(e2) {
            return Err(MapError::UnexpectedHugePage);
        }
        let pt = pte_phys_addr(e2);

        let e1 = mem.read_entry(pt, i1);
        if !pte_is_present(e1) {
            return Err(MapError::NotMapped);
        }
        let paddr = pte_phys_addr(e1);
        mem.write_entry(pt, i1, 0);

        let mut hhdm_alias = None;
        let is_hhdm_vaddr = (HHDM_BASE..HHDM_LIMIT).contains(&vaddr);
        if restore_hhdm_rw && !is_hhdm_vaddr {
            if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                    if pte_phys_addr(hhdm_cur) == paddr && !pte_is_writable(hhdm_cur) {
                        let rw_pte =
                            encode_leaf_pte(paddr, PagePerms::KERNEL_RW, self.max_phys_addr)?;
                        self.write_existing_leaf_pte(mem, hhdm_va, rw_pte)?;
                        hhdm_alias = Some(hhdm_va);
                    }
                }
            }
        }

        Ok((
            paddr,
            TlbInvalidations {
                primary: vaddr,
                hhdm_alias,
            },
        ))
    }

    /// Update permissions on an existing mapped 4 KiB page while enforcing
    /// strict W^X and HHDM alias policy.
    pub fn protect_page<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        new_perms: PagePerms,
    ) -> Result<TlbInvalidations, MapError> {
        validate_page_vaddr(vaddr)?;
        let cur = self.read_leaf_pte(mem, vaddr)?.ok_or(MapError::NotMapped)?;
        let paddr = pte_phys_addr(cur);
        let new_pte = encode_leaf_pte(paddr, new_perms, self.max_phys_addr)?;

        let mut hhdm_alias = None;
        let is_hhdm_vaddr = (HHDM_BASE..HHDM_LIMIT).contains(&vaddr);
        if !is_hhdm_vaddr {
            if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                    if pte_phys_addr(hhdm_cur) == paddr {
                        if new_perms.requires_hhdm_ro_demotion() && pte_is_writable(hhdm_cur) {
                            let ro_pte =
                                encode_leaf_pte(paddr, PagePerms::KERNEL_RO, self.max_phys_addr)?;
                            self.write_existing_leaf_pte(mem, hhdm_va, ro_pte)?;
                            hhdm_alias = Some(hhdm_va);
                        } else if !new_perms.requires_hhdm_ro_demotion()
                            && !pte_is_writable(hhdm_cur)
                        {
                            let rw_pte =
                                encode_leaf_pte(paddr, PagePerms::KERNEL_RW, self.max_phys_addr)?;
                            self.write_existing_leaf_pte(mem, hhdm_va, rw_pte)?;
                            hhdm_alias = Some(hhdm_va);
                        }
                    }
                }
            }
        }

        self.write_existing_leaf_pte(mem, vaddr, new_pte)?;
        Ok(TlbInvalidations {
            primary: vaddr,
            hhdm_alias,
        })
    }

    /// Translate any canonical virtual address `vaddr` through the 4-level
    /// page tables, returning `None` if unmapped or noncanonical.
    pub fn translate<M: PageTableMemory>(&self, mem: &M, vaddr: u64) -> Option<Translation> {
        if !is_canonical_48(vaddr) {
            return None;
        }
        let page_vaddr = vaddr & !(PAGE_SIZE - 1);
        let page_off = vaddr & (PAGE_SIZE - 1);
        let entry = self.read_leaf_pte(mem, page_vaddr).ok()??;
        Some(Translation {
            phys: pte_phys_addr(entry) | page_off,
            pte: entry,
            writable: pte_is_writable(entry),
            executable: !pte_is_no_execute(entry),
            user: pte_is_user(entry),
            cache_disable: (entry & PTE_CACHE_DISABLE) != 0,
        })
    }

    /// Check that a non-HHDM virtual address `vaddr` has strict supervisor W^X
    /// AND has no writable alias in the HHDM (`HHDM_BASE + phys`) when `vaddr`
    /// is read-only or executable.
    pub fn verify_no_writable_hhdm_alias<M: PageTableMemory>(
        &self,
        mem: &M,
        vaddr: u64,
    ) -> Result<bool, MapError> {
        let Some(t) = self.translate(mem, vaddr) else {
            return Err(MapError::NotMapped);
        };
        if t.user || (t.writable && t.executable) {
            return Ok(false);
        }
        if !t.writable || t.executable {
            let page_phys = t.phys & !(PAGE_SIZE - 1);
            if let Some(hhdm_va) = phys_to_hhdm(page_phys, self.max_phys_addr) {
                if let Some(hhdm_t) = self.translate(mem, hhdm_va) {
                    if hhdm_t.writable || hhdm_t.executable {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }

    fn ensure_child_table<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        parent_phys: u64,
        index: usize,
    ) -> Result<u64, MapError> {
        let entry = mem.read_entry(parent_phys, index);
        if pte_is_present(entry) {
            if pte_is_huge(entry) {
                return Err(MapError::UnexpectedHugePage);
            }
            return Ok(pte_phys_addr(entry));
        }
        let child_phys = mem.alloc_zeroed_table()?;
        let encoded = encode_table_pte(child_phys, self.max_phys_addr)?;
        mem.write_entry(parent_phys, index, encoded);
        self.tables_allocated += 1;
        Ok(child_phys)
    }

    fn read_leaf_pte<M: PageTableMemory>(
        &self,
        mem: &M,
        page_vaddr: u64,
    ) -> Result<Option<u64>, MapError> {
        let (i4, i3, i2, i1) = table_indices(page_vaddr);
        let e4 = mem.read_entry(self.pml4_phys, i4);
        if !pte_is_present(e4) {
            return Ok(None);
        }
        let e3 = mem.read_entry(pte_phys_addr(e4), i3);
        if !pte_is_present(e3) {
            return Ok(None);
        }
        if pte_is_huge(e3) {
            return Err(MapError::UnexpectedHugePage);
        }
        let e2 = mem.read_entry(pte_phys_addr(e3), i2);
        if !pte_is_present(e2) {
            return Ok(None);
        }
        if pte_is_huge(e2) {
            return Err(MapError::UnexpectedHugePage);
        }
        let e1 = mem.read_entry(pte_phys_addr(e2), i1);
        if !pte_is_present(e1) {
            return Ok(None);
        }
        Ok(Some(e1))
    }

    fn write_existing_leaf_pte<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        page_vaddr: u64,
        new_pte: u64,
    ) -> Result<(), MapError> {
        let (i4, i3, i2, i1) = table_indices(page_vaddr);
        let e4 = mem.read_entry(self.pml4_phys, i4);
        if !pte_is_present(e4) {
            return Err(MapError::NotMapped);
        }
        let e3 = mem.read_entry(pte_phys_addr(e4), i3);
        if !pte_is_present(e3) {
            return Err(MapError::NotMapped);
        }
        if pte_is_huge(e3) {
            return Err(MapError::UnexpectedHugePage);
        }
        let e2 = mem.read_entry(pte_phys_addr(e3), i2);
        if !pte_is_present(e2) {
            return Err(MapError::NotMapped);
        }
        if pte_is_huge(e2) {
            return Err(MapError::UnexpectedHugePage);
        }
        let pt = pte_phys_addr(e2);
        if !pte_is_present(mem.read_entry(pt, i1)) {
            return Err(MapError::NotMapped);
        }
        mem.write_entry(pt, i1, new_pte);
        Ok(())
    }
}

fn validate_page_vaddr(vaddr: u64) -> Result<(), MapError> {
    if !is_canonical_48(vaddr) {
        return Err(MapError::NonCanonical);
    }
    if !vaddr.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::UnalignedVirt);
    }
    if vaddr == 0 {
        return Err(MapError::NullPageForbidden);
    }
    Ok(())
}

/// Decoded `#PF` error-code bits for diagnostics and verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFaultError {
    /// True if fault was a page-level protection violation (`P=1`); false if
    /// non-present page (`P=0`).
    pub present: bool,
    /// True if caused by a write access (`W=1`); false if read (`W=0`).
    pub write: bool,
    /// True if occurred in user mode (`CPL=3`); false if supervisor (`CPL=0`).
    pub user: bool,
    /// True if a reserved bit was set in a paging structure (`RSVD=1`).
    pub reserved_bit: bool,
    /// True if caused by an instruction fetch (`I/D=1`, e.g. NX violation).
    pub instruction_fetch: bool,
}

impl PageFaultError {
    /// Decode a raw CPU-pushed `#PF` error code.
    pub const fn decode(raw: u64) -> Self {
        Self {
            present: (raw & PF_ERR_PRESENT) != 0,
            write: (raw & PF_ERR_WRITE) != 0,
            user: (raw & PF_ERR_USER) != 0,
            reserved_bit: (raw & PF_ERR_RSVD) != 0,
            instruction_fetch: (raw & PF_ERR_IFETCH) != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MockTableMem {
        next_phys: u64,
        limit_tables: usize,
        tables: BTreeMap<u64, [u64; PT_ENTRIES]>,
    }

    impl MockTableMem {
        fn new(limit_tables: usize) -> Self {
            let mut m = Self {
                next_phys: 0x10_0000,
                limit_tables,
                tables: BTreeMap::new(),
            };
            m.tables.insert(0x10_0000, [0u64; PT_ENTRIES]);
            m.next_phys += PAGE_SIZE;
            m
        }
    }

    impl PageTableMemory for MockTableMem {
        fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
            self.tables[&table_phys][index]
        }

        fn write_entry(&mut self, table_phys: u64, index: usize, value: u64) {
            self.tables.get_mut(&table_phys).unwrap()[index] = value;
        }

        fn alloc_zeroed_table(&mut self) -> Result<u64, MapError> {
            if self.tables.len() >= self.limit_tables {
                return Err(MapError::OutOfMemory);
            }
            let p = self.next_phys;
            self.next_phys += PAGE_SIZE;
            self.tables.insert(p, [0u64; PT_ENTRIES]);
            Ok(p)
        }
    }

    #[test]
    fn canonical_and_index_extraction_match_x86_64_spec() {
        assert!(is_canonical_48(0x0000_0000_0000_0000));
        assert!(is_canonical_48(0x0000_7FFF_FFFF_FFFF));
        assert!(is_canonical_48(0xFFFF_8000_0000_0000));
        assert!(is_canonical_48(0xFFFF_FFFF_FFFF_FFFF));
        assert!(!is_canonical_48(0x0000_8000_0000_0000));
        assert!(!is_canonical_48(0xFFFF_7FFF_FFFF_FFFF));
        assert!(!is_canonical_48(0x0100_8000_dead_0000));

        assert_eq!(table_indices(0x0000_0000_0000_0000), (0, 0, 0, 0));
        assert_eq!(table_indices(HHDM_BASE), (256, 0, 0, 0));
        assert_eq!(table_indices(KERNEL_HEAP_GUARD_LOW), (288, 0, 0, 0));
        assert_eq!(table_indices(KERNEL_HEAP_BASE), (288, 0, 0, 1));
        assert_eq!(table_indices(KERNEL_VMAP_BASE), (320, 0, 0, 0));
        assert_eq!(table_indices(0xFFFF_FFFF_FFFF_F000), (511, 511, 511, 511));
    }

    #[test]
    fn cpu_capability_checks_fail_closed() {
        let ok = CpuPagingCaps {
            phys_bits: 40,
            linear_bits: 48,
            nx_supported: true,
            cr0: CR0_PG | CR0_WP,
            cr4: CR4_PAE,
            efer: EFER_LME | EFER_LMA | EFER_NXE,
        };
        assert_eq!(validate_cpu_paging_caps(ok), Ok(1u64 << 40));

        assert_eq!(
            validate_cpu_paging_caps(CpuPagingCaps {
                cr4: CR4_PAE | CR4_LA57,
                ..ok
            }),
            Err(PagingCapError::FiveLevelPagingUnsupported)
        );
        assert_eq!(
            validate_cpu_paging_caps(CpuPagingCaps {
                nx_supported: false,
                ..ok
            }),
            Err(PagingCapError::NxUnsupported)
        );
        assert_eq!(
            validate_cpu_paging_caps(CpuPagingCaps {
                phys_bits: 32,
                ..ok
            }),
            Err(PagingCapError::UnsupportedPhysWidth)
        );
        assert_eq!(
            validate_cpu_paging_caps(CpuPagingCaps {
                linear_bits: 39,
                ..ok
            }),
            Err(PagingCapError::UnsupportedLinearWidth)
        );
        assert_eq!(
            validate_cpu_paging_caps(CpuPagingCaps { cr0: 0, ..ok }),
            Err(PagingCapError::NotLongMode4Level)
        );
    }

    #[test]
    fn enforces_wx_elf_flags_and_rejects_invalid_mappings() {
        let max_phys = 1u64 << 40;
        assert_eq!(PagePerms::from_elf_flags(5), Ok(PagePerms::KERNEL_RX));
        assert_eq!(PagePerms::from_elf_flags(4), Ok(PagePerms::KERNEL_RO));
        assert_eq!(PagePerms::from_elf_flags(6), Ok(PagePerms::KERNEL_RW));
        assert_eq!(
            PagePerms::from_elf_flags(PF_W | PF_X),
            Err(MapError::WxViolation)
        );
        assert_eq!(
            PagePerms::new(false, true, MemoryType::DeviceUc),
            Err(MapError::ExecutableDeviceMemory)
        );

        let mut mem = MockTableMem::new(32);
        let mut root = PageTableRoot::new(0x10_0000, max_phys).unwrap();

        // Reject page 0, noncanonical, unaligned, out-of-width, W^X.
        assert_eq!(
            root.map_page(&mut mem, 0, 0x20_0000, PagePerms::KERNEL_RW),
            Err(MapError::NullPageForbidden)
        );
        assert_eq!(
            root.map_page(
                &mut mem,
                0x0000_8000_0000_0000,
                0x20_0000,
                PagePerms::KERNEL_RW
            ),
            Err(MapError::NonCanonical)
        );
        assert_eq!(
            root.map_page(&mut mem, 0x20_0001, 0x20_0000, PagePerms::KERNEL_RW),
            Err(MapError::UnalignedVirt)
        );
        assert_eq!(
            root.map_page(&mut mem, 0x20_0000, 0x20_0001, PagePerms::KERNEL_RW),
            Err(MapError::UnalignedPhys)
        );
        assert_eq!(
            root.map_page(&mut mem, 0x20_0000, max_phys, PagePerms::KERNEL_RW),
            Err(MapError::PhysOutOfBounds)
        );
        assert_eq!(
            root.map_page(
                &mut mem,
                0x20_0000,
                0x20_0000,
                PagePerms {
                    writable: true,
                    executable: true,
                    mem_type: MemoryType::NormalWb
                }
            ),
            Err(MapError::WxViolation)
        );

        // Map once, reject duplicate, verify translation, unmap, reject double-unmap.
        root.map_page(&mut mem, KERNEL_VMAP_BASE, 0x20_0000, PagePerms::KERNEL_RW)
            .unwrap();
        assert_eq!(
            root.map_page(&mut mem, KERNEL_VMAP_BASE, 0x21_0000, PagePerms::KERNEL_RW),
            Err(MapError::AlreadyMapped)
        );
        let t = root.translate(&mem, KERNEL_VMAP_BASE + 0x123).unwrap();
        assert_eq!(t.phys, 0x20_0123);
        assert!(t.writable);
        assert!(!t.executable);
        assert!(!t.user);

        let (unmapped_phys, inv) = root.unmap_page(&mut mem, KERNEL_VMAP_BASE, true).unwrap();
        assert_eq!(unmapped_phys, 0x20_0000);
        assert_eq!(inv.primary, KERNEL_VMAP_BASE);
        assert!(root.translate(&mem, KERNEL_VMAP_BASE).is_none());
        assert_eq!(
            root.unmap_page(&mut mem, KERNEL_VMAP_BASE, true),
            Err(MapError::NotMapped)
        );
    }

    #[test]
    fn enforces_wx_across_hhdm_aliases_on_map_protect_and_unmap() {
        let max_phys = 1u64 << 40;
        let mut mem = MockTableMem::new(32);
        let mut root = PageTableRoot::new(0x10_0000, max_phys).unwrap();

        let frame = 0x50_0000u64;
        let hhdm_va = phys_to_hhdm(frame, max_phys).unwrap();
        let alias_va = KERNEL_VMAP_BASE + 0x4000;

        // Managed RAM frame starts mapped RW + NX in HHDM.
        root.map_page(&mut mem, hhdm_va, frame, PagePerms::KERNEL_RW)
            .unwrap();
        assert!(root.translate(&mem, hhdm_va).unwrap().writable);

        // Mapping the same frame as RX in vmap MUST demote HHDM to RO + NX.
        let inv = root
            .map_page(&mut mem, alias_va, frame, PagePerms::KERNEL_RX)
            .unwrap();
        assert_eq!(inv.hhdm_alias, Some(hhdm_va));
        let hhdm_t = root.translate(&mem, hhdm_va).unwrap();
        assert!(!hhdm_t.writable, "HHDM alias must not remain writable");
        assert!(!hhdm_t.executable, "HHDM alias must remain non-executable");
        assert!(root.verify_no_writable_hhdm_alias(&mem, alias_va).unwrap());

        // Switching alias_va to RW + NX restores HHDM to RW + NX.
        let inv2 = root
            .protect_page(&mut mem, alias_va, PagePerms::KERNEL_RW)
            .unwrap();
        assert_eq!(inv2.hhdm_alias, Some(hhdm_va));
        assert!(root.translate(&mem, hhdm_va).unwrap().writable);

        // Switching alias_va to RO + NX demotes HHDM back to RO + NX.
        let inv3 = root
            .protect_page(&mut mem, alias_va, PagePerms::KERNEL_RO)
            .unwrap();
        assert_eq!(inv3.hhdm_alias, Some(hhdm_va));
        assert!(!root.translate(&mem, hhdm_va).unwrap().writable);
        assert!(root.verify_no_writable_hhdm_alias(&mem, alias_va).unwrap());

        // Unmapping alias_va with restore_hhdm_rw restores HHDM to RW + NX for zeroing/reuse.
        let (_, inv4) = root.unmap_page(&mut mem, alias_va, true).unwrap();
        assert_eq!(inv4.hhdm_alias, Some(hhdm_va));
        assert!(root.translate(&mem, hhdm_va).unwrap().writable);
    }

    #[test]
    fn decodes_page_fault_error_bits() {
        let non_present_read = PageFaultError::decode(0x00);
        assert!(!non_present_read.present && !non_present_read.write && !non_present_read.user);

        let guard_write = PageFaultError::decode(0x02);
        assert!(!guard_write.present && guard_write.write && !guard_write.instruction_fetch);

        let wp_fault = PageFaultError::decode(0x03);
        assert!(wp_fault.present && wp_fault.write && !wp_fault.user);

        let nx_fault = PageFaultError::decode(0x11);
        assert!(nx_fault.present && !nx_fault.write && nx_fault.instruction_fetch);
    }
}
