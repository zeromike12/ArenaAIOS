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

use crate::phys::{
    max_phys_addr_for_bits, FrameMapState, FrameState, MAX_PROTECTED_ALIASES,
    MAX_SHARED_RW_ALIASES, PAGE_SHIFT,
};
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

/// Start virtual address of permanent higher-half boot-data mappings
/// (`BootInfo`, memory map descriptors, segment records, ACPI RSDP, GOP
/// framebuffer; PML4 index 352).
pub const KERNEL_BOOT_DATA_BASE: u64 = 0xFFFF_B000_0000_0000;

/// Re-exported Boot ABI v2 higher-half kernel image base and initial boot
/// stack top (`PML4[511]`).
pub use arena_abi::handoff::{KERNEL_BOOT_STACK_VIRT_TOP, KERNEL_VIRT_BASE};

/// Translate a higher-half kernel virtual address inside
/// `[virt_base, virt_base + size)` back to its corresponding physical address
/// inside `[phys_base, phys_base + size)`.
///
/// Returns `None` if `size == 0`, if either range overflows `u64`, or if `va`
/// lies outside `[virt_base, virt_base + size)`.
pub const fn kernel_va_to_phys(va: u64, virt_base: u64, phys_base: u64, size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let Some(virt_end) = virt_base.checked_add(size) else {
        return None;
    };
    if phys_base.checked_add(size).is_none() {
        return None;
    }
    if va < virt_base || va >= virt_end {
        return None;
    }
    phys_base.checked_add(va - virt_base)
}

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

/// Validated page permissions enforcing strict W^X and Ring 0/Ring 3 separation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagePerms {
    /// True if writes are permitted (`PTE_WRITABLE`).
    pub writable: bool,
    /// True if instruction fetches are permitted (`PTE_NO_EXECUTE == 0`).
    pub executable: bool,
    /// True if Ring 3 user-mode access is permitted (`PTE_USER`).
    pub user: bool,
    /// Memory cache attribute.
    pub mem_type: MemoryType,
}

impl PagePerms {
    /// Supervisor read-only + executable (`.text`).
    pub const KERNEL_RX: Self = Self {
        writable: false,
        executable: true,
        user: false,
        mem_type: MemoryType::NormalWb,
    };

    /// Supervisor read-only + non-executable (`.rodata`, `BootInfo`, arena, ACPI).
    pub const KERNEL_RO: Self = Self {
        writable: false,
        executable: false,
        user: false,
        mem_type: MemoryType::NormalWb,
    };

    /// Supervisor read-write + non-executable (`.data`, `.bss`, stack, heap, metadata, PTs).
    pub const KERNEL_RW: Self = Self {
        writable: true,
        executable: false,
        user: false,
        mem_type: MemoryType::NormalWb,
    };

    /// Supervisor read-write + non-executable + strong uncacheable (framebuffer/MMIO).
    pub const DEVICE_RW: Self = Self {
        writable: true,
        executable: false,
        user: false,
        mem_type: MemoryType::DeviceUc,
    };

    /// User read-only + executable (Ring 3 `.text`).
    pub const USER_RX: Self = Self {
        writable: false,
        executable: true,
        user: true,
        mem_type: MemoryType::NormalWb,
    };

    /// User read-only + non-executable (Ring 3 `.rodata`).
    pub const USER_RO: Self = Self {
        writable: false,
        executable: false,
        user: true,
        mem_type: MemoryType::NormalWb,
    };

    /// User read-write + non-executable (Ring 3 `.data`, `.bss`, stack).
    pub const USER_RW: Self = Self {
        writable: true,
        executable: false,
        user: true,
        mem_type: MemoryType::NormalWb,
    };

    /// Construct supervisor permissions (`user = false`) while enforcing strict
    /// W^X (`!(writable && executable)`).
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
            user: false,
            mem_type,
        })
    }

    /// Construct Ring 3 user permissions (`user = true`) while enforcing strict
    /// W^X and rejecting uncacheable device/MMIO memory.
    pub const fn new_user(
        writable: bool,
        executable: bool,
        mem_type: MemoryType,
    ) -> Result<Self, MapError> {
        if writable && executable {
            return Err(MapError::WxViolation);
        }
        if matches!(mem_type, MemoryType::DeviceUc) {
            return Err(MapError::UserDeviceMemory);
        }
        Ok(Self {
            writable,
            executable,
            user: true,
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

    /// Derive strict W^X Ring 3 user permissions from ELF `PT_LOAD` flags.
    ///
    /// Rejects `PF_W | PF_X` (W^X violation).
    pub const fn from_user_elf_flags(flags: u32) -> Result<Self, MapError> {
        let w = (flags & PF_W) != 0;
        let x = (flags & PF_X) != 0;
        Self::new_user(w, x, MemoryType::NormalWb)
    }

    /// Encode this permission set into x86-64 leaf PTE flags (`PTE_PRESENT = 1`,
    /// `PTE_USER` set iff `self.user`).
    pub const fn to_pte_flags(self) -> Result<u64, MapError> {
        if self.writable && self.executable {
            return Err(MapError::WxViolation);
        }
        if self.user && matches!(self.mem_type, MemoryType::DeviceUc) {
            return Err(MapError::UserDeviceMemory);
        }
        if self.executable && matches!(self.mem_type, MemoryType::DeviceUc) {
            return Err(MapError::ExecutableDeviceMemory);
        }
        let mut f = PTE_PRESENT;
        if self.writable {
            f |= PTE_WRITABLE;
        }
        if self.user {
            f |= PTE_USER;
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
/// Intermediate entries are present, writable, executable-neutral (`NX = 0`),
/// and set `PTE_USER` iff `user_walk` is true (lower-half user tables only).
/// Higher-half kernel tables always pass `user_walk = false` (`PTE_USER = 0`).
pub const fn encode_table_pte(
    table_phys: u64,
    user_walk: bool,
    max_phys_addr: u64,
) -> Result<u64, MapError> {
    if !table_phys.is_multiple_of(PAGE_SIZE) {
        return Err(MapError::UnalignedPhys);
    }
    if table_phys == 0 || table_phys >= max_phys_addr || (table_phys & !PTE_ADDR_MASK) != 0 {
        return Err(MapError::PhysOutOfBounds);
    }
    let user_bit = if user_walk { PTE_USER } else { 0 };
    Ok(table_phys | PTE_PRESENT | PTE_WRITABLE | user_bit)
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
    /// Effective user accessibility (`U/S` across all 4 translation levels).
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
    /// Attempted to map uncacheable device/MMIO memory as user-accessible.
    UserDeviceMemory,
    /// Attempted to place a user-accessible mapping in the higher half or
    /// through supervisor-only intermediate tables.
    UserMappingInHigherHalf,
    /// Virtual page is already mapped (conflicting/duplicate mapping).
    AlreadyMapped,
    /// Target virtual page is not mapped.
    NotMapped,
    /// Encountered an unexpected huge-page entry where 4 KiB pages are expected.
    UnexpectedHugePage,
    /// Physical frame allocator ran out of frames while allocating a page table.
    OutOfMemory,
    /// Mapping or permission change would violate W^X or the single-writer
    /// alias invariant across HHDM or non-HHDM mappings of the same physical
    /// frame.
    AliasWxConflict,
    /// Direct HHDM mapping, protection, or unmap operation violated the
    /// filtered HHDM policy.
    HhdmPolicyViolation,
    /// Managed physical frame reached [`MAX_PROTECTED_ALIASES`] simultaneous
    /// protected (`RO`/`RX`) non-HHDM mappings.
    AliasLimitReached,
    /// Target physical frame is currently free (not allocated) and cannot be
    /// mapped through ordinary dynamic mapping interfaces.
    FrameNotAllocated,
    /// Target physical frame is reserved, metadata-owned, or unmanaged
    /// (firmware/kernel/MMIO) and cannot be mapped through ordinary dynamic
    /// mapping interfaces.
    UnownedFrame,
    /// Target physical frame is owned by active kernel paging infrastructure
    /// (PML4/PDPT/PD/PT) and cannot be mapped as ordinary thread/kernel memory.
    InfrastructureFrame,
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
            MapError::UserDeviceMemory => "user-device-memory",
            MapError::UserMappingInHigherHalf => "user-mapping-in-higher-half",
            MapError::AlreadyMapped => "already-mapped",
            MapError::NotMapped => "not-mapped",
            MapError::UnexpectedHugePage => "unexpected-huge-page",
            MapError::OutOfMemory => "out-of-memory",
            MapError::AliasWxConflict => "alias-wx-conflict",
            MapError::HhdmPolicyViolation => "hhdm-policy-violation",
            MapError::AliasLimitReached => "alias-limit-reached",
            MapError::FrameNotAllocated => "frame-not-allocated",
            MapError::UnownedFrame => "unowned-frame",
            MapError::InfrastructureFrame => "infrastructure-frame",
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

/// Reclamation accounting returned by [`PageTableRoot::destroy_lower_half`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestroyStats {
    /// Number of user leaf physical frames reclaimed back to the allocator.
    pub leaf_frames_freed: usize,
    /// Number of user paging-structure frames (PT/PD/PDPT/PML4) reclaimed.
    pub table_frames_freed: usize,
}

/// Abstract read/write/allocate interface to physical 4 KiB page-table frames
/// and per-frame dynamic mapping ownership state.
///
/// Implemented in host tests with an in-memory map (zero `unsafe`) and in the
/// kernel runtime with direct physical/HHDM accesses plus [`crate::phys::FrameTracker`].
pub trait PageTableMemory {
    /// Read entry `index` (`0..512`) from the 4 KiB table at `table_phys`.
    fn read_entry(&self, table_phys: u64, index: usize) -> u64;
    /// Write `value` to entry `index` (`0..512`) of the 4 KiB table at `table_phys`.
    fn write_entry(&mut self, table_phys: u64, index: usize, value: u64);
    /// Allocate a fresh, zero-filled 4 KiB physical frame for a new page table.
    fn alloc_zeroed_table(&mut self) -> Result<u64, MapError>;
    /// Inspect the physical allocator ownership state of `paddr`.
    fn frame_state(&self, paddr: u64) -> FrameState;
    /// Read the dynamic non-HHDM mapping ownership state for `paddr`, returning
    /// `None` for unmanaged bootstrap/firmware/device frames.
    fn frame_map_state(&self, paddr: u64) -> Option<FrameMapState>;
    /// Update the dynamic non-HHDM mapping ownership state for a managed frame.
    fn set_frame_map_state(&mut self, paddr: u64, state: FrameMapState);
    /// Release an unmapped managed 4 KiB leaf physical frame back to the
    /// allocator during address-space teardown.
    fn free_leaf_frame(&mut self, _paddr: u64) -> Result<(), MapError> {
        Err(MapError::UnownedFrame)
    }
    /// Release an unreferenced 4 KiB paging-structure frame
    /// (`FrameMapState::Infrastructure`) during address-space teardown.
    fn free_table_frame(&mut self, _table_phys: u64) -> Result<(), MapError> {
        Err(MapError::InfrastructureFrame)
    }
    /// Invalidate the local CPU TLB entry for `vaddr` (invoked during teardown
    /// whenever an HHDM alias is restored from `RO + NX` back to `RW + NX`).
    fn invalidate_tlb_page(&mut self, _vaddr: u64) {}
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

    /// Map one 4 KiB page `vaddr -> paddr` through the **ordinary runtime
    /// dynamic mapping interface** (e.g., per-thread kernel stacks, dynamic
    /// kernel mappings) with strict frame ownership, W^X, HHDM, and cross-alias
    /// enforcement.
    ///
    /// **Frame ownership prerequisite (P03):**
    /// * Rejects direct HHDM mappings (`HHDM_BASE..HHDM_LIMIT`) with
    ///   [`MapError::HhdmPolicyViolation`]; HHDM is populated exclusively during
    ///   bootstrap via [`Self::map_bootstrap_page`].
    /// * Rejects unallocated (`FrameState::Free`) frames with
    ///   [`MapError::FrameNotAllocated`].
    /// * Rejects reserved, allocator-metadata, inherited-PT, or unmanaged
    ///   firmware/kernel/MMIO frames (`FrameState::Reserved` or
    ///   `frame_map_state == None`) with [`MapError::UnownedFrame`].
    /// * Rejects active paging-structure frames (`FrameMapState::Infrastructure`)
    ///   with [`MapError::InfrastructureFrame`].
    /// * Enforces P02 W^X cross-alias rules (`Unmapped`, `ExclusiveRw`,
    ///   `Protected(1..=MAX_PROTECTED_ALIASES)`), HHDM demotion, and atomic
    ///   failure semantics.
    pub fn map_page<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        paddr: u64,
        perms: PagePerms,
    ) -> Result<TlbInvalidations, MapError> {
        self.map_page_inner(mem, vaddr, paddr, perms, false, false)
    }

    /// Map one 4 KiB page `vaddr -> paddr` backed by a shared capability `Vmo`
    /// (P06, ADR-0013).
    ///
    /// Permits multiple non-executable (`USER_RW` and/or `USER_RO`) mappings via
    /// [`FrameMapState::SharedRw`] as well as multiple executable (`USER_RX`)
    /// mappings via [`FrameMapState::Protected`], while strictly enforcing
    /// global W^X (never allowing writable and executable aliases on the same
    /// physical frame).
    pub fn map_shared_page<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        paddr: u64,
        perms: PagePerms,
    ) -> Result<TlbInvalidations, MapError> {
        self.map_page_inner(mem, vaddr, paddr, perms, false, true)
    }

    /// Map one 4 KiB page `vaddr -> paddr` through the **privileged bootstrap
    /// interface** used solely during pre-`CR3` kernel address-space
    /// construction (HHDM, kernel ELF `.text`/`.rodata`/`.data`/`.bss`, initial
    /// boot stack, `BootInfo`, loader arena, ACPI RSDP, GOP framebuffer).
    ///
    /// Keeps unmanaged firmware/loader/device and HHDM mappings separate from
    /// ordinary runtime dynamic mappings ([`Self::map_page`]) while still
    /// enforcing canonical bounds, alignment, `MAXPHYSADDR`, strict W^X,
    /// filtered HHDM policy, and atomic failure semantics.
    pub fn map_bootstrap_page<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        paddr: u64,
        perms: PagePerms,
    ) -> Result<TlbInvalidations, MapError> {
        self.map_page_inner(mem, vaddr, paddr, perms, true, false)
    }

    fn map_page_inner<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        paddr: u64,
        perms: PagePerms,
        allow_bootstrap: bool,
        allow_shared: bool,
    ) -> Result<TlbInvalidations, MapError> {
        validate_page_vaddr(vaddr)?;
        if perms.user && vaddr >= 0x0000_8000_0000_0000 {
            return Err(MapError::UserMappingInHigherHalf);
        }
        let leaf_pte = encode_leaf_pte(paddr, perms, self.max_phys_addr)?;

        let is_hhdm_vaddr = (HHDM_BASE..HHDM_LIMIT).contains(&vaddr);
        if is_hhdm_vaddr && !allow_bootstrap {
            return Err(MapError::HhdmPolicyViolation);
        }

        // Fail fast BEFORE allocating tables or mutating HHDM/map state.
        if self.read_leaf_pte(mem, vaddr)?.is_some() {
            return Err(MapError::AlreadyMapped);
        }

        if is_hhdm_vaddr {
            if phys_to_hhdm(paddr, self.max_phys_addr) != Some(vaddr)
                || perms.executable
                || perms.user
                || matches!(perms.mem_type, MemoryType::DeviceUc)
            {
                return Err(MapError::HhdmPolicyViolation);
            }
            let Some(state) = mem.frame_map_state(paddr) else {
                return Err(MapError::HhdmPolicyViolation);
            };
            if matches!(state, FrameMapState::Protected(_)) && perms.writable {
                return Err(MapError::AliasWxConflict);
            }

            let (i4, i3, i2, i1) = table_indices(vaddr);
            let pdpt = self.ensure_child_table(mem, self.pml4_phys, i4, false)?;
            let pd = self.ensure_child_table(mem, pdpt, i3, false)?;
            let pt = self.ensure_child_table(mem, pd, i2, false)?;
            if pte_is_present(mem.read_entry(pt, i1)) {
                return Err(MapError::AlreadyMapped);
            }
            mem.write_entry(pt, i1, leaf_pte);
            return Ok(TlbInvalidations {
                primary: vaddr,
                hhdm_alias: None,
            });
        }

        // Ordinary dynamic mappings MUST target exclusively owned, allocated,
        // non-infrastructure managed frames.
        if !allow_bootstrap {
            match mem.frame_state(paddr) {
                FrameState::Allocated => {}
                FrameState::Free => return Err(MapError::FrameNotAllocated),
                FrameState::Reserved => return Err(MapError::UnownedFrame),
            }
        }

        // Non-HHDM mapping: validate FrameMapState transition and inspect HHDM
        // read-only BEFORE allocating child tables or modifying any PTE.
        let wants_protected = perms.requires_hhdm_ro_demotion();
        let next_state: Option<FrameMapState>;
        let mut demote_hhdm: Option<(u64, u64)> = None;

        match mem.frame_map_state(paddr) {
            Some(FrameMapState::Infrastructure) => {
                return Err(MapError::InfrastructureFrame);
            }
            Some(cur_state) => {
                let (ns, needs_hhdm_ro) = if allow_shared {
                    if perms.executable {
                        // Executable shared VMO (`USER_RX`): requires Protected + HHDM RO.
                        match cur_state {
                            FrameMapState::Unmapped => (FrameMapState::Protected(1), true),
                            FrameMapState::Protected(n) => {
                                if n >= MAX_PROTECTED_ALIASES {
                                    return Err(MapError::AliasLimitReached);
                                }
                                (FrameMapState::Protected(n + 1), true)
                            }
                            FrameMapState::SharedRw(_)
                            | FrameMapState::ExclusiveRw
                            | FrameMapState::Infrastructure => {
                                return Err(MapError::AliasWxConflict);
                            }
                        }
                    } else if perms.writable {
                        // Writable shared VMO (`USER_RW`, NX=1): strictly SharedRw.
                        match cur_state {
                            FrameMapState::Unmapped => (FrameMapState::SharedRw(1), false),
                            FrameMapState::SharedRw(n) => {
                                if n >= MAX_SHARED_RW_ALIASES {
                                    return Err(MapError::AliasLimitReached);
                                }
                                (FrameMapState::SharedRw(n + 1), false)
                            }
                            FrameMapState::Protected(_)
                            | FrameMapState::ExclusiveRw
                            | FrameMapState::Infrastructure => {
                                return Err(MapError::AliasWxConflict);
                            }
                        }
                    } else {
                        // Read-only shared VMO (`USER_RO`, NX=1): compatible with both
                        // SharedRw (producer-RW / consumer-RO) and Protected (shared code).
                        match cur_state {
                            FrameMapState::Unmapped => (FrameMapState::SharedRw(1), false),
                            FrameMapState::SharedRw(n) => {
                                if n >= MAX_SHARED_RW_ALIASES {
                                    return Err(MapError::AliasLimitReached);
                                }
                                (FrameMapState::SharedRw(n + 1), false)
                            }
                            FrameMapState::Protected(n) => {
                                if n >= MAX_PROTECTED_ALIASES {
                                    return Err(MapError::AliasLimitReached);
                                }
                                (FrameMapState::Protected(n + 1), true)
                            }
                            FrameMapState::ExclusiveRw | FrameMapState::Infrastructure => {
                                return Err(MapError::AliasWxConflict);
                            }
                        }
                    }
                } else if wants_protected {
                    match cur_state {
                        FrameMapState::Unmapped => (FrameMapState::Protected(1), true),
                        FrameMapState::Protected(n) => {
                            if n >= MAX_PROTECTED_ALIASES {
                                return Err(MapError::AliasLimitReached);
                            }
                            (FrameMapState::Protected(n + 1), true)
                        }
                        FrameMapState::SharedRw(_)
                        | FrameMapState::ExclusiveRw
                        | FrameMapState::Infrastructure => {
                            return Err(MapError::AliasWxConflict);
                        }
                    }
                } else {
                    match cur_state {
                        FrameMapState::Unmapped => (FrameMapState::ExclusiveRw, false),
                        FrameMapState::SharedRw(_)
                        | FrameMapState::ExclusiveRw
                        | FrameMapState::Protected(_)
                        | FrameMapState::Infrastructure => {
                            return Err(MapError::AliasWxConflict);
                        }
                    }
                };
                next_state = Some(ns);

                if needs_hhdm_ro {
                    if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                        if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                            if pte_phys_addr(hhdm_cur) == paddr && pte_is_writable(hhdm_cur) {
                                let ro_pte = encode_leaf_pte(
                                    paddr,
                                    PagePerms::KERNEL_RO,
                                    self.max_phys_addr,
                                )?;
                                demote_hhdm = Some((hhdm_va, ro_pte));
                            }
                        }
                    }
                }
            }
            None => {
                if !allow_bootstrap {
                    return Err(MapError::UnownedFrame);
                }
                // Unmanaged bootstrap/firmware/device frame: fail closed if an
                // unexpected writable HHDM alias somehow exists for a protected page.
                if wants_protected {
                    if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                        if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                            if pte_phys_addr(hhdm_cur) == paddr && pte_is_writable(hhdm_cur) {
                                return Err(MapError::AliasWxConflict);
                            }
                        }
                    }
                }
                next_state = None;
            }
        }

        // Allocate intermediate page tables before mutating HHDM or map state so
        // `OutOfMemory` leaves zero existing mappings modified.
        let (i4, i3, i2, i1) = table_indices(vaddr);
        let user_walk = perms.user;
        let pdpt = self.ensure_child_table(mem, self.pml4_phys, i4, user_walk)?;
        let pd = self.ensure_child_table(mem, pdpt, i3, user_walk)?;
        let pt = self.ensure_child_table(mem, pd, i2, user_walk)?;

        if pte_is_present(mem.read_entry(pt, i1)) {
            return Err(MapError::AlreadyMapped);
        }

        // Commit in strict W^X order: demote HHDM to RO+NX first, then expose
        // the new non-HHDM leaf, then record the updated FrameMapState.
        let mut hhdm_alias = None;
        if let Some((hhdm_va, ro_pte)) = demote_hhdm {
            self.write_existing_leaf_pte(mem, hhdm_va, ro_pte)?;
            hhdm_alias = Some(hhdm_va);
        }
        mem.write_entry(pt, i1, leaf_pte);
        if let Some(ns) = next_state {
            mem.set_frame_map_state(paddr, ns);
        }

        Ok(TlbInvalidations {
            primary: vaddr,
            hhdm_alias,
        })
    }

    /// Map a contiguous page-aligned byte range `[vaddr, vaddr + len)` to
    /// `[paddr, paddr + len)` through the ordinary runtime dynamic interface.
    pub fn map_range<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        paddr: u64,
        len: u64,
        perms: PagePerms,
    ) -> Result<u64, MapError> {
        self.map_range_inner(mem, vaddr, paddr, len, perms, false)
    }

    /// Map a contiguous page-aligned byte range `[vaddr, vaddr + len)` to
    /// `[paddr, paddr + len)` through the privileged bootstrap interface.
    pub fn map_bootstrap_range<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        paddr: u64,
        len: u64,
        perms: PagePerms,
    ) -> Result<u64, MapError> {
        self.map_range_inner(mem, vaddr, paddr, len, perms, true)
    }

    fn map_range_inner<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        paddr: u64,
        len: u64,
        perms: PagePerms,
        allow_bootstrap: bool,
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
            self.map_page_inner(mem, vaddr + off, paddr + off, perms, allow_bootstrap, false)?;
        }
        Ok(pages)
    }

    /// Map a validated ELF `SegmentRecord` at its higher-half virtual address
    /// (`seg.virtual_start -> seg.physical_start`) with strict W^X derived from
    /// `seg.flags` (privileged bootstrap path).
    pub fn map_elf_segment<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        seg: &SegmentRecord,
    ) -> Result<u64, MapError> {
        if !seg.is_present() {
            return Ok(0);
        }
        let perms = PagePerms::from_elf_flags(seg.flags)?;
        self.map_bootstrap_range(
            mem,
            seg.virtual_start,
            seg.physical_start,
            seg.mem_size,
            perms,
        )
    }

    /// Return `true` iff every lower-half PML4 entry (`0..256`) is zero,
    /// proving that no legacy identity or user mappings exist in the root.
    pub fn lower_half_is_empty<M: PageTableMemory>(&self, mem: &M) -> bool {
        for idx in 0..256usize {
            if mem.read_entry(self.pml4_phys, idx) != 0 {
                return false;
            }
        }
        true
    }

    /// Unmap one mapped non-HHDM 4 KiB page at `vaddr`, returning its physical
    /// frame address and required TLB invalidations.
    ///
    /// Rejects direct unmap attempts targeting `HHDM_BASE..HHDM_LIMIT` with
    /// [`MapError::HhdmPolicyViolation`].
    ///
    /// For managed frames, decrements the dynamic mapping state and restores
    /// the HHDM alias back to `RW + NX` **only** when the final protected
    /// (`RO`/`RX`) mapping is removed (`Protected(1) -> Unmapped`). While any
    /// other protected mapping remains (`Protected(n)` with `n > 1`), the HHDM
    /// alias stays `RO + NX`.
    pub fn unmap_page<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
    ) -> Result<(u64, TlbInvalidations), MapError> {
        validate_page_vaddr(vaddr)?;
        if (HHDM_BASE..HHDM_LIMIT).contains(&vaddr) {
            return Err(MapError::HhdmPolicyViolation);
        }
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
        let was_exec = !pte_is_no_execute(e1);
        let was_protected = !pte_is_writable(e1) || was_exec;

        // Validate state transition BEFORE mutating the leaf PTE or HHDM.
        let (next_state, restore_hhdm) = match (mem.frame_map_state(paddr), was_protected, was_exec)
        {
            (Some(FrameMapState::ExclusiveRw), false, false) => {
                (Some(FrameMapState::Unmapped), false)
            }
            (Some(FrameMapState::SharedRw(1)), _, false) => (Some(FrameMapState::Unmapped), false),
            (Some(FrameMapState::SharedRw(n)), _, false) if n > 1 => {
                (Some(FrameMapState::SharedRw(n - 1)), false)
            }
            (Some(FrameMapState::Protected(1)), true, _) => (Some(FrameMapState::Unmapped), true),
            (Some(FrameMapState::Protected(n)), true, _) if n > 1 => {
                (Some(FrameMapState::Protected(n - 1)), false)
            }
            (None, _, _) => (None, false),
            _ => return Err(MapError::AliasWxConflict),
        };

        let mut restore_target = None;
        if restore_hhdm {
            if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                    if pte_phys_addr(hhdm_cur) == paddr && !pte_is_writable(hhdm_cur) {
                        let rw_pte =
                            encode_leaf_pte(paddr, PagePerms::KERNEL_RW, self.max_phys_addr)?;
                        restore_target = Some((hhdm_va, rw_pte));
                    }
                }
            }
        }

        // Commit: clear the non-HHDM leaf PTE first, then update map state,
        // then restore HHDM only when zero protected aliases remain.
        mem.write_entry(pt, i1, 0);
        if let Some(ns) = next_state {
            mem.set_frame_map_state(paddr, ns);
        }

        let mut hhdm_alias = None;
        if let Some((hhdm_va, rw_pte)) = restore_target {
            self.write_existing_leaf_pte(mem, hhdm_va, rw_pte)?;
            hhdm_alias = Some(hhdm_va);
        }

        Ok((
            paddr,
            TlbInvalidations {
                primary: vaddr,
                hhdm_alias,
            },
        ))
    }

    /// Update permissions on an existing mapped non-HHDM 4 KiB page while
    /// enforcing strict W^X and cross-alias ownership invariants.
    ///
    /// Rejects direct HHDM protection changes with
    /// [`MapError::HhdmPolicyViolation`] and rejects promoting a protected
    /// mapping to writable while any other protected alias references the same
    /// physical frame ([`MapError::AliasWxConflict`]).
    pub fn protect_page<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        vaddr: u64,
        new_perms: PagePerms,
    ) -> Result<TlbInvalidations, MapError> {
        enum HhdmAction {
            None,
            DemoteRo(u64, u64),
            RestoreRw(u64, u64),
        }

        validate_page_vaddr(vaddr)?;
        if new_perms.user && vaddr >= 0x0000_8000_0000_0000 {
            return Err(MapError::UserMappingInHigherHalf);
        }
        if (HHDM_BASE..HHDM_LIMIT).contains(&vaddr) {
            return Err(MapError::HhdmPolicyViolation);
        }
        let (e4, e3, e2, cur) = self
            .read_leaf_walk(mem, vaddr)?
            .ok_or(MapError::NotMapped)?;
        if new_perms.user && (!pte_is_user(e4) || !pte_is_user(e3) || !pte_is_user(e2)) {
            return Err(MapError::UserMappingInHigherHalf);
        }
        let paddr = pte_phys_addr(cur);
        let new_pte = encode_leaf_pte(paddr, new_perms, self.max_phys_addr)?;

        let old_protected = !pte_is_writable(cur) || !pte_is_no_execute(cur);
        let new_protected = new_perms.requires_hhdm_ro_demotion();

        let (next_state, hhdm_action) =
            match (mem.frame_map_state(paddr), old_protected, new_protected) {
                (Some(FrameMapState::ExclusiveRw), false, false) => {
                    (Some(FrameMapState::ExclusiveRw), HhdmAction::None)
                }
                (Some(FrameMapState::ExclusiveRw), false, true) => {
                    let mut action = HhdmAction::None;
                    if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                        if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                            if pte_phys_addr(hhdm_cur) == paddr && pte_is_writable(hhdm_cur) {
                                let ro_pte = encode_leaf_pte(
                                    paddr,
                                    PagePerms::KERNEL_RO,
                                    self.max_phys_addr,
                                )?;
                                action = HhdmAction::DemoteRo(hhdm_va, ro_pte);
                            }
                        }
                    }
                    (Some(FrameMapState::Protected(1)), action)
                }
                (Some(FrameMapState::Protected(n)), true, true) if n >= 1 => {
                    let mut action = HhdmAction::None;
                    if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                        if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                            if pte_phys_addr(hhdm_cur) == paddr && pte_is_writable(hhdm_cur) {
                                let ro_pte = encode_leaf_pte(
                                    paddr,
                                    PagePerms::KERNEL_RO,
                                    self.max_phys_addr,
                                )?;
                                action = HhdmAction::DemoteRo(hhdm_va, ro_pte);
                            }
                        }
                    }
                    (Some(FrameMapState::Protected(n)), action)
                }
                (Some(FrameMapState::Protected(1)), true, false) => {
                    let mut action = HhdmAction::None;
                    if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                        if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                            if pte_phys_addr(hhdm_cur) == paddr && !pte_is_writable(hhdm_cur) {
                                let rw_pte = encode_leaf_pte(
                                    paddr,
                                    PagePerms::KERNEL_RW,
                                    self.max_phys_addr,
                                )?;
                                action = HhdmAction::RestoreRw(hhdm_va, rw_pte);
                            }
                        }
                    }
                    (Some(FrameMapState::ExclusiveRw), action)
                }
                (Some(FrameMapState::Protected(n)), true, false) if n > 1 => {
                    return Err(MapError::AliasWxConflict);
                }
                (Some(_), _, _) => return Err(MapError::AliasWxConflict),
                (None, _, _) => {
                    if new_protected {
                        if let Some(hhdm_va) = phys_to_hhdm(paddr, self.max_phys_addr) {
                            if let Some(hhdm_cur) = self.read_leaf_pte(mem, hhdm_va)? {
                                if pte_phys_addr(hhdm_cur) == paddr && pte_is_writable(hhdm_cur) {
                                    return Err(MapError::AliasWxConflict);
                                }
                            }
                        }
                    }
                    (None, HhdmAction::None)
                }
            };

        // Commit in strict W^X order so writable HHDM and protected mappings
        // never overlap even transiently.
        let hhdm_alias = match hhdm_action {
            HhdmAction::None => {
                self.write_existing_leaf_pte(mem, vaddr, new_pte)?;
                None
            }
            HhdmAction::DemoteRo(hhdm_va, ro_pte) => {
                self.write_existing_leaf_pte(mem, hhdm_va, ro_pte)?;
                self.write_existing_leaf_pte(mem, vaddr, new_pte)?;
                Some(hhdm_va)
            }
            HhdmAction::RestoreRw(hhdm_va, rw_pte) => {
                self.write_existing_leaf_pte(mem, vaddr, new_pte)?;
                self.write_existing_leaf_pte(mem, hhdm_va, rw_pte)?;
                Some(hhdm_va)
            }
        };
        if let Some(ns) = next_state {
            mem.set_frame_map_state(paddr, ns);
        }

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
        let (e4, e3, e2, entry) = self.read_leaf_walk(mem, page_vaddr).ok()??;
        let effective_user =
            pte_is_user(e4) && pte_is_user(e3) && pte_is_user(e2) && pte_is_user(entry);
        Some(Translation {
            phys: pte_phys_addr(entry) | page_off,
            pte: entry,
            writable: pte_is_writable(entry),
            executable: !pte_is_no_execute(entry),
            user: effective_user,
            cache_disable: (entry & PTE_CACHE_DISABLE) != 0,
        })
    }

    /// Check that a non-HHDM virtual address `vaddr` has strict supervisor W^X
    /// AND has no writable alias in the HHDM (`HHDM_BASE + phys`) or
    /// inconsistent [`FrameMapState`] when `vaddr` is read-only or executable.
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
            if let Some(state) = mem.frame_map_state(page_phys) {
                if !matches!(state, FrameMapState::Protected(n) if n >= 1) {
                    return Ok(false);
                }
            }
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

    /// Pre-allocate supervisor-only (`PTE_USER = 0`) PDPT frames for the
    /// specified higher-half PML4 slots (`256..512`) so cloned user PML4s
    /// automatically share all dynamic kernel heap/vmap/stack subtrees without
    /// runtime PML4 synchronization.
    pub fn ensure_higher_half_pml4_slots<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        indices: &[usize],
    ) -> Result<(), MapError> {
        for &idx in indices {
            if !(256..PT_ENTRIES).contains(&idx) {
                return Err(MapError::RangeOverflow);
            }
            let existing = mem.read_entry(self.pml4_phys, idx);
            if pte_is_present(existing) && pte_is_user(existing) {
                return Err(MapError::UserMappingInHigherHalf);
            }
        }
        for &idx in indices {
            let _ = self.ensure_child_table(mem, self.pml4_phys, idx, false)?;
        }
        Ok(())
    }

    /// Clone all higher-half PML4 entries (`256..512`) from `kernel_root` into
    /// `self` while asserting every present entry is supervisor-only
    /// (`PTE_USER = 0`) and leaving lower-half entries (`0..256`) zero.
    pub fn clone_higher_half_from<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        kernel_root: &PageTableRoot,
    ) -> Result<(), MapError> {
        if self.pml4_phys == kernel_root.pml4_phys {
            return Err(MapError::AlreadyMapped);
        }
        if !self.lower_half_is_empty(mem) {
            return Err(MapError::AlreadyMapped);
        }
        for idx in 256..PT_ENTRIES {
            let entry = mem.read_entry(kernel_root.pml4_phys, idx);
            if pte_is_present(entry) && pte_is_user(entry) {
                return Err(MapError::UserMappingInHigherHalf);
            }
        }
        for idx in 256..PT_ENTRIES {
            let entry = mem.read_entry(kernel_root.pml4_phys, idx);
            mem.write_entry(self.pml4_phys, idx, entry);
        }
        Ok(())
    }

    /// Tear down a user address space completely with zero frame leaks while
    /// leaving shared higher-half kernel page tables untouched:
    /// 1. Walks `PML4[0..256]`, unmaps every leaf page (restoring any demoted
    ///    HHDM alias and invoking [`PageTableMemory::invalidate_tlb_page`]),
    ///    and frees each leaf frame once its [`FrameMapState`] returns to
    ///    `Unmapped`.
    /// 2. Frees every user PT, PD, and PDPT frame via
    ///    [`PageTableMemory::free_table_frame`].
    /// 3. Zeroes `PML4[256..512]` (detaching shared kernel slots without
    ///    freeing them) and frees `self.pml4_phys` via `free_table_frame`.
    pub fn destroy_lower_half<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
    ) -> Result<DestroyStats, MapError> {
        let mut stats = DestroyStats::default();

        for i4 in 0..256usize {
            let e4 = mem.read_entry(self.pml4_phys, i4);
            if !pte_is_present(e4) {
                continue;
            }
            let pdpt = pte_phys_addr(e4);

            for i3 in 0..PT_ENTRIES {
                let e3 = mem.read_entry(pdpt, i3);
                if !pte_is_present(e3) {
                    continue;
                }
                if pte_is_huge(e3) {
                    return Err(MapError::UnexpectedHugePage);
                }
                let pd = pte_phys_addr(e3);

                for i2 in 0..PT_ENTRIES {
                    let e2 = mem.read_entry(pd, i2);
                    if !pte_is_present(e2) {
                        continue;
                    }
                    if pte_is_huge(e2) {
                        return Err(MapError::UnexpectedHugePage);
                    }
                    let pt = pte_phys_addr(e2);

                    for i1 in 0..PT_ENTRIES {
                        let e1 = mem.read_entry(pt, i1);
                        if !pte_is_present(e1) {
                            continue;
                        }
                        let vaddr = ((i4 as u64) << 39)
                            | ((i3 as u64) << 30)
                            | ((i2 as u64) << 21)
                            | ((i1 as u64) << 12);
                        let (paddr, inv) = self.unmap_page(mem, vaddr)?;
                        if let Some(hhdm_va) = inv.hhdm_alias {
                            mem.invalidate_tlb_page(hhdm_va);
                        }
                        if mem.frame_map_state(paddr) == Some(FrameMapState::Unmapped) {
                            mem.free_leaf_frame(paddr)?;
                            stats.leaf_frames_freed += 1;
                        }
                    }

                    mem.write_entry(pd, i2, 0);
                    mem.free_table_frame(pt)?;
                    stats.table_frames_freed += 1;
                    self.tables_allocated = self.tables_allocated.saturating_sub(1);
                }

                mem.write_entry(pdpt, i3, 0);
                mem.free_table_frame(pd)?;
                stats.table_frames_freed += 1;
                self.tables_allocated = self.tables_allocated.saturating_sub(1);
            }

            mem.write_entry(self.pml4_phys, i4, 0);
            mem.free_table_frame(pdpt)?;
            stats.table_frames_freed += 1;
            self.tables_allocated = self.tables_allocated.saturating_sub(1);
        }

        // Detach shared kernel higher-half entries without freeing their PDPTs.
        for idx in 256..PT_ENTRIES {
            mem.write_entry(self.pml4_phys, idx, 0);
        }

        mem.free_table_frame(self.pml4_phys)?;
        stats.table_frames_freed += 1;
        self.tables_allocated = self.tables_allocated.saturating_sub(1);

        Ok(stats)
    }

    fn ensure_child_table<M: PageTableMemory>(
        &mut self,
        mem: &mut M,
        parent_phys: u64,
        index: usize,
        user_walk: bool,
    ) -> Result<u64, MapError> {
        let entry = mem.read_entry(parent_phys, index);
        if pte_is_present(entry) {
            if pte_is_huge(entry) {
                return Err(MapError::UnexpectedHugePage);
            }
            if user_walk && !pte_is_user(entry) {
                return Err(MapError::UserMappingInHigherHalf);
            }
            return Ok(pte_phys_addr(entry));
        }
        let child_phys = mem.alloc_zeroed_table()?;
        let encoded = encode_table_pte(child_phys, user_walk, self.max_phys_addr)?;
        if let Some(FrameMapState::Unmapped) = mem.frame_map_state(child_phys) {
            mem.set_frame_map_state(child_phys, FrameMapState::Infrastructure);
        }
        mem.write_entry(parent_phys, index, encoded);
        self.tables_allocated += 1;
        Ok(child_phys)
    }

    fn read_leaf_walk<M: PageTableMemory>(
        &self,
        mem: &M,
        page_vaddr: u64,
    ) -> Result<Option<(u64, u64, u64, u64)>, MapError> {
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
        Ok(Some((e4, e3, e2, e1)))
    }

    fn read_leaf_pte<M: PageTableMemory>(
        &self,
        mem: &M,
        page_vaddr: u64,
    ) -> Result<Option<u64>, MapError> {
        Ok(self
            .read_leaf_walk(mem, page_vaddr)?
            .map(|(_, _, _, e1)| e1))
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
    use crate::phys::{FrameError, FrameTracker};
    use arena_abi::handoff::MemoryDescriptor;
    use arena_abi::validate::MEMORY_TYPE_CONVENTIONAL;
    use std::collections::{BTreeMap, BTreeSet};

    struct MockTableMem {
        next_phys: u64,
        limit_tables: usize,
        tables: BTreeMap<u64, [u64; PT_ENTRIES]>,
        map_states: BTreeMap<u64, FrameMapState>,
        unmanaged: BTreeSet<u64>,
        free_frames: BTreeSet<u64>,
        reserved_frames: BTreeSet<u64>,
    }

    impl MockTableMem {
        fn new(limit_tables: usize) -> Self {
            let mut m = Self {
                next_phys: 0x10_0000,
                limit_tables,
                tables: BTreeMap::new(),
                map_states: BTreeMap::new(),
                unmanaged: BTreeSet::new(),
                free_frames: BTreeSet::new(),
                reserved_frames: BTreeSet::new(),
            };
            m.tables.insert(0x10_0000, [0u64; PT_ENTRIES]);
            m.map_states
                .insert(0x10_0000, FrameMapState::Infrastructure);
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
            self.map_states.insert(p, FrameMapState::Infrastructure);
            Ok(p)
        }

        fn frame_state(&self, paddr: u64) -> FrameState {
            if self.unmanaged.contains(&paddr) || self.reserved_frames.contains(&paddr) {
                FrameState::Reserved
            } else if self.free_frames.contains(&paddr) {
                FrameState::Free
            } else {
                FrameState::Allocated
            }
        }

        fn frame_map_state(&self, paddr: u64) -> Option<FrameMapState> {
            if self.unmanaged.contains(&paddr) {
                return None;
            }
            Some(
                self.map_states
                    .get(&paddr)
                    .copied()
                    .unwrap_or(FrameMapState::Unmapped),
            )
        }

        fn set_frame_map_state(&mut self, paddr: u64, state: FrameMapState) {
            assert!(
                !self.unmanaged.contains(&paddr),
                "cannot update map state of unmanaged frame"
            );
            self.map_states.insert(paddr, state);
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
                    user: false,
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

        let (unmapped_phys, inv) = root.unmap_page(&mut mem, KERNEL_VMAP_BASE).unwrap();
        assert_eq!(unmapped_phys, 0x20_0000);
        assert_eq!(inv.primary, KERNEL_VMAP_BASE);
        assert!(root.translate(&mem, KERNEL_VMAP_BASE).is_none());
        assert_eq!(
            root.unmap_page(&mut mem, KERNEL_VMAP_BASE),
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

        // Managed RAM frame starts mapped RW + NX in HHDM during bootstrap.
        root.map_bootstrap_page(&mut mem, hhdm_va, frame, PagePerms::KERNEL_RW)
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

        // Unmapping the sole protected alias restores HHDM to RW + NX for zeroing/reuse.
        let (_, inv4) = root.unmap_page(&mut mem, alias_va).unwrap();
        assert_eq!(inv4.hhdm_alias, Some(hhdm_va));
        assert!(root.translate(&mem, hhdm_va).unwrap().writable);
    }

    #[test]
    fn rejects_conflicting_non_hhdm_aliases_and_tracks_multiple_protected_mappings() {
        let max_phys = 1u64 << 40;
        let mut mem = MockTableMem::new(64);
        let mut root = PageTableRoot::new(0x10_0000, max_phys).unwrap();

        let frame_a = 0x60_0000u64;
        let frame_b = 0x61_0000u64;
        let hhdm_a = phys_to_hhdm(frame_a, max_phys).unwrap();
        let hhdm_b = phys_to_hhdm(frame_b, max_phys).unwrap();
        root.map_bootstrap_page(&mut mem, hhdm_a, frame_a, PagePerms::KERNEL_RW)
            .unwrap();
        root.map_bootstrap_page(&mut mem, hhdm_b, frame_b, PagePerms::KERNEL_RW)
            .unwrap();

        // 1. RX mapping followed by a conflicting RW alias -> rejected.
        let va_rx = KERNEL_VMAP_BASE + 0x1000;
        let va_rw_conflict = KERNEL_VMAP_BASE + 0x2000;
        let inv = root
            .map_page(&mut mem, va_rx, frame_a, PagePerms::KERNEL_RX)
            .unwrap();
        assert_eq!(inv.hhdm_alias, Some(hhdm_a));
        assert_eq!(
            root.map_page(&mut mem, va_rw_conflict, frame_a, PagePerms::KERNEL_RW),
            Err(MapError::AliasWxConflict)
        );
        assert!(root.translate(&mem, va_rw_conflict).is_none());
        assert!(!root.translate(&mem, hhdm_a).unwrap().writable);
        assert_eq!(
            mem.frame_map_state(frame_a),
            Some(FrameMapState::Protected(1))
        );

        // 2. Multiple protected mappings (RX + RO) allowed; HHDM stays RO+NX;
        //    promoting either to RW while the other exists is rejected.
        let va_ro = KERNEL_VMAP_BASE + 0x3000;
        let inv2 = root
            .map_page(&mut mem, va_ro, frame_a, PagePerms::KERNEL_RO)
            .unwrap();
        assert_eq!(inv2.hhdm_alias, None);
        assert_eq!(
            mem.frame_map_state(frame_a),
            Some(FrameMapState::Protected(2))
        );
        assert_eq!(
            root.protect_page(&mut mem, va_rx, PagePerms::KERNEL_RW),
            Err(MapError::AliasWxConflict)
        );
        assert_eq!(
            root.protect_page(&mut mem, va_ro, PagePerms::KERNEL_RW),
            Err(MapError::AliasWxConflict)
        );
        assert!(!root.translate(&mem, hhdm_a).unwrap().writable);

        // 3. Unmapping one protected mapping MUST NOT restore a writable HHDM alias
        //    while the second protected mapping remains!
        let (p1, inv_u1) = root.unmap_page(&mut mem, va_rx).unwrap();
        assert_eq!(p1, frame_a);
        assert_eq!(inv_u1.hhdm_alias, None);
        assert!(!root.translate(&mem, hhdm_a).unwrap().writable);
        assert_eq!(
            mem.frame_map_state(frame_a),
            Some(FrameMapState::Protected(1))
        );
        assert!(root.verify_no_writable_hhdm_alias(&mem, va_ro).unwrap());

        // 4. Unmapping the final protected mapping restores HHDM to RW+NX.
        let (p2, inv_u2) = root.unmap_page(&mut mem, va_ro).unwrap();
        assert_eq!(p2, frame_a);
        assert_eq!(inv_u2.hhdm_alias, Some(hhdm_a));
        assert!(root.translate(&mem, hhdm_a).unwrap().writable);
        assert_eq!(mem.frame_map_state(frame_a), Some(FrameMapState::Unmapped));

        // 5. RW mapping followed by conflicting RX, RO, or second RW alias -> rejected.
        let va_rw = KERNEL_VMAP_BASE + 0x4000;
        let va_rx_conflict = KERNEL_VMAP_BASE + 0x5000;
        root.map_page(&mut mem, va_rw, frame_b, PagePerms::KERNEL_RW)
            .unwrap();
        assert_eq!(
            mem.frame_map_state(frame_b),
            Some(FrameMapState::ExclusiveRw)
        );
        assert_eq!(
            root.map_page(&mut mem, va_rx_conflict, frame_b, PagePerms::KERNEL_RX),
            Err(MapError::AliasWxConflict)
        );
        assert_eq!(
            root.map_page(&mut mem, va_rx_conflict, frame_b, PagePerms::KERNEL_RO),
            Err(MapError::AliasWxConflict)
        );
        assert_eq!(
            root.map_page(&mut mem, va_rx_conflict, frame_b, PagePerms::KERNEL_RW),
            Err(MapError::AliasWxConflict)
        );
        assert!(root.translate(&mem, va_rx_conflict).is_none());
        assert!(root.translate(&mem, hhdm_b).unwrap().writable);
        root.unmap_page(&mut mem, va_rw).unwrap();
        assert_eq!(mem.frame_map_state(frame_b), Some(FrameMapState::Unmapped));

        // 6. Protected alias count saturates cleanly at MAX_PROTECTED_ALIASES.
        let cap_base = KERNEL_VMAP_BASE + 0x10_0000;
        for i in 0..(MAX_PROTECTED_ALIASES as u64) {
            root.map_page(
                &mut mem,
                cap_base + i * PAGE_SIZE,
                frame_b,
                PagePerms::KERNEL_RO,
            )
            .unwrap();
        }
        assert_eq!(
            mem.frame_map_state(frame_b),
            Some(FrameMapState::Protected(MAX_PROTECTED_ALIASES))
        );
        let overflow_va = cap_base + (MAX_PROTECTED_ALIASES as u64) * PAGE_SIZE;
        assert_eq!(
            root.map_page(&mut mem, overflow_va, frame_b, PagePerms::KERNEL_RO),
            Err(MapError::AliasLimitReached)
        );
        assert!(root.translate(&mem, overflow_va).is_none());
        for i in 0..(MAX_PROTECTED_ALIASES as u64) {
            root.unmap_page(&mut mem, cap_base + i * PAGE_SIZE).unwrap();
        }
        assert_eq!(mem.frame_map_state(frame_b), Some(FrameMapState::Unmapped));
        assert!(root.translate(&mem, hhdm_b).unwrap().writable);
    }

    #[test]
    fn direct_hhdm_operations_cannot_bypass_wx_policy() {
        let max_phys = 1u64 << 40;
        let mut mem = MockTableMem::new(64);
        let mut root = PageTableRoot::new(0x10_0000, max_phys).unwrap();

        let managed = 0x70_0000u64;
        let unmanaged = 0x71_0000u64;
        mem.unmanaged.insert(unmanaged);
        let hhdm_managed = phys_to_hhdm(managed, max_phys).unwrap();
        let hhdm_unmanaged = phys_to_hhdm(unmanaged, max_phys).unwrap();

        // Ordinary dynamic map_page unconditionally rejects HHDM vaddrs.
        assert_eq!(
            root.map_page(&mut mem, hhdm_managed, managed, PagePerms::KERNEL_RW),
            Err(MapError::HhdmPolicyViolation)
        );

        // Bootstrap HHDM map of unmanaged frame, mismatched VA, executable, or DeviceUc rejected.
        assert_eq!(
            root.map_bootstrap_page(&mut mem, hhdm_unmanaged, unmanaged, PagePerms::KERNEL_RW),
            Err(MapError::HhdmPolicyViolation)
        );
        assert_eq!(
            root.map_bootstrap_page(
                &mut mem,
                hhdm_managed + PAGE_SIZE,
                managed,
                PagePerms::KERNEL_RW
            ),
            Err(MapError::HhdmPolicyViolation)
        );
        assert_eq!(
            root.map_bootstrap_page(&mut mem, hhdm_managed, managed, PagePerms::KERNEL_RX),
            Err(MapError::HhdmPolicyViolation)
        );
        assert_eq!(
            root.map_bootstrap_page(&mut mem, hhdm_managed, managed, PagePerms::DEVICE_RW),
            Err(MapError::HhdmPolicyViolation)
        );

        // If a managed frame already has a protected mapping, writable bootstrap HHDM map is rejected.
        let prot_va = KERNEL_VMAP_BASE + 0x6000;
        root.map_page(&mut mem, prot_va, managed, PagePerms::KERNEL_RX)
            .unwrap();
        assert_eq!(
            root.map_bootstrap_page(&mut mem, hhdm_managed, managed, PagePerms::KERNEL_RW),
            Err(MapError::AliasWxConflict)
        );
        // RO bootstrap HHDM map is permitted while protected, then direct protect/unmap on HHDM is blocked.
        root.map_bootstrap_page(&mut mem, hhdm_managed, managed, PagePerms::KERNEL_RO)
            .unwrap();
        assert_eq!(
            root.protect_page(&mut mem, hhdm_managed, PagePerms::KERNEL_RW),
            Err(MapError::HhdmPolicyViolation)
        );
        assert_eq!(
            root.unmap_page(&mut mem, hhdm_managed),
            Err(MapError::HhdmPolicyViolation)
        );
        assert!(!root.translate(&mem, hhdm_managed).unwrap().writable);
    }

    #[test]
    fn failed_map_operations_do_not_mutate_existing_hhdm_or_state() {
        let max_phys = 1u64 << 40;
        // 1 (PML4) + 3 (HHDM PDPT/PD/PT) + 3 (VMAP PDPT/PD/PT) = 7 tables.
        // We set limit to 8 so HHDM + VMAP_BASE succeed, then mapping a new PML4
        // branch hits OutOfMemory after only 1 table remains!
        let mut mem = MockTableMem::new(8);
        let mut root = PageTableRoot::new(0x10_0000, max_phys).unwrap();

        let frame_existing = 0x80_0000u64;
        let frame_target = 0x81_0000u64;
        let hhdm_target = phys_to_hhdm(frame_target, max_phys).unwrap();
        root.map_bootstrap_page(&mut mem, hhdm_target, frame_target, PagePerms::KERNEL_RW)
            .unwrap();

        // Occupy KERNEL_VMAP_BASE with frame_existing.
        root.map_page(
            &mut mem,
            KERNEL_VMAP_BASE,
            frame_existing,
            PagePerms::KERNEL_RW,
        )
        .unwrap();

        // 1. Failed RX map onto AlreadyMapped VA MUST NOT demote frame_target's HHDM PTE!
        assert_eq!(
            root.map_page(
                &mut mem,
                KERNEL_VMAP_BASE,
                frame_target,
                PagePerms::KERNEL_RX
            ),
            Err(MapError::AlreadyMapped)
        );
        assert!(
            root.translate(&mem, hhdm_target).unwrap().writable,
            "AlreadyMapped failure must not silently demote HHDM alias"
        );
        assert_eq!(
            mem.frame_map_state(frame_target),
            Some(FrameMapState::Unmapped)
        );

        // 2. Failed RX map hitting OutOfMemory while allocating child tables MUST NOT
        //    demote frame_target's HHDM PTE or alter FrameMapState!
        let oom_va = 0xFFFF_B000_0000_0000u64; // distinct PML4 slot requiring 3 new tables (only 1 free)
        assert_eq!(
            root.map_page(&mut mem, oom_va, frame_target, PagePerms::KERNEL_RX),
            Err(MapError::OutOfMemory)
        );
        assert!(
            root.translate(&mem, hhdm_target).unwrap().writable,
            "OutOfMemory failure must not silently demote HHDM alias"
        );
        assert_eq!(
            mem.frame_map_state(frame_target),
            Some(FrameMapState::Unmapped)
        );
    }

    #[test]
    fn dynamic_map_rejects_unallocated_reserved_unmanaged_and_infrastructure_frames() {
        struct TrackerBackedMem {
            tracker: FrameTracker,
            bitmap: Vec<u64>,
            tables: BTreeMap<u64, [u64; PT_ENTRIES]>,
        }

        impl PageTableMemory for TrackerBackedMem {
            fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
                self.tables[&table_phys][index]
            }

            fn write_entry(&mut self, table_phys: u64, index: usize, value: u64) {
                self.tables.get_mut(&table_phys).unwrap()[index] = value;
            }

            fn alloc_zeroed_table(&mut self) -> Result<u64, MapError> {
                let p = self
                    .tracker
                    .alloc_frame(&mut self.bitmap)
                    .map_err(|_| MapError::OutOfMemory)?;
                self.tracker
                    .mark_infrastructure_frame(&mut self.bitmap, p)
                    .map_err(|_| MapError::InfrastructureFrame)?;
                self.tables.insert(p, [0u64; PT_ENTRIES]);
                Ok(p)
            }

            fn frame_state(&self, paddr: u64) -> FrameState {
                self.tracker.frame_state(&self.bitmap, paddr)
            }

            fn frame_map_state(&self, paddr: u64) -> Option<FrameMapState> {
                self.tracker.frame_map_state(&self.bitmap, paddr)
            }

            fn set_frame_map_state(&mut self, paddr: u64, state: FrameMapState) {
                self.tracker
                    .set_frame_map_state(&mut self.bitmap, paddr, state)
                    .unwrap();
            }
        }

        let map = [MemoryDescriptor {
            type_id: MEMORY_TYPE_CONVENTIONAL,
            physical_start: 0x10_0000,
            virtual_start: 0x10_0000,
            number_of_pages: 64,
            attribute: 0,
        }];
        let mut tracker = FrameTracker::from_memory_map(&map, &[], 40).unwrap();
        let mut bitmap = vec![0u64; tracker.required_bitmap_words()];
        let pml4 = tracker.alloc_frame(&mut bitmap).unwrap();
        tracker
            .mark_infrastructure_frame(&mut bitmap, pml4)
            .unwrap();
        let meta_frame = 0x10_2000u64;
        tracker.reserve_frame(&mut bitmap, meta_frame).unwrap();
        let owned_frame = tracker.alloc_frame(&mut bitmap).unwrap();
        let free_frame = tracker.alloc_frame(&mut bitmap).unwrap();
        tracker.free_frame(&mut bitmap, free_frame).unwrap();
        let unmanaged_frame = 0x80_0000u64; // outside usable regions (e.g. kernel/firmware)

        let mut tables = BTreeMap::new();
        tables.insert(pml4, [0u64; PT_ENTRIES]);
        let mut mem = TrackerBackedMem {
            tracker,
            bitmap,
            tables,
        };
        let mut root = PageTableRoot::new(pml4, 1u64 << 40).unwrap();

        let va = KERNEL_VMAP_BASE + 0x1000;
        // 1. Free (unallocated) frame rejected.
        assert_eq!(
            root.map_page(&mut mem, va, free_frame, PagePerms::KERNEL_RW),
            Err(MapError::FrameNotAllocated)
        );
        // 2. Reserved (allocator metadata / inherited PT) frame rejected.
        assert_eq!(
            root.map_page(&mut mem, va, meta_frame, PagePerms::KERNEL_RW),
            Err(MapError::UnownedFrame)
        );
        // 3. Unmanaged (kernel/firmware/MMIO) frame rejected through dynamic map_page,
        //    while privileged bootstrap map_bootstrap_page accepts it for identity mappings.
        assert_eq!(
            root.map_page(&mut mem, va, unmanaged_frame, PagePerms::KERNEL_RO),
            Err(MapError::UnownedFrame)
        );
        root.map_bootstrap_page(
            &mut mem,
            unmanaged_frame,
            unmanaged_frame,
            PagePerms::KERNEL_RO,
        )
        .unwrap();
        // 4. Active root PML4 frame (Infrastructure) rejected.
        assert_eq!(
            root.map_page(&mut mem, va, pml4, PagePerms::KERNEL_RW),
            Err(MapError::InfrastructureFrame)
        );
        // 5. Valid allocated frame succeeds, AND any child page-table frame allocated
        //    to map it is also tagged Infrastructure and rejected as ordinary thread memory.
        root.map_page(&mut mem, va, owned_frame, PagePerms::KERNEL_RW)
            .unwrap();
        let child_pt_frames: Vec<u64> = mem.tables.keys().copied().filter(|&p| p != pml4).collect();
        assert!(!child_pt_frames.is_empty());
        for pt_phys in child_pt_frames {
            assert_eq!(
                root.map_page(&mut mem, va + PAGE_SIZE, pt_phys, PagePerms::KERNEL_RW),
                Err(MapError::InfrastructureFrame)
            );
            assert_eq!(
                mem.tracker.free_frame(&mut mem.bitmap, pt_phys),
                Err(FrameError::FrameStillMapped)
            );
        }
    }

    #[test]
    fn frame_release_blocked_while_live_dynamic_mapping_references_frame() {
        struct TrackerBackedMem {
            tracker: FrameTracker,
            bitmap: Vec<u64>,
            tables: BTreeMap<u64, [u64; PT_ENTRIES]>,
        }

        impl PageTableMemory for TrackerBackedMem {
            fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
                self.tables[&table_phys][index]
            }

            fn write_entry(&mut self, table_phys: u64, index: usize, value: u64) {
                self.tables.get_mut(&table_phys).unwrap()[index] = value;
            }

            fn alloc_zeroed_table(&mut self) -> Result<u64, MapError> {
                let p = self
                    .tracker
                    .alloc_frame(&mut self.bitmap)
                    .map_err(|_| MapError::OutOfMemory)?;
                self.tracker
                    .mark_infrastructure_frame(&mut self.bitmap, p)
                    .map_err(|_| MapError::InfrastructureFrame)?;
                self.tables.insert(p, [0u64; PT_ENTRIES]);
                Ok(p)
            }

            fn frame_state(&self, paddr: u64) -> FrameState {
                self.tracker.frame_state(&self.bitmap, paddr)
            }

            fn frame_map_state(&self, paddr: u64) -> Option<FrameMapState> {
                self.tracker.frame_map_state(&self.bitmap, paddr)
            }

            fn set_frame_map_state(&mut self, paddr: u64, state: FrameMapState) {
                self.tracker
                    .set_frame_map_state(&mut self.bitmap, paddr, state)
                    .unwrap();
            }
        }

        let map = [MemoryDescriptor {
            type_id: MEMORY_TYPE_CONVENTIONAL,
            physical_start: 0x10_0000,
            virtual_start: 0x10_0000,
            number_of_pages: 64,
            attribute: 0,
        }];
        let mut tracker = FrameTracker::from_memory_map(&map, &[], 40).unwrap();
        let mut bitmap = vec![0u64; tracker.required_bitmap_words()];
        let pml4 = tracker.alloc_frame(&mut bitmap).unwrap();
        tracker
            .mark_infrastructure_frame(&mut bitmap, pml4)
            .unwrap();
        let frame = tracker.alloc_frame(&mut bitmap).unwrap();
        let mut tables = BTreeMap::new();
        tables.insert(pml4, [0u64; PT_ENTRIES]);

        let mut mem = TrackerBackedMem {
            tracker,
            bitmap,
            tables,
        };
        let mut root = PageTableRoot::new(pml4, 1u64 << 40).unwrap();
        let hhdm_va = phys_to_hhdm(frame, 1u64 << 40).unwrap();
        root.map_bootstrap_page(&mut mem, hhdm_va, frame, PagePerms::KERNEL_RW)
            .unwrap();

        let va1 = KERNEL_VMAP_BASE + 0x1000;
        let va2 = KERNEL_VMAP_BASE + 0x2000;
        root.map_page(&mut mem, va1, frame, PagePerms::KERNEL_RX)
            .unwrap();
        root.map_page(&mut mem, va2, frame, PagePerms::KERNEL_RO)
            .unwrap();

        // Release blocked while 2 mappings exist.
        assert_eq!(
            mem.tracker.free_frame(&mut mem.bitmap, frame),
            Err(FrameError::FrameStillMapped)
        );
        // Unmap first; release STILL blocked while va2 remains.
        root.unmap_page(&mut mem, va1).unwrap();
        assert_eq!(
            mem.tracker.free_frame(&mut mem.bitmap, frame),
            Err(FrameError::FrameStillMapped)
        );
        // Unmap second; now release and deterministic reuse succeed.
        root.unmap_page(&mut mem, va2).unwrap();
        mem.tracker.free_frame(&mut mem.bitmap, frame).unwrap();
        assert_eq!(mem.tracker.alloc_frame(&mut mem.bitmap).unwrap(), frame);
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

    #[test]
    fn higher_half_layout_and_kernel_va_to_phys_rules() {
        assert_eq!(table_indices(KERNEL_BOOT_DATA_BASE), (352, 0, 0, 0));
        assert_eq!(table_indices(KERNEL_VIRT_BASE), (511, 510, 0, 0));
        assert_eq!(table_indices(KERNEL_BOOT_STACK_VIRT_TOP), (511, 510, 16, 0));

        let phys_base = 0x0200_0000;
        let size = 0x4_0000;
        assert_eq!(
            kernel_va_to_phys(KERNEL_VIRT_BASE, KERNEL_VIRT_BASE, phys_base, size),
            Some(phys_base)
        );
        assert_eq!(
            kernel_va_to_phys(KERNEL_VIRT_BASE + 0x1234, KERNEL_VIRT_BASE, phys_base, size),
            Some(phys_base + 0x1234)
        );
        assert_eq!(
            kernel_va_to_phys(
                KERNEL_VIRT_BASE + size - 1,
                KERNEL_VIRT_BASE,
                phys_base,
                size
            ),
            Some(phys_base + size - 1)
        );
        // Out-of-bounds, empty, and overflow inputs must return None.
        assert_eq!(
            kernel_va_to_phys(KERNEL_VIRT_BASE - 1, KERNEL_VIRT_BASE, phys_base, size),
            None
        );
        assert_eq!(
            kernel_va_to_phys(KERNEL_VIRT_BASE + size, KERNEL_VIRT_BASE, phys_base, size),
            None
        );
        assert_eq!(
            kernel_va_to_phys(KERNEL_VIRT_BASE, KERNEL_VIRT_BASE, phys_base, 0),
            None
        );
        assert_eq!(
            kernel_va_to_phys(u64::MAX, u64::MAX - 0x100, phys_base, 0x200),
            None
        );
    }

    #[test]
    fn lower_half_is_empty_detects_lower_half_entries() {
        let mut mem = MockTableMem::new(32);
        let mut root = PageTableRoot::new(0x10_0000, 1u64 << 40).unwrap();
        assert!(root.lower_half_is_empty(&mem));

        // Higher-half mapping keeps lower half completely empty.
        root.map_bootstrap_page(&mut mem, KERNEL_VIRT_BASE, 0x20_0000, PagePerms::KERNEL_RX)
            .unwrap();
        root.map_bootstrap_page(
            &mut mem,
            KERNEL_BOOT_DATA_BASE,
            0x21_0000,
            PagePerms::KERNEL_RO,
        )
        .unwrap();
        assert!(root.lower_half_is_empty(&mem));

        // Any lower-half mapping flips lower_half_is_empty to false.
        root.map_bootstrap_page(&mut mem, 0x40_0000, 0x40_0000, PagePerms::KERNEL_RO)
            .unwrap();
        assert!(!root.lower_half_is_empty(&mem));
    }

    struct FullTrackerMem {
        tracker: FrameTracker,
        bitmap: Vec<u64>,
        tables: BTreeMap<u64, [u64; PT_ENTRIES]>,
        tlb_invalidations: Vec<u64>,
    }

    impl FullTrackerMem {
        fn new(pages: u64) -> Self {
            let map = [MemoryDescriptor {
                type_id: MEMORY_TYPE_CONVENTIONAL,
                physical_start: 0x10_0000,
                virtual_start: 0x10_0000,
                number_of_pages: pages,
                attribute: 0,
            }];
            let tracker = FrameTracker::from_memory_map(&map, &[], 40).unwrap();
            let bitmap = vec![0u64; tracker.required_bitmap_words()];
            Self {
                tracker,
                bitmap,
                tables: BTreeMap::new(),
                tlb_invalidations: Vec::new(),
            }
        }

        fn alloc_data_frame(&mut self) -> u64 {
            self.tracker.alloc_frame(&mut self.bitmap).unwrap()
        }

        fn alloc_root(&mut self) -> PageTableRoot {
            let pml4 = self.alloc_zeroed_table().unwrap();
            PageTableRoot::new(pml4, 1u64 << 40).unwrap()
        }
    }

    impl PageTableMemory for FullTrackerMem {
        fn read_entry(&self, table_phys: u64, index: usize) -> u64 {
            self.tables[&table_phys][index]
        }

        fn write_entry(&mut self, table_phys: u64, index: usize, value: u64) {
            self.tables.get_mut(&table_phys).unwrap()[index] = value;
        }

        fn alloc_zeroed_table(&mut self) -> Result<u64, MapError> {
            let p = self
                .tracker
                .alloc_frame(&mut self.bitmap)
                .map_err(|_| MapError::OutOfMemory)?;
            self.tracker
                .mark_infrastructure_frame(&mut self.bitmap, p)
                .map_err(|_| MapError::InfrastructureFrame)?;
            self.tables.insert(p, [0u64; PT_ENTRIES]);
            Ok(p)
        }

        fn frame_state(&self, paddr: u64) -> FrameState {
            self.tracker.frame_state(&self.bitmap, paddr)
        }

        fn frame_map_state(&self, paddr: u64) -> Option<FrameMapState> {
            self.tracker.frame_map_state(&self.bitmap, paddr)
        }

        fn set_frame_map_state(&mut self, paddr: u64, state: FrameMapState) {
            self.tracker
                .set_frame_map_state(&mut self.bitmap, paddr, state)
                .unwrap();
        }

        fn free_leaf_frame(&mut self, paddr: u64) -> Result<(), MapError> {
            self.tracker
                .free_frame(&mut self.bitmap, paddr)
                .map_err(|_| MapError::AliasWxConflict)
        }

        fn free_table_frame(&mut self, table_phys: u64) -> Result<(), MapError> {
            self.tables.remove(&table_phys);
            self.tracker
                .free_infrastructure_frame(&mut self.bitmap, table_phys)
                .map_err(|_| MapError::InfrastructureFrame)
        }

        fn invalidate_tlb_page(&mut self, vaddr: u64) {
            self.tlb_invalidations.push(vaddr);
        }
    }

    #[test]
    fn user_mappings_set_pte_user_all_levels_and_demote_hhdm_with_supervisor_only() {
        let max_phys = 1u64 << 40;
        let mut mem = FullTrackerMem::new(128);
        let mut root = mem.alloc_root();

        let f_rx = mem.alloc_data_frame();
        let f_ro = mem.alloc_data_frame();
        let f_rw = mem.alloc_data_frame();
        for f in [f_rx, f_ro, f_rw] {
            let hhdm_va = phys_to_hhdm(f, max_phys).unwrap();
            root.map_bootstrap_page(&mut mem, hhdm_va, f, PagePerms::KERNEL_RW)
                .unwrap();
        }

        let va_rx = 0x40_0000u64;
        let va_ro = 0x40_1000u64;
        let va_rw = 0x40_2000u64;

        let inv_rx = root
            .map_page(&mut mem, va_rx, f_rx, PagePerms::USER_RX)
            .unwrap();
        let inv_ro = root
            .map_page(&mut mem, va_ro, f_ro, PagePerms::USER_RO)
            .unwrap();
        let inv_rw = root
            .map_page(&mut mem, va_rw, f_rw, PagePerms::USER_RW)
            .unwrap();

        assert_eq!(
            inv_rx.hhdm_alias,
            Some(phys_to_hhdm(f_rx, max_phys).unwrap())
        );
        assert_eq!(
            inv_ro.hhdm_alias,
            Some(phys_to_hhdm(f_ro, max_phys).unwrap())
        );
        assert_eq!(inv_rw.hhdm_alias, None);

        // Verify PTE_USER set at ALL 4 levels for each user mapping.
        for (va, want_w, want_x) in [
            (va_rx, false, true),
            (va_ro, false, false),
            (va_rw, true, false),
        ] {
            let (e4, e3, e2, e1) = root.read_leaf_walk(&mem, va).unwrap().unwrap();
            assert!(pte_is_user(e4), "PML4E must have PTE_USER");
            assert!(pte_is_user(e3), "PDPTE must have PTE_USER");
            assert!(pte_is_user(e2), "PDE must have PTE_USER");
            assert!(pte_is_user(e1), "PTE must have PTE_USER");
            let t = root.translate(&mem, va).unwrap();
            assert!(t.user);
            assert_eq!(t.writable, want_w);
            assert_eq!(t.executable, want_x);
        }

        // Verify HHDM stays U/S=0 at all 4 levels AND demoted to RO+NX for RX/RO.
        for (f, want_hhdm_w) in [(f_rx, false), (f_ro, false), (f_rw, true)] {
            let hhdm_va = phys_to_hhdm(f, max_phys).unwrap();
            let (e4, e3, e2, e1) = root.read_leaf_walk(&mem, hhdm_va).unwrap().unwrap();
            assert!(!pte_is_user(e4), "HHDM PML4E must have U/S=0");
            assert!(!pte_is_user(e3), "HHDM PDPTE must have U/S=0");
            assert!(!pte_is_user(e2), "HHDM PDE must have U/S=0");
            assert!(!pte_is_user(e1), "HHDM PTE must have U/S=0");
            let t = root.translate(&mem, hhdm_va).unwrap();
            assert!(!t.user);
            assert!(!t.executable);
            assert_eq!(t.writable, want_hhdm_w);
        }
    }

    #[test]
    fn user_mapping_rejects_higher_half_rwx_device_null_and_supervisor_intermediate() {
        let mut mem = FullTrackerMem::new(64);
        let mut root = mem.alloc_root();
        let frame = mem.alloc_data_frame();

        // Reject USER_RW in higher half (including HHDM and kernel image range).
        assert_eq!(
            root.map_page(&mut mem, KERNEL_VMAP_BASE, frame, PagePerms::USER_RW),
            Err(MapError::UserMappingInHigherHalf)
        );
        assert_eq!(
            root.map_page(&mut mem, HHDM_BASE + frame, frame, PagePerms::USER_RW),
            Err(MapError::UserMappingInHigherHalf)
        );
        assert_eq!(
            root.map_bootstrap_page(&mut mem, KERNEL_VIRT_BASE, frame, PagePerms::USER_RX),
            Err(MapError::UserMappingInHigherHalf)
        );

        // Reject USER_RWX (W^X violation).
        let user_rwx = PagePerms {
            writable: true,
            executable: true,
            user: true,
            mem_type: MemoryType::NormalWb,
        };
        assert_eq!(
            root.map_page(&mut mem, 0x40_0000, frame, user_rwx),
            Err(MapError::WxViolation)
        );
        assert_eq!(
            PagePerms::from_user_elf_flags(PF_W | PF_X),
            Err(MapError::WxViolation)
        );
        assert_eq!(PagePerms::from_user_elf_flags(5), Ok(PagePerms::USER_RX));
        assert_eq!(PagePerms::from_user_elf_flags(4), Ok(PagePerms::USER_RO));
        assert_eq!(PagePerms::from_user_elf_flags(6), Ok(PagePerms::USER_RW));

        // Reject UserDeviceMemory.
        let user_dev = PagePerms {
            writable: true,
            executable: false,
            user: true,
            mem_type: MemoryType::DeviceUc,
        };
        assert_eq!(
            PagePerms::new_user(true, false, MemoryType::DeviceUc),
            Err(MapError::UserDeviceMemory)
        );
        assert_eq!(
            root.map_page(&mut mem, 0x40_0000, frame, user_dev),
            Err(MapError::UserDeviceMemory)
        );

        // Reject null page 0x0.
        assert_eq!(
            root.map_page(&mut mem, 0, frame, PagePerms::USER_RW),
            Err(MapError::NullPageForbidden)
        );

        // Reject mapping a user page through an existing supervisor-only lower-half table,
        // and reject protect_page promoting a higher-half or supervisor-table page to user.
        let sup_frame = mem.alloc_data_frame();
        root.map_page(&mut mem, 0x40_0000, sup_frame, PagePerms::KERNEL_RW)
            .unwrap();
        assert_eq!(
            root.map_page(&mut mem, 0x40_1000, frame, PagePerms::USER_RW),
            Err(MapError::UserMappingInHigherHalf)
        );
        assert_eq!(
            root.protect_page(&mut mem, 0x40_0000, PagePerms::USER_RW),
            Err(MapError::UserMappingInHigherHalf)
        );
        root.map_page(&mut mem, KERNEL_VMAP_BASE, frame, PagePerms::KERNEL_RW)
            .unwrap();
        assert_eq!(
            root.protect_page(&mut mem, KERNEL_VMAP_BASE, PagePerms::USER_RW),
            Err(MapError::UserMappingInHigherHalf)
        );
    }

    #[test]
    fn cloned_address_spaces_share_higher_half_and_isolate_lower_half() {
        let max_phys = 1u64 << 40;
        let mut mem = FullTrackerMem::new(128);
        let mut kernel_root = mem.alloc_root();

        // Populate kernel higher-half slots before cloning (including empty slot 320 for dynamic vmap).
        let k_text_frame = mem.alloc_data_frame();
        kernel_root
            .map_bootstrap_page(
                &mut mem,
                KERNEL_VIRT_BASE,
                k_text_frame,
                PagePerms::KERNEL_RX,
            )
            .unwrap();
        kernel_root
            .ensure_higher_half_pml4_slots(&mut mem, &[256, 288, 320, 352, 511])
            .unwrap();
        assert!(kernel_root.lower_half_is_empty(&mem));
        assert_eq!(
            kernel_root.ensure_higher_half_pml4_slots(&mut mem, &[0]),
            Err(MapError::RangeOverflow)
        );

        let mut as_a = mem.alloc_root();
        let mut as_b = mem.alloc_root();
        as_a.clone_higher_half_from(&mut mem, &kernel_root).unwrap();
        as_b.clone_higher_half_from(&mut mem, &kernel_root).unwrap();
        assert!(as_a.lower_half_is_empty(&mem));
        assert!(as_b.lower_half_is_empty(&mem));

        // Dynamic kernel mapping added AFTER cloning appears automatically in both user ASes!
        let dyn_k_frame = mem.alloc_data_frame();
        let dyn_k_va = KERNEL_VMAP_BASE + 0x2000;
        kernel_root
            .map_page(&mut mem, dyn_k_va, dyn_k_frame, PagePerms::KERNEL_RW)
            .unwrap();
        for r in [&kernel_root, &as_a, &as_b] {
            let t_text = r.translate(&mem, KERNEL_VIRT_BASE).unwrap();
            assert_eq!(t_text.phys, k_text_frame);
            assert!(!t_text.user);
            let t_dyn = r.translate(&mem, dyn_k_va).unwrap();
            assert_eq!(t_dyn.phys, dyn_k_frame);
            assert!(!t_dyn.user);
        }

        // Map identical lower-half VAs (0x40_0000 and 0x1_4000_0000) to distinct frames in AS A vs AS B.
        let a1 = mem.alloc_data_frame();
        let a2 = mem.alloc_data_frame();
        let b1 = mem.alloc_data_frame();
        let b2 = mem.alloc_data_frame();
        for f in [a1, a2, b1, b2] {
            let hhdm_va = phys_to_hhdm(f, max_phys).unwrap();
            kernel_root
                .map_bootstrap_page(&mut mem, hhdm_va, f, PagePerms::KERNEL_RW)
                .unwrap();
        }

        let va_lo = 0x40_0000u64;
        let va_hi = 0x1_4000_0000u64;
        as_a.map_page(&mut mem, va_lo, a1, PagePerms::USER_RX)
            .unwrap();
        as_a.map_page(&mut mem, va_hi, a2, PagePerms::USER_RW)
            .unwrap();
        as_b.map_page(&mut mem, va_lo, b1, PagePerms::USER_RX)
            .unwrap();
        as_b.map_page(&mut mem, va_hi, b2, PagePerms::USER_RW)
            .unwrap();

        assert_eq!(as_a.translate(&mem, va_lo).unwrap().phys, a1);
        assert_eq!(as_a.translate(&mem, va_hi).unwrap().phys, a2);
        assert_eq!(as_b.translate(&mem, va_lo).unwrap().phys, b1);
        assert_eq!(as_b.translate(&mem, va_hi).unwrap().phys, b2);
        assert!(kernel_root.translate(&mem, va_lo).is_none());
        assert!(kernel_root.translate(&mem, va_hi).is_none());
    }

    #[test]
    fn destroy_lower_half_reclaims_every_user_frame_and_table_with_zero_leaks() {
        let max_phys = 1u64 << 40;
        let mut mem = FullTrackerMem::new(128);
        let mut kernel_root = mem.alloc_root();

        let k_frame = mem.alloc_data_frame();
        kernel_root
            .map_bootstrap_page(&mut mem, KERNEL_VIRT_BASE, k_frame, PagePerms::KERNEL_RX)
            .unwrap();
        kernel_root
            .ensure_higher_half_pml4_slots(&mut mem, &[256, 288, 320, 352, 511])
            .unwrap();

        // Pre-map HHDM for all remaining frames in our test pool so HHDM table
        // allocations belong to the kernel baseline (not user AS teardown).
        let region = mem.tracker.regions()[0];
        let mut hhdm_candidates = Vec::new();
        for f in region.base_frame..region.end_frame() {
            let p = f << PAGE_SHIFT;
            if mem.frame_state(p) == FrameState::Free {
                hhdm_candidates.push(p);
            }
        }
        // Map a window of candidate frames into HHDM before snapshotting baseline.
        for &p in hhdm_candidates.iter().take(40) {
            let hhdm_va = phys_to_hhdm(p, max_phys).unwrap();
            kernel_root
                .map_bootstrap_page(&mut mem, hhdm_va, p, PagePerms::KERNEL_RW)
                .unwrap();
        }

        let baseline_free = mem.tracker.stats().free_frames;
        let baseline_alloc = mem.tracker.stats().allocated_frames;
        let baseline_tables = mem.tables.len();

        // Create two user address spaces sharing one USER_RO frame and owning private USER_RX/USER_RW frames.
        let mut as1 = mem.alloc_root();
        as1.clone_higher_half_from(&mut mem, &kernel_root).unwrap();
        let mut as2 = mem.alloc_root();
        as2.clone_higher_half_from(&mut mem, &kernel_root).unwrap();

        let shared_ro = mem.alloc_data_frame();
        let u1_rx = mem.alloc_data_frame();
        let u1_rw = mem.alloc_data_frame();
        let u2_rx = mem.alloc_data_frame();

        as1.map_page(&mut mem, 0x40_0000, u1_rx, PagePerms::USER_RX)
            .unwrap();
        as1.map_page(&mut mem, 0x40_1000, shared_ro, PagePerms::USER_RO)
            .unwrap();
        // Second distinct PDPT branch (0x1_4000_0000) to test multi-branch table reclamation.
        as1.map_page(&mut mem, 0x1_4000_0000, u1_rw, PagePerms::USER_RW)
            .unwrap();

        as2.map_page(&mut mem, 0x40_0000, u2_rx, PagePerms::USER_RX)
            .unwrap();
        as2.map_page(&mut mem, 0x40_1000, shared_ro, PagePerms::USER_RO)
            .unwrap();

        // HHDM for u1_rx and shared_ro must be demoted RO+NX while mapped.
        let hhdm_u1_rx = phys_to_hhdm(u1_rx, max_phys).unwrap();
        let hhdm_shared = phys_to_hhdm(shared_ro, max_phys).unwrap();
        assert!(!kernel_root.translate(&mem, hhdm_u1_rx).unwrap().writable);
        assert!(!kernel_root.translate(&mem, hhdm_shared).unwrap().writable);

        // Destroy AS 1: frees u1_rx + u1_rw (2 leaf frames), keeps shared_ro (still Protected(1)),
        // and frees all of AS 1's lower-half tables + PML4 (1 PML4 + 1 PDPT + 2 PD + 2 PT = 6 tables).
        let stats1 = as1.destroy_lower_half(&mut mem).unwrap();
        assert_eq!(stats1.leaf_frames_freed, 2);
        assert_eq!(stats1.table_frames_freed, 6);
        assert!(mem.tlb_invalidations.contains(&hhdm_u1_rx));
        assert!(kernel_root.translate(&mem, hhdm_u1_rx).unwrap().writable);
        assert!(
            !kernel_root.translate(&mem, hhdm_shared).unwrap().writable,
            "shared_ro HHDM must stay RO while AS 2 still maps it"
        );
        assert_eq!(
            mem.frame_map_state(shared_ro),
            Some(FrameMapState::Protected(1))
        );

        // Destroy AS 2: frees u2_rx + shared_ro (2 leaf frames) + 4 tables (PML4/PDPT/PD/PT).
        let stats2 = as2.destroy_lower_half(&mut mem).unwrap();
        assert_eq!(stats2.leaf_frames_freed, 2);
        assert_eq!(stats2.table_frames_freed, 4);
        assert!(mem.tlb_invalidations.contains(&hhdm_shared));
        assert!(kernel_root.translate(&mem, hhdm_shared).unwrap().writable);

        // Exact 0-leak proof: free_frames, allocated_frames, and live table count match baseline!
        assert_eq!(mem.tracker.stats().free_frames, baseline_free);
        assert_eq!(mem.tracker.stats().allocated_frames, baseline_alloc);
        assert_eq!(mem.tables.len(), baseline_tables);

        // Master kernel PageTableRoot remains completely intact!
        let kt = kernel_root.translate(&mem, KERNEL_VIRT_BASE).unwrap();
        assert_eq!(kt.phys, k_frame);
        assert!(kt.executable && !kt.writable && !kt.user);
        assert!(kernel_root.lower_half_is_empty(&mem));
    }

    #[test]
    fn shared_vmo_mapping_allows_multi_rw_ro_and_enforces_global_wx() {
        let max_phys = 1u64 << 40;
        let mut mem = MockTableMem::new(128);
        let mut kernel_root = PageTableRoot::new(0x10_0000, max_phys).unwrap();
        let frame_data = 0x20_0000;
        let frame_code = 0x20_1000;
        kernel_root
            .map_bootstrap_page(
                &mut mem,
                phys_to_hhdm(frame_data, max_phys).unwrap(),
                frame_data,
                PagePerms::KERNEL_RW,
            )
            .unwrap();
        kernel_root
            .map_bootstrap_page(
                &mut mem,
                phys_to_hhdm(frame_code, max_phys).unwrap(),
                frame_code,
                PagePerms::KERNEL_RW,
            )
            .unwrap();

        let pml4_a = mem.alloc_zeroed_table().unwrap();
        let pml4_b = mem.alloc_zeroed_table().unwrap();
        let mut as_a = PageTableRoot::new(pml4_a, max_phys).unwrap();
        let mut as_b = PageTableRoot::new(pml4_b, max_phys).unwrap();
        as_a.clone_higher_half_from(&mut mem, &kernel_root).unwrap();
        as_b.clone_higher_half_from(&mut mem, &kernel_root).unwrap();

        // 1. Producer RW + Consumer RO + second RW on same VMO frame all succeed as SharedRw.
        as_a.map_shared_page(&mut mem, 0x40_0000, frame_data, PagePerms::USER_RW)
            .unwrap();
        assert_eq!(
            mem.frame_map_state(frame_data),
            Some(FrameMapState::SharedRw(1))
        );
        as_b.map_shared_page(&mut mem, 0x50_0000, frame_data, PagePerms::USER_RO)
            .unwrap();
        assert_eq!(
            mem.frame_map_state(frame_data),
            Some(FrameMapState::SharedRw(2))
        );
        as_b.map_shared_page(&mut mem, 0x50_1000, frame_data, PagePerms::USER_RW)
            .unwrap();
        assert_eq!(
            mem.frame_map_state(frame_data),
            Some(FrameMapState::SharedRw(3))
        );

        // 2. Executable alias on a SharedRw frame MUST fail closed (global W^X!).
        assert_eq!(
            as_b.map_shared_page(&mut mem, 0x50_2000, frame_data, PagePerms::USER_RX),
            Err(MapError::AliasWxConflict)
        );
        // Exclusive non-shared map_page also rejects mixing with SharedRw.
        assert_eq!(
            as_b.map_page(&mut mem, 0x50_2000, frame_data, PagePerms::USER_RW),
            Err(MapError::AliasWxConflict)
        );

        // 3. Unmapping all 3 shared aliases restores Unmapped cleanly.
        assert_eq!(as_b.unmap_page(&mut mem, 0x50_0000).unwrap().0, frame_data);
        assert_eq!(
            mem.frame_map_state(frame_data),
            Some(FrameMapState::SharedRw(2))
        );
        assert_eq!(as_b.unmap_page(&mut mem, 0x50_1000).unwrap().0, frame_data);
        assert_eq!(
            mem.frame_map_state(frame_data),
            Some(FrameMapState::SharedRw(1))
        );
        assert_eq!(as_a.unmap_page(&mut mem, 0x40_0000).unwrap().0, frame_data);
        assert_eq!(
            mem.frame_map_state(frame_data),
            Some(FrameMapState::Unmapped)
        );

        // 4. Executable shared code VMO uses Protected + demotes HHDM RO, allows RO/RX, forbids RW.
        as_a.map_shared_page(&mut mem, 0x60_0000, frame_code, PagePerms::USER_RX)
            .unwrap();
        assert_eq!(
            mem.frame_map_state(frame_code),
            Some(FrameMapState::Protected(1))
        );
        assert!(
            !kernel_root
                .translate(&mem, phys_to_hhdm(frame_code, max_phys).unwrap())
                .unwrap()
                .writable
        );
        as_b.map_shared_page(&mut mem, 0x60_0000, frame_code, PagePerms::USER_RO)
            .unwrap();
        assert_eq!(
            mem.frame_map_state(frame_code),
            Some(FrameMapState::Protected(2))
        );
        assert_eq!(
            as_b.map_shared_page(&mut mem, 0x60_1000, frame_code, PagePerms::USER_RW),
            Err(MapError::AliasWxConflict)
        );
        as_a.unmap_page(&mut mem, 0x60_0000).unwrap();
        as_b.unmap_page(&mut mem, 0x60_0000).unwrap();
        assert_eq!(
            mem.frame_map_state(frame_code),
            Some(FrameMapState::Unmapped)
        );
        assert!(
            kernel_root
                .translate(&mem, phys_to_hhdm(frame_code, max_phys).unwrap())
                .unwrap()
                .writable
        );
    }
}
