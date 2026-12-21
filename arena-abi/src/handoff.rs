//! Versioned boot handoff (`BootInfo`).
//!
//! # Contract
//!
//! The loader fills a [`BootInfo`] in a page allocated via UEFI
//! `AllocatePages(AllocateAnyPages, EfiLoaderData, ...)`, and passes that
//! physical address to the kernel through `rdi` (see `docs/BOOT-ABI.md`). It
//! then calls `ExitBootServices`; from that moment the structure and every
//! region it describes are owned by the kernel. The loader touches nothing
//! after the successful call.
//!
//! # Layout
//!
//! `BootInfo` is `#[repr(C)]` with a pinned size of [`BOOT_INFO_SIZE`] bytes.
//! The kernel validates `size` and `abi_version` before reading any other
//! field ([`crate::validate::validate`]). All fields are plain integers; there
//! are no pointer-sized Rust types, and every address is a `u64`. No Rust
//! private layout is exposed.
//!
//! ```text
//! offset  size  field
//! 0x000     4   magic
//! 0x004     4   abi_version
//! 0x008     4   size
//! 0x00c     4   flags
//! 0x010     4   boot_variant
//! 0x014     4   acpi_rsdp_present
//! 0x018     4   framebuffer_present
//! 0x01c     4   test_behavior
//! 0x020    40   memory_map { count, entries, descriptor_size,
//!                            descriptor_version, key }
//! 0x048     8   acpi_rsdp
//! 0x050    48   framebuffer { address, size, width, height, stride,
//!                             pixel_format, red_mask, green_mask, blue_mask,
//!                             reserved_pixels }
//! 0x080     8   kernel.load_address
//! 0x088     8   kernel.image_size
//! 0x090    32   kernel.image_sha256
//! 0x0b0     8   kernel.entry
//! 0x0b8     8   kernel.entry_phys
//! 0x0c0     8   kernel.stack_top
//! 0x0c8     8   kernel.stack_size
//! 0x0d0     2   kernel.mapped_pages
//! 0x0d2     2   kernel.reserved0
//! 0x0d4     4   kernel.reserved1
//! 0x0d8     8   kernel.segments
//! 0x0e0     8   kernel.virtual_base
//! 0x0e8     8   stack_phys_base
//! 0x0f0    16   reserved
//! ```
//!
//! All integers are little endian on x86-64.

use crate::elf::LOADER_MAX_SEGMENTS;

/// Handoff magic: ASCII `ARNA` in little-endian byte order.
pub const BOOT_INFO_MAGIC: u32 = u32::from_le_bytes(*b"ARNA");

/// Current ABI version produced by the loader (v2: higher-half kernel relocation).
pub const ABI_VERSION: u32 = 2;

/// Oldest ABI version the kernel accepts (v1 identity handoffs are rejected).
pub const MIN_ACCEPTED_VERSION: u32 = 2;

/// Canonical higher-half virtual base address where `arena-boot` relocates and
/// maps the static-PIE kernel image (`PML4[511]`, `-2 GiB`).
pub const KERNEL_VIRT_BASE: u64 = 0xFFFF_FFFF_8000_0000;

/// Canonical higher-half virtual top of the initial kernel boot stack
/// (`32 MiB` above [`KERNEL_VIRT_BASE`], leaving headroom above the 16 MiB
/// [`crate::elf::KERNEL_WINDOW_SIZE`]).
pub const KERNEL_BOOT_STACK_VIRT_TOP: u64 = 0xFFFF_FFFF_8200_0000;

/// Exact size of [`BootInfo`] in bytes; pinned by a compile-time assertion.
pub const BOOT_INFO_SIZE: usize = 0x100;

/// Size of the SHA-256 digest carried in [`BootInfo`].
pub const SHA256_SIZE: usize = 32;

/// Sanity ceiling for the physical memory map entry count.
/// OVMF on the qualification VM reports well under 200 descriptors.
pub const MAX_MEMORY_MAP_ENTRIES: u64 = 1024;

/// Ceiling for `kernel.mapped_pages`
/// (`image window pages + stack pages`, see [`crate::elf`]).
pub const MAX_MAPPED_PAGES: u16 = 8192;

/// Bit flag: `boot_variant` is valid (`crate::BOOT_VARIANT_NORMAL` or
/// `crate::BOOT_VARIANT_TEST`). Always set by ABI version 2.
pub const FLAG_BOOT_VARIANT_VALID: u32 = 1 << 0;

/// UEFI `EFI_MEMORY_DESCRIPTOR` (UEFI specification: 40 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryDescriptor {
    /// UEFI memory type (7 = `EfiConventionalMemory`).
    pub type_id: u32,
    /// Physical start, 4 KiB aligned.
    pub physical_start: u64,
    /// Kernel virtual start (equals physical before any address-space switch).
    pub virtual_start: u64,
    /// Region length in 4 KiB pages.
    pub number_of_pages: u64,
    /// UEFI attributes bit mask.
    pub attribute: u64,
}

/// Physical memory map description.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryMapInfo {
    /// Number of descriptors present.
    pub count: u64,
    /// Physical address of the first descriptor (kernel-owned writable scratch).
    pub entries: u64,
    /// Descriptor stride in bytes.
    pub descriptor_size: u64,
    /// Descriptor version (UEFI v1 layout = 1).
    pub descriptor_version: u64,
    /// Map key last returned by `GetMemoryMap`.
    pub key: u64,
}

impl MemoryMapInfo {
    /// Empty map.
    pub const EMPTY: Self = Self {
        count: 0,
        entries: 0,
        descriptor_size: 0,
        descriptor_version: 0,
        key: 0,
    };
}

/// GOP framebuffer description.
///
/// `BootInfo::framebuffer_present == 0` means "no usable framebuffer"; the
/// kernel must ignore this structure in that case.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramebufferInfo {
    /// Physical base address of the linear framebuffer.
    pub address: u64,
    /// Size of the framebuffer in bytes.
    pub size: u64,
    /// Horizontal resolution in pixels.
    pub width: u32,
    /// Vertical resolution in pixels.
    pub height: u32,
    /// Pixels per scan line.
    pub stride: u32,
    /// UEFI pixel format enum (`PixelRedGreenBlueReserved8BitPerColor` = 0).
    pub pixel_format: u32,
    /// Red channel mask.
    pub red_mask: u32,
    /// Green channel mask.
    pub green_mask: u32,
    /// Blue channel mask.
    pub blue_mask: u32,
    /// Reserved pixels per scan line (`stride - width`).
    pub reserved_pixels: u32,
}

impl FramebufferInfo {
    /// Zeroed description (no framebuffer).
    pub const NONE: Self = Self {
        address: 0,
        size: 0,
        width: 0,
        height: 0,
        stride: 0,
        pixel_format: 0,
        red_mask: 0,
        green_mask: 0,
        blue_mask: 0,
        reserved_pixels: 0,
    };

    /// True when the description is self-consistent and usable.
    pub fn is_usable(&self) -> bool {
        if self.width == 0 || self.height == 0 || self.stride < self.width {
            return false;
        }
        let min_bytes = (self.stride as u64)
            .saturating_mul(self.height as u64)
            .saturating_mul(4);
        self.address != 0
            && self.size >= min_bytes
            && self.reserved_pixels == self.stride - self.width
    }
}

/// One loaded PT_LOAD segment, in image order.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentRecord {
    /// Physical load address inside `[kernel.load_address, kernel.load_address + image_size)`.
    pub physical_start: u64,
    /// Page-aligned higher-half virtual start (`kernel.virtual_base + (physical_start - load_address)`).
    pub virtual_start: u64,
    /// Byte size of the mapped region (page aligned).
    pub mem_size: u64,
    /// ELF `p_flags` (R=4, W=2, X=1).
    pub flags: u32,
    /// Zeroed for ABI alignment.
    pub reserved: u32,
}

impl SegmentRecord {
    /// All-zero record (absent segment).
    pub const ZERO: Self = Self {
        physical_start: 0,
        virtual_start: 0,
        mem_size: 0,
        flags: 0,
        reserved: 0,
    };

    /// True when the loader filled this record.
    pub fn is_present(&self) -> bool {
        self.mem_size != 0
    }
}

/// Kernel image description.
///
/// In ABI version 2, `load_address`, `entry_phys`, and `segments` are physical
/// addresses, while `virtual_base`, `entry`, and `stack_top` are canonical
/// higher-half virtual addresses mapped by the loader's bootstrap page tables.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelImageInfo {
    /// Lowest page-aligned physical address occupied by the image.
    pub load_address: u64,
    /// Page-aligned end of the highest segment minus `load_address`.
    pub image_size: u64,
    /// SHA-256 of the **whole loaded window**, byte for byte.
    ///
    /// The window is `[load_address, load_address + image_size)` *after*
    /// loading and higher-half relocation: every segment's file bytes in place
    /// with `R_X86_64_RELATIVE` slots resolved against [`KERNEL_VIRT_BASE`],
    /// and every byte the segments do not cover zero (inter-segment alignment
    /// padding and `.bss`), because the loader zeroes the window before
    /// copying.
    ///
    /// This is stronger than a digest of the segments alone: it also pins the
    /// padding and the zero-filled BSS, so a kernel that alters its own BSS
    /// before checking — or a loader that forgets to zero it — is detected. The
    /// kernel recomputes it over `[virtual_base, virtual_base + image_size)`,
    /// so producer and consumer hash the exact same relocated bytes.
    pub image_sha256: [u8; SHA256_SIZE],
    /// Kernel higher-half virtual entry point (`virtual_base + (entry_phys - load_address)`).
    pub entry: u64,
    /// Kernel physical entry point (`load_address + e_entry_offset`).
    pub entry_phys: u64,
    /// Initial higher-half virtual `rsp` value ([`KERNEL_BOOT_STACK_VIRT_TOP`]).
    pub stack_top: u64,
    /// Bytes of stack below `stack_top` owned by the kernel.
    pub stack_size: u64,
    /// Higher-half pages the loader mapped: the image window
    /// (`image_size / 4096`) plus the stack region
    /// (`stack_size / 4096`).
    pub mapped_pages: u16,
    /// Must be zero.
    pub reserved0: u16,
    /// Must be zero.
    pub reserved1: u32,
    /// Physical address of the [`SegmentRecord`] array
    /// ([`LOADER_MAX_SEGMENTS`] entries).
    pub segments: u64,
    /// Canonical higher-half virtual load base ([`KERNEL_VIRT_BASE`]).
    pub virtual_base: u64,
}

impl KernelImageInfo {
    /// All-zero description.
    pub const ZERO: Self = Self {
        load_address: 0,
        image_size: 0,
        image_sha256: [0; SHA256_SIZE],
        entry: 0,
        entry_phys: 0,
        stack_top: 0,
        stack_size: 0,
        mapped_pages: 0,
        reserved0: 0,
        reserved1: 0,
        segments: 0,
        virtual_base: 0,
    };
}

/// The versioned boot handoff.
///
/// Field order and sizes are described in the module documentation and pinned
/// by compile-time assertions; do not reorder fields.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BootInfo {
    /// [`BOOT_INFO_MAGIC`].
    pub magic: u32,
    /// [`ABI_VERSION`] of the producing loader.
    pub abi_version: u32,
    /// [`BOOT_INFO_SIZE`].
    pub size: u32,
    /// Bit flags ([`FLAG_BOOT_VARIANT_VALID`]).
    pub flags: u32,
    /// `crate::BOOT_VARIANT_NORMAL` or `crate::BOOT_VARIANT_TEST`.
    pub boot_variant: u32,
    /// 1 when [`BootInfo::acpi_rsdp`] holds the RSDP physical address.
    pub acpi_rsdp_present: u32,
    /// 1 when [`BootInfo::framebuffer`] is usable.
    pub framebuffer_present: u32,
    /// `crate::validate::TestBehavior` code requested for this boot
    /// (0 normal, 1 qualify, 2 hang). Only test-variant images may be nonzero.
    pub test_behavior: u32,
    /// Physical memory map.
    pub memory_map: MemoryMapInfo,
    /// ACPI RSDP physical address when `acpi_rsdp_present == 1`.
    pub acpi_rsdp: u64,
    /// GOP framebuffer description.
    pub framebuffer: FramebufferInfo,
    /// Loaded kernel image description.
    pub kernel: KernelImageInfo,
    /// Page-aligned physical base of the kernel boot stack (`EfiLoaderData`,
    /// length `kernel.stack_size`), mapped to
    /// `[kernel.stack_top - kernel.stack_size, kernel.stack_top)`.
    pub stack_phys_base: u64,
    /// Must be zero (forward compatibility).
    pub reserved: [u64; 2],
}

impl BootInfo {
    /// All-zero handoff (invalid until the loader fills it).
    pub const ZERO: Self = Self {
        magic: 0,
        abi_version: 0,
        size: 0,
        flags: 0,
        boot_variant: 0,
        acpi_rsdp_present: 0,
        framebuffer_present: 0,
        test_behavior: 0,
        memory_map: MemoryMapInfo::EMPTY,
        acpi_rsdp: 0,
        framebuffer: FramebufferInfo::NONE,
        kernel: KernelImageInfo::ZERO,
        stack_phys_base: 0,
        reserved: [0; 2],
    };
}

// ---- layout pinning --------------------------------------------------------
const _: () = assert!(core::mem::size_of::<BootInfo>() == BOOT_INFO_SIZE);
const _: () = assert!(core::mem::size_of::<MemoryDescriptor>() == 40);
const _: () = assert!(core::mem::align_of::<BootInfo>() == 8);
const _: () = assert!(LOADER_MAX_SEGMENTS <= 16);
const _: () = assert!(core::mem::offset_of!(BootInfo, kernel) == 0x080);
const _: () = assert!(
    core::mem::offset_of!(BootInfo, kernel) + core::mem::offset_of!(KernelImageInfo, virtual_base)
        == 0x0e0
);
const _: () = assert!(core::mem::offset_of!(BootInfo, stack_phys_base) == 0x0e8);
const _: () = assert!(core::mem::offset_of!(BootInfo, reserved) == 0x0f0);
