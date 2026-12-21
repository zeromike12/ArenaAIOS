//! Host unit tests for handoff validation and the guest-evidence parser.
//!
//! These are HOST tests: they prove the pure rules. They are not guest
//! evidence — the same rules are re-run inside the guest by the kernel's own
//! guest test suite and fault-injection images (see `arena-kernel`).

extern crate std;

use super::*;
use crate::elf;
use crate::handoff::{BootInfo, FramebufferInfo, MemoryDescriptor, SegmentRecord};
use crate::marker;
use std::boxed::Box;
use std::collections::BTreeSet;
use std::format;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

// ---------------------------------------------------------------------------
// Synthetic memory + handoff builder (host memory, converted to addresses).
// ---------------------------------------------------------------------------

/// Synthetic "physical memory" arena for host tests.
///
/// A heap buffer with a known address stands in for the loader arena; the
/// handoff's descriptors and segment records are placed inside it, so
/// `validate_in_region` applies the exact production rules (bounds, ordering,
/// stride) to real memory. The backing allocation is `u64`-typed so every
/// 8-byte-aligned fixture write is genuinely aligned.
struct Arena {
    /// `u64`-backed so the buffer is 8-byte aligned: handoff descriptors and
    /// segment records are read through 8-byte-aligned pointers, which is
    /// undefined behaviour on a misaligned allocation.
    words: &'static mut [u64],
    base: u64,
}

impl Arena {
    fn new(size: usize) -> Self {
        assert_eq!(size % 8, 0, "arena size must be a multiple of 8");
        let boxed: &'static mut [u64] = Box::leak(vec![0u64; size / 8].into_boxed_slice());
        let base = boxed.as_ptr() as u64;
        assert_eq!(base % 8, 0, "u64 allocation must be 8-byte aligned");
        Self { words: boxed, base }
    }

    fn end(&self) -> u64 {
        self.base + (self.words.len() * 8) as u64
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: reinterpreting a `u64` slice as bytes is always valid.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.words.as_mut_ptr() as *mut u8,
                self.words.len() * 8,
            )
        }
    }

    fn write<T: Copy>(&mut self, offset: u64, value: &T) {
        let off = offset as usize;
        assert!(off + core::mem::size_of::<T>() <= self.words.len() * 8);
        assert_eq!(
            off % core::mem::align_of::<T>(),
            0,
            "fixture write must be aligned"
        );
        // SAFETY: the arena is large enough (asserted) and the destination is
        // aligned for `T` (asserted); the base is a live `u64` allocation.
        unsafe {
            core::ptr::write(self.bytes_mut().as_mut_ptr().add(off) as *mut T, *value);
        }
    }

    fn write_slice<T: Copy>(&mut self, offset: u64, values: &[T]) {
        let off = offset as usize;
        assert_eq!(
            off % core::mem::align_of::<T>(),
            0,
            "fixture write must be aligned"
        );
        assert!(off + core::mem::size_of_val(values) <= self.words.len() * 8);
        for (i, v) in values.iter().enumerate() {
            // SAFETY: bounds and alignment asserted above.
            unsafe {
                core::ptr::write(
                    self.bytes_mut()
                        .as_mut_ptr()
                        .add(off + i * core::mem::size_of::<T>()) as *mut T,
                    *v,
                );
            }
        }
    }
}

const ARENA_SIZE: usize = 64 * 1024;
const MAP_OFFSET: u64 = 0;
const SEG_OFFSET: u64 = 32 * 1024;
const TEST_KERNEL_BASE: u64 = 0x0200_0000;
const TEST_STACK_BASE: u64 = 0x0180_0000;
const TEST_STACK_TOP: u64 = TEST_STACK_BASE + elf::KERNEL_STACK_SIZE;

/// Memory layout mirroring an OVMF VM (256 MiB RAM) with firmware
/// `EfiBootServicesData` at `0x0090_0000..0x0178_0000` and legitimate
/// `EfiLoaderData` allocations for stack and kernel above `0x0178_0000`.
fn vm_map() -> Vec<MemoryDescriptor> {
    vec![
        MemoryDescriptor {
            type_id: 7,
            physical_start: 0,
            virtual_start: 0,
            number_of_pages: 0x9f,
            attribute: 0xf,
        },
        MemoryDescriptor {
            type_id: 3,
            physical_start: 0x0009_f000,
            virtual_start: 0x0009_f000,
            number_of_pages: 0x61,
            attribute: 0xf,
        },
        MemoryDescriptor {
            type_id: 4, // OVMF DXEFV BootServicesData — never reclaimable before exit
            physical_start: 0x0090_0000,
            virtual_start: 0x0090_0000,
            number_of_pages: 0x0e80,
            attribute: 0xf,
        },
        MemoryDescriptor {
            type_id: MEMORY_TYPE_LOADER_DATA, // Stack allocation
            physical_start: TEST_STACK_BASE,
            virtual_start: TEST_STACK_BASE,
            number_of_pages: elf::KERNEL_STACK_SIZE / elf::PAGE_SIZE,
            attribute: 0xf,
        },
        MemoryDescriptor {
            type_id: MEMORY_TYPE_LOADER_DATA, // Kernel window allocation
            physical_start: TEST_KERNEL_BASE,
            virtual_start: TEST_KERNEL_BASE,
            number_of_pages: 0x100,
            attribute: 0xf,
        },
        // Free conventional RAM.
        MemoryDescriptor {
            type_id: 7,
            physical_start: 0x0210_0000,
            virtual_start: 0x0210_0000,
            number_of_pages: 0x9d00,
            attribute: 0xf,
        },
        MemoryDescriptor {
            type_id: 9,
            physical_start: 0x0be0_0000,
            virtual_start: 0x0be0_0000,
            number_of_pages: 0x200,
            attribute: 0xf,
        },
    ]
}

/// Build a handoff identical in shape to the loader's output for the real
/// kernel inside `arena`.
fn valid_boot_info(arena: &mut Arena) -> BootInfo {
    let map = vm_map();
    arena.write_slice(MAP_OFFSET, &map);
    let seg = SegmentRecord {
        physical_start: TEST_KERNEL_BASE,
        virtual_start: KERNEL_VIRT_BASE,
        mem_size: 2 * elf::PAGE_SIZE,
        flags: 5,
        reserved: 0,
    };
    arena.write(SEG_OFFSET, &seg);
    let image_size = 2 * elf::PAGE_SIZE;
    let stack_pages = elf::KERNEL_STACK_SIZE / elf::PAGE_SIZE;

    let mut info = BootInfo::ZERO;
    info.magic = BOOT_INFO_MAGIC;
    info.abi_version = ABI_VERSION;
    info.size = BOOT_INFO_SIZE as u32;
    info.flags = FLAG_BOOT_VARIANT_VALID;
    info.boot_variant = crate::BOOT_VARIANT_TEST;
    info.test_behavior = 1;
    info.memory_map.count = map.len() as u64;
    info.memory_map.entries = arena.base + MAP_OFFSET;
    info.memory_map.descriptor_size = core::mem::size_of::<MemoryDescriptor>() as u64;
    info.memory_map.descriptor_version = 1;
    info.memory_map.key = 42;
    info.kernel.load_address = TEST_KERNEL_BASE;
    info.kernel.image_size = image_size;
    info.kernel.image_sha256 = [0xAB; SHA256_SIZE];
    info.kernel.virtual_base = KERNEL_VIRT_BASE;
    info.kernel.entry_phys = TEST_KERNEL_BASE + 0x1000;
    info.kernel.entry = KERNEL_VIRT_BASE + 0x1000;
    info.kernel.stack_top = KERNEL_BOOT_STACK_VIRT_TOP;
    info.kernel.stack_size = elf::KERNEL_STACK_SIZE;
    info.kernel.mapped_pages = (image_size / elf::PAGE_SIZE + stack_pages) as u16;
    info.kernel.segments = arena.base + SEG_OFFSET;
    info.stack_phys_base = TEST_STACK_BASE;
    info
}

fn validate_arena(arena: &Arena, info: &BootInfo) -> Result<ValidatedHandoff, HandoffError> {
    validate_in_region(info, arena.base, arena.end())
}

// ---------------------------------------------------------------------------
// Positive paths.
// ---------------------------------------------------------------------------

#[test]
fn accepts_loader_shaped_handoff() {
    let mut arena = Arena::new(ARENA_SIZE);
    let info = valid_boot_info(&mut arena);
    let v = validate_arena(&arena, &info).expect("valid handoff");
    assert_eq!(v.behavior, TestBehavior::Qualify);
    assert_eq!(v.boot_variant, crate::BOOT_VARIANT_TEST);
    assert!(v.usable_pages >= 0x9d00);
    assert!(!v.framebuffer);
    assert!(!v.acpi_rsdp_present);
}

#[test]
fn accepts_normal_variant_with_frames_and_acpi() {
    let mut arena = Arena::new(ARENA_SIZE);
    let mut info = valid_boot_info(&mut arena);
    info.boot_variant = crate::BOOT_VARIANT_NORMAL;
    info.test_behavior = 0;
    info.framebuffer_present = 1;
    info.framebuffer = FramebufferInfo {
        address: 0x0800_0000,
        size: 640 * 480 * 4,
        width: 640,
        height: 480,
        stride: 640,
        pixel_format: 0,
        red_mask: 0x00ff_0000,
        green_mask: 0x0000_ff00,
        blue_mask: 0x0000_00ff,
        reserved_pixels: 0,
    };
    info.acpi_rsdp_present = 1;
    info.acpi_rsdp = 0x000f_5000;
    let v = validate_arena(&arena, &info).expect("valid normal handoff");
    assert_eq!(v.behavior, TestBehavior::Normal);
    assert!(v.framebuffer);
    assert!(v.acpi_rsdp_present);
}

// ---------------------------------------------------------------------------
// Negative paths: one specific reason each.
// ---------------------------------------------------------------------------

fn expect_err(mutate: impl FnOnce(&mut BootInfo), want: HandoffError) {
    let mut arena = Arena::new(ARENA_SIZE);
    let mut info = valid_boot_info(&mut arena);
    mutate(&mut info);
    assert_eq!(validate_arena(&arena, &info).err(), Some(want));
}

#[test]
fn rejects_bad_magic() {
    expect_err(|i| i.magic = 0x1234_5678, HandoffError::BadMagic);
}

#[test]
fn rejects_bad_version() {
    expect_err(|i| i.abi_version = 0, HandoffError::BadVersion);
    expect_err(|i| i.abi_version = 1, HandoffError::BadVersion);
    expect_err(|i| i.abi_version = 3, HandoffError::BadVersion);
}

#[test]
fn rejects_bad_size() {
    expect_err(|i| i.size = 0xff, HandoffError::BadSize);
}

#[test]
fn rejects_bad_flags() {
    expect_err(|i| i.flags = 0, HandoffError::BadFlags);
    expect_err(
        |i| i.flags = FLAG_BOOT_VARIANT_VALID | 0x8000,
        HandoffError::BadFlags,
    );
}

#[test]
fn rejects_bad_variant_and_behavior() {
    expect_err(|i| i.boot_variant = 9, HandoffError::BadVariant);
    expect_err(|i| i.test_behavior = 7, HandoffError::BadTestBehavior);
    expect_err(|i| i.test_behavior = 8, HandoffError::BadTestBehavior);
}

#[test]
fn rejects_test_behavior_in_normal_image() {
    let mut arena = Arena::new(ARENA_SIZE);
    let mut info = valid_boot_info(&mut arena);
    info.boot_variant = crate::BOOT_VARIANT_NORMAL;
    // behavior stays 1 (qualify) — must never happen in the product image.
    assert_eq!(
        validate_arena(&arena, &info).err(),
        Some(HandoffError::TestBehaviorInNormalImage)
    );
}

#[test]
fn rejects_smuggled_behavior_in_normal_image() {
    for raw_behavior in [2u32, 3, 4, 5, 6] {
        let mut arena = Arena::new(ARENA_SIZE);
        let mut info = valid_boot_info(&mut arena);
        info.boot_variant = crate::BOOT_VARIANT_NORMAL;
        info.test_behavior = raw_behavior;
        assert_eq!(
            validate_arena(&arena, &info).err(),
            Some(HandoffError::TestBehaviorInNormalImage),
            "behavior {raw_behavior} must be rejected in normal image"
        );
    }
}

#[test]
fn rejects_reserved_garbage() {
    expect_err(|i| i.reserved[1] = 1, HandoffError::BadReserved);
    expect_err(|i| i.acpi_rsdp_present = 2, HandoffError::BadReserved);
    expect_err(|i| i.framebuffer_present = 5, HandoffError::BadReserved);
}

#[test]
fn rejects_bad_memory_map() {
    expect_err(|i| i.memory_map.count = 0, HandoffError::BadMemoryMap);
    expect_err(
        |i| i.memory_map.count = MAX_MEMORY_MAP_ENTRIES + 1,
        HandoffError::BadMemoryMap,
    );
    expect_err(|i| i.memory_map.entries = 0, HandoffError::BadMemoryMap);
    expect_err(|i| i.memory_map.entries += 3, HandoffError::BadMemoryMap);
    expect_err(
        |i| i.memory_map.descriptor_size = 0,
        HandoffError::BadMemoryMap,
    );
    expect_err(
        |i| i.memory_map.descriptor_size = 1 << 20,
        HandoffError::BadMemoryMap,
    );
    expect_err(
        |i| i.memory_map.descriptor_size = MAX_DESCRIPTOR_STRIDE + 8,
        HandoffError::BadMemoryMap,
    );
    expect_err(
        |i| i.memory_map.descriptor_version = 2,
        HandoffError::BadDescriptorVersion,
    );
}

#[test]
fn rejects_kernel_and_stack_in_firmware_or_conventional_memory() {
    // Kernel or stack must sit strictly in EfiLoaderData (type 2), never
    // EfiBootServicesData (4), EfiBootServicesCode (3), or unreserved
    // EfiConventionalMemory (7).
    for bad_type in [3u32, 4, 7] {
        let mut arena = Arena::new(ARENA_SIZE);
        let mut info = valid_boot_info(&mut arena);
        let mut map = vm_map();
        map[4].type_id = bad_type; // Kernel descriptor replaced with bad type
        arena.write_slice(MAP_OFFSET, &map);
        info.memory_map.count = map.len() as u64;
        assert_eq!(
            validate_arena(&arena, &info).err(),
            Some(HandoffError::BadKernelImage),
            "kernel in memory type {bad_type} must be rejected"
        );
    }

    for bad_type in [3u32, 4, 7] {
        let mut arena = Arena::new(ARENA_SIZE);
        let mut info = valid_boot_info(&mut arena);
        let mut map = vm_map();
        map[3].type_id = bad_type; // Stack descriptor replaced with bad type
        arena.write_slice(MAP_OFFSET, &map);
        info.memory_map.count = map.len() as u64;
        assert_eq!(
            validate_arena(&arena, &info).err(),
            Some(HandoffError::BadStack),
            "stack in memory type {bad_type} must be rejected"
        );
    }
}

#[test]
fn production_validate_checks_handoff_arena_and_non_overlap() {
    #[repr(align(4096))]
    struct AlignedPage {
        bytes: [u8; 4096],
    }
    #[repr(align(4096))]
    struct AlignedArena {
        words: [u64; ARENA_SIZE / 8],
    }

    let mut handoff_page = Box::new(AlignedPage { bytes: [0; 4096] });
    let mut arena_mem = Box::new(AlignedArena {
        words: [0; ARENA_SIZE / 8],
    });
    let handoff_addr = handoff_page.bytes.as_mut_ptr() as u64;
    let arena_addr = arena_mem.words.as_mut_ptr() as u64;
    let seg_addr = arena_addr + SEG_OFFSET;

    let map = [
        MemoryDescriptor {
            type_id: MEMORY_TYPE_LOADER_DATA,
            physical_start: handoff_addr,
            virtual_start: handoff_addr,
            number_of_pages: 1,
            attribute: 0xf,
        },
        MemoryDescriptor {
            type_id: MEMORY_TYPE_LOADER_DATA,
            physical_start: arena_addr,
            virtual_start: arena_addr,
            number_of_pages: (ARENA_SIZE as u64) / elf::PAGE_SIZE,
            attribute: 0xf,
        },
        MemoryDescriptor {
            type_id: MEMORY_TYPE_LOADER_DATA,
            physical_start: TEST_STACK_BASE,
            virtual_start: TEST_STACK_BASE,
            number_of_pages: elf::KERNEL_STACK_SIZE / elf::PAGE_SIZE,
            attribute: 0xf,
        },
        MemoryDescriptor {
            type_id: MEMORY_TYPE_LOADER_DATA,
            physical_start: TEST_KERNEL_BASE,
            virtual_start: TEST_KERNEL_BASE,
            number_of_pages: 0x100,
            attribute: 0xf,
        },
        MemoryDescriptor {
            type_id: 7,
            physical_start: 0x0210_0000,
            virtual_start: 0x0210_0000,
            number_of_pages: 0x9d00,
            attribute: 0xf,
        },
    ];
    let seg = SegmentRecord {
        physical_start: TEST_KERNEL_BASE,
        virtual_start: KERNEL_VIRT_BASE,
        mem_size: 2 * elf::PAGE_SIZE,
        flags: 5,
        reserved: 0,
    };
    // SAFETY: `arena_mem` is page-aligned and sized ARENA_SIZE.
    unsafe {
        core::ptr::copy_nonoverlapping(
            map.as_ptr(),
            arena_addr as *mut MemoryDescriptor,
            map.len(),
        );
        core::ptr::write(seg_addr as *mut SegmentRecord, seg);
    }

    let mut info = BootInfo::ZERO;
    info.magic = BOOT_INFO_MAGIC;
    info.abi_version = ABI_VERSION;
    info.size = BOOT_INFO_SIZE as u32;
    info.flags = FLAG_BOOT_VARIANT_VALID;
    info.boot_variant = crate::BOOT_VARIANT_NORMAL;
    info.test_behavior = 0;
    info.memory_map.count = map.len() as u64;
    info.memory_map.entries = arena_addr;
    info.memory_map.descriptor_size = core::mem::size_of::<MemoryDescriptor>() as u64;
    info.memory_map.descriptor_version = 1;
    info.kernel.load_address = TEST_KERNEL_BASE;
    info.kernel.image_size = 2 * elf::PAGE_SIZE;
    info.kernel.image_sha256 = [0xAB; SHA256_SIZE];
    info.kernel.virtual_base = KERNEL_VIRT_BASE;
    info.kernel.entry_phys = TEST_KERNEL_BASE + 0x1000;
    info.kernel.entry = KERNEL_VIRT_BASE + 0x1000;
    info.kernel.stack_top = KERNEL_BOOT_STACK_VIRT_TOP;
    info.kernel.stack_size = elf::KERNEL_STACK_SIZE;
    info.kernel.mapped_pages = (2 + elf::KERNEL_STACK_SIZE / elf::PAGE_SIZE) as u16;
    info.kernel.segments = seg_addr;
    info.stack_phys_base = TEST_STACK_BASE;

    // SAFETY: `handoff_page` is page-aligned and exclusive.
    let info_ref = unsafe {
        let p = handoff_addr as *mut BootInfo;
        core::ptr::write(p, info);
        &mut *p
    };
    assert!(validate(info_ref).is_ok());

    // Overlapping segment array with memory_map descriptor array must fail.
    info_ref.kernel.segments = arena_addr;
    assert_eq!(validate(info_ref).err(), Some(HandoffError::BadSegments));
    info_ref.kernel.segments = seg_addr;

    // A stack-allocated BootInfo outside EfiLoaderData must be rejected by
    // production `validate`.
    let stack_info = *info_ref;
    assert_eq!(
        validate(&stack_info).err(),
        Some(HandoffError::BadMemoryMap)
    );
}

#[test]
fn rejects_missing_conventional_memory() {
    let mut arena = Arena::new(ARENA_SIZE);
    let info = valid_boot_info(&mut arena);
    let map = vec![MemoryDescriptor {
        type_id: MEMORY_TYPE_LOADER_DATA,
        physical_start: 0x1000,
        virtual_start: 0x1000,
        number_of_pages: 0xffff,
        attribute: 0,
    }];
    arena.write_slice(MAP_OFFSET, &map);
    let mut info = info;
    info.memory_map.count = map.len() as u64;
    assert_eq!(
        validate_arena(&arena, &info).err(),
        Some(HandoffError::BadMemoryMap)
    );
}

#[test]
fn rejects_bad_descriptors() {
    let mut arena = Arena::new(ARENA_SIZE);
    let info = valid_boot_info(&mut arena);

    // Zero-page descriptor.
    let mut info_zero = info;
    let map = vec![
        MemoryDescriptor {
            type_id: 7,
            physical_start: 0,
            virtual_start: 0,
            number_of_pages: 0,
            attribute: 0,
        },
        MemoryDescriptor {
            type_id: 7,
            physical_start: 0,
            virtual_start: 0,
            number_of_pages: 0xff,
            attribute: 0,
        },
    ];
    arena.write_slice(MAP_OFFSET, &map);
    info_zero.memory_map.count = map.len() as u64;
    assert_eq!(
        validate_arena(&arena, &info_zero).err(),
        Some(HandoffError::BadDescriptor)
    );

    // Misaligned descriptor start.
    let mut info_mis = info;
    let map = vec![MemoryDescriptor {
        type_id: 7,
        physical_start: 0x800,
        virtual_start: 0x800,
        number_of_pages: 0xff,
        attribute: 0,
    }];
    arena.write_slice(MAP_OFFSET, &map);
    info_mis.memory_map.count = map.len() as u64;
    assert_eq!(
        validate_arena(&arena, &info_mis).err(),
        Some(HandoffError::BadDescriptor)
    );
}

#[test]
fn rejects_acpi_inconsistency() {
    expect_err(
        |i| {
            i.acpi_rsdp_present = 1;
            i.acpi_rsdp = 0;
        },
        HandoffError::BadAcpi,
    );
    expect_err(|i| i.acpi_rsdp = 0x5000, HandoffError::BadAcpi);
}

#[test]
fn accepts_the_unaligned_rsdp_ovmf_actually_reports() {
    // ACPI requires 16-byte alignment only for the legacy search window; an
    // RSDP found through the UEFI configuration table may be anywhere. OVMF
    // reports 0xFB7E014, and rejecting that once failed a real boot with
    // `bad-acpi`.
    let mut arena = Arena::new(ARENA_SIZE);
    let mut info = valid_boot_info(&mut arena);
    info.acpi_rsdp_present = 1;
    info.acpi_rsdp = 0x0fb7_e014;
    assert_eq!(
        info.acpi_rsdp % 16,
        4,
        "the real value is not 16-byte aligned"
    );
    let v = validate_arena(&arena, &info).expect("unaligned configured RSDP is valid");
    assert!(v.acpi_rsdp_present);
}

#[test]
fn rejects_unusable_framebuffer() {
    expect_err(
        |i| {
            i.framebuffer_present = 1;
        },
        HandoffError::BadFramebuffer,
    );
    expect_err(
        |i| {
            i.framebuffer = FramebufferInfo {
                address: 0x1000,
                size: 4096,
                width: 4,
                height: 4,
                stride: 4,
                pixel_format: 0,
                red_mask: 0,
                green_mask: 0,
                blue_mask: 0,
                reserved_pixels: 0,
            };
        },
        HandoffError::BadFramebuffer,
    );
    expect_err(
        |i| {
            i.framebuffer_present = 1;
            i.framebuffer = FramebufferInfo {
                address: 0x1000,
                size: 4096,
                width: 16,
                height: 16,
                stride: 16,
                pixel_format: 0,
                red_mask: 0,
                green_mask: 0,
                blue_mask: 0,
                reserved_pixels: 1,
            };
        },
        HandoffError::BadFramebuffer,
    );
}

#[test]
fn rejects_bad_kernel_image_descriptions() {
    expect_err(|i| i.kernel.image_size = 0, HandoffError::BadKernelImage);
    expect_err(|i| i.kernel.load_address += 1, HandoffError::BadKernelImage);
    expect_err(|i| i.kernel.virtual_base = 0, HandoffError::BadKernelImage);
    expect_err(
        |i| i.kernel.virtual_base = TEST_KERNEL_BASE,
        HandoffError::BadKernelImage,
    );
    expect_err(
        |i| i.kernel.virtual_base = KERNEL_VIRT_BASE + elf::PAGE_SIZE,
        HandoffError::BadKernelImage,
    );
    expect_err(|i| i.kernel.reserved1 = 1, HandoffError::BadKernelImage);
    expect_err(
        |i| i.kernel.image_size = elf::KERNEL_WINDOW_SIZE + elf::PAGE_SIZE,
        HandoffError::BadKernelImage,
    );
}

#[test]
fn rejects_bad_hash() {
    expect_err(
        |i| i.kernel.image_sha256 = [0; SHA256_SIZE],
        HandoffError::BadHash,
    );
}

#[test]
fn rejects_entry_outside_image() {
    expect_err(
        |i| {
            i.kernel.entry = 0;
            i.kernel.entry_phys = 0;
        },
        HandoffError::BadEntry,
    );
    expect_err(
        |i| {
            i.kernel.entry_phys = TEST_KERNEL_BASE + elf::PAGE_SIZE * 3;
            i.kernel.entry = KERNEL_VIRT_BASE + elf::PAGE_SIZE * 3;
        },
        HandoffError::BadEntry,
    );
    // Mismatched virtual vs physical entry point must be rejected.
    expect_err(|i| i.kernel.entry_phys += 1, HandoffError::BadEntry);
    expect_err(|i| i.kernel.entry += 1, HandoffError::BadEntry);
    expect_err(
        |i| i.kernel.entry = i.kernel.entry_phys,
        HandoffError::BadEntry,
    );
}

#[test]
fn rejects_bad_stack() {
    // Wrong virtual stack_top (including v1 physical identity stack_top).
    expect_err(
        |i| i.kernel.stack_top = TEST_STACK_TOP,
        HandoffError::BadStack,
    );
    expect_err(
        |i| i.kernel.stack_top = KERNEL_BOOT_STACK_VIRT_TOP + 16,
        HandoffError::BadStack,
    );
    expect_err(|i| i.kernel.stack_top += 8, HandoffError::BadStack);
    expect_err(|i| i.kernel.stack_size = 4096, HandoffError::BadStack);
    // Unaligned, zero, or out-of-range physical stack base.
    expect_err(|i| i.stack_phys_base = 0, HandoffError::BadStack);
    expect_err(|i| i.stack_phys_base += 16, HandoffError::BadStack);
    // Overlapping physical stack and kernel image must be rejected.
    expect_err(
        |i| {
            i.stack_phys_base = TEST_KERNEL_BASE;
        },
        HandoffError::BadStack,
    );
}

#[test]
fn rejects_underflowing_stack_without_panic() {
    let mut arena = Arena::new(ARENA_SIZE);
    let mut info = valid_boot_info(&mut arena);
    info.kernel.stack_top = 0x10;
    info.kernel.stack_size = 0x1000;
    assert_eq!(
        validate_arena(&arena, &info).err(),
        Some(HandoffError::BadStack)
    );
}

#[test]
fn rejects_bad_segments() {
    expect_err(|i| i.kernel.segments = 0, HandoffError::BadSegments);
    expect_err(|i| i.kernel.mapped_pages = 0, HandoffError::BadSegments);
    expect_err(
        |i| i.kernel.mapped_pages = u16::MAX,
        HandoffError::BadSegments,
    );
    expect_err(
        |i| i.kernel.mapped_pages = i.kernel.mapped_pages.wrapping_add(1),
        HandoffError::BadSegments,
    );
}

#[test]
fn rejects_mismatched_segment_virtual_start() {
    let mut arena = Arena::new(ARENA_SIZE);
    let info = valid_boot_info(&mut arena);
    let seg = (arena.base + SEG_OFFSET) as *mut SegmentRecord;
    // SAFETY: test-owned array; only this test aliases it.
    unsafe { (*seg).virtual_start = TEST_KERNEL_BASE };
    assert_eq!(
        validate_arena(&arena, &info).err(),
        Some(HandoffError::BadSegments)
    );
}

#[test]
fn rejects_non_executable_entry_segment() {
    let mut arena = Arena::new(ARENA_SIZE);
    let info = valid_boot_info(&mut arena);
    let seg = (arena.base + SEG_OFFSET) as *mut SegmentRecord;
    // SAFETY: test-owned array; only this test aliases it.
    unsafe { (*seg).flags = 6 };
    assert_eq!(
        validate_arena(&arena, &info).err(),
        Some(HandoffError::BadEntry)
    );
}

#[test]
fn rejects_overlapping_segment_records() {
    let mut arena = Arena::new(ARENA_SIZE);
    let info = valid_boot_info(&mut arena);
    let seg = (arena.base + SEG_OFFSET) as *mut SegmentRecord;
    // SAFETY: test-owned array; only this test aliases it.
    unsafe {
        *seg.add(1) = SegmentRecord {
            physical_start: TEST_KERNEL_BASE + elf::PAGE_SIZE,
            virtual_start: KERNEL_VIRT_BASE + elf::PAGE_SIZE,
            mem_size: elf::PAGE_SIZE,
            flags: 5,
            reserved: 0,
        };
    }
    assert_eq!(
        validate_arena(&arena, &info).err(),
        Some(HandoffError::BadSegments)
    );
}

#[test]
fn range_lookup_is_strict_about_containment() {
    let mut arena = Arena::new(ARENA_SIZE);
    let _ = valid_boot_info(&mut arena);
    let map = vm_map();
    let mm = MemoryMapInfo {
        count: map.len() as u64,
        entries: arena.base + MAP_OFFSET,
        descriptor_size: core::mem::size_of::<MemoryDescriptor>() as u64,
        descriptor_version: 1,
        key: 0,
    };
    // SAFETY: descriptors are live (leaked) and bounds are valid.
    unsafe {
        // Loader-allocated stack and kernel regions are owned.
        assert!(range_is_owned(&mm, TEST_STACK_BASE, elf::KERNEL_STACK_SIZE));
        assert!(range_is_owned(&mm, TEST_KERNEL_BASE, 0x10_0000));
        // Conventional RAM (type 7) and BootServicesData (type 4) are NOT
        // loader-allocated kernel memory.
        assert!(!range_is_owned(&mm, 0, 4096));
        assert!(!range_is_owned(&mm, 0x0090_0000, 4096));
        assert!(!range_is_owned(&mm, 0x0210_0000, 4096));
        // Straddles the kernel region's end into conventional RAM.
        assert!(!range_is_owned(&mm, TEST_KERNEL_BASE + 0x000f_f000, 0x2000));
        // Overflowing range is rejected, never panics.
        assert!(!range_is_owned(&mm, u64::MAX - 10, 100));
        // Zero length is not an owned range.
        assert!(!range_is_owned(&mm, TEST_KERNEL_BASE, 0));
    }
}

// ---------------------------------------------------------------------------
// Guest-evidence parser rules (shared with xtask; tested where the grammar is).
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum CaseVerdict {
    /// The test passed.
    Pass,
    /// The test failed (assertion or contradiction).
    Fail(String),
    /// No usable evidence for the test.
    Missing(String),
    /// The test appeared more than once where it must appear once.
    Duplicate(String),
    /// Evidence for a test not in the expected list.
    Unexpected(String),
}

/// Parse qualification serial output into a strict per-test verdict list.
///
/// This is a *host-side parser used only by these tests* to exercise the
/// documented grammar. The authoritative parser is `xtask::classify`, which is
/// the one that judges real evidence; keeping a second copy here is deliberate
/// so the grammar has an independent implementation; both use the same
/// `marker::TEST_*_PREFIX` literals, so the format cannot silently diverge.
///
/// Rules (fail closed):
/// * every name in `expected` must appear exactly once as BEGIN and exactly
///   once as PASS or FAIL;
/// * a PASS for a name that also has a FAIL is contradictory → Fail;
/// * a terminal line for a name outside `expected` → Unexpected;
/// * a BEGIN without terminal line → Missing.
pub fn parse_test_log(serial: &str, expected: &[&str]) -> Vec<(String, CaseVerdict)> {
    let mut begins: Vec<String> = Vec::new();
    let mut passes: Vec<String> = Vec::new();
    let mut fails: Vec<String> = Vec::new();
    let mut unexpected: Vec<String> = Vec::new();
    let field = |rest: &str| -> String {
        rest.split_whitespace()
            .next()
            .unwrap_or("<malformed>")
            .to_string()
    };
    for line in serial.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(marker::TEST_BEGIN_PREFIX) {
            begins.push(field(rest));
        } else if let Some(rest) = line.strip_prefix(marker::TEST_PASS_PREFIX) {
            passes.push(field(rest));
        } else if let Some(rest) = line.strip_prefix(marker::TEST_FAIL_PREFIX) {
            fails.push(field(rest));
        }
    }
    let mut out = Vec::new();
    for &name in expected {
        if !begins.iter().any(|b| b == name) && !passes.iter().any(|p| p == name) {
            out.push((name.to_string(), CaseVerdict::Missing("no evidence".into())));
            continue;
        }
        if begins.iter().filter(|b| *b == name).count() > 1 {
            out.push((name.to_string(), CaseVerdict::Duplicate("begin".into())));
            continue;
        }
        if passes.iter().filter(|p| *p == name).count() > 1 {
            out.push((name.to_string(), CaseVerdict::Duplicate("pass".into())));
            continue;
        }
        let pass = passes.iter().any(|p| p == name);
        let fail = fails.iter().any(|f| f == name);
        let verdict = match (pass, fail) {
            (true, true) => CaseVerdict::Fail("contradictory pass+fail".into()),
            (true, false) => CaseVerdict::Pass,
            (false, true) => CaseVerdict::Fail("assertion failed".into()),
            (false, false) => CaseVerdict::Missing("no terminal line".into()),
        };
        out.push((name.to_string(), verdict));
    }
    for p in &passes {
        if !expected.contains(&p.as_str()) {
            unexpected.push(p.clone());
        }
    }
    for u in unexpected {
        out.push((u, CaseVerdict::Unexpected("unknown test".into())));
    }
    out
}

const TWO: [&str; 2] = ["a", "b"];

#[test]
fn parser_accepts_complete_log() {
    let log = format!(
        "{b}a\n{p}a detail=ok\n{b}b\n{p}b detail=ok\n",
        b = marker::TEST_BEGIN_PREFIX,
        p = marker::TEST_PASS_PREFIX
    );
    let v = parse_test_log(&log, &TWO);
    assert_eq!(
        v,
        vec![
            ("a".to_string(), CaseVerdict::Pass),
            ("b".to_string(), CaseVerdict::Pass)
        ]
    );
}

#[test]
fn parser_rejects_contradictory_markers() {
    let log = format!(
        "{b}a\n{p}a detail=ok\n{f}a detail=bad\n{b}b\n{p}b detail=ok\n",
        b = marker::TEST_BEGIN_PREFIX,
        p = marker::TEST_PASS_PREFIX,
        f = marker::TEST_FAIL_PREFIX
    );
    let v = parse_test_log(&log, &TWO);
    assert!(matches!(&v[0].1, CaseVerdict::Fail(m) if m.contains("contradictory")));
}

#[test]
fn parser_rejects_missing_and_duplicate() {
    let log = format!(
        "{b}a\n{p}a detail=ok\n{p}a detail=ok\n",
        b = marker::TEST_BEGIN_PREFIX,
        p = marker::TEST_PASS_PREFIX
    );
    let v = parse_test_log(&log, &TWO);
    assert!(matches!(&v[0].1, CaseVerdict::Duplicate(_)));
    assert!(matches!(&v[1].1, CaseVerdict::Missing(_)));
}

#[test]
fn parser_rejects_unexpected_tests() {
    let log = format!(
        "{b}a\n{p}a detail=ok\n{b}b\n{p}b detail=ok\n{p}c detail=ok\n",
        b = marker::TEST_BEGIN_PREFIX,
        p = marker::TEST_PASS_PREFIX
    );
    let v = parse_test_log(&log, &TWO);
    assert!(v
        .iter()
        .any(|(n, v)| n == "c" && matches!(v, CaseVerdict::Unexpected(_))));
}

#[test]
fn parser_rejects_begin_without_terminal() {
    let log = format!(
        "{b}a\n{b}b\n{p}b detail=ok\n",
        b = marker::TEST_BEGIN_PREFIX,
        p = marker::TEST_PASS_PREFIX
    );
    let v = parse_test_log(&log, &TWO);
    assert!(matches!(&v[0].1, CaseVerdict::Missing(_)));
}

#[test]
fn guest_test_list_is_well_formed() {
    let mut seen = BTreeSet::new();
    for t in marker::GUEST_TESTS {
        assert!(
            t.is_ascii() && !t.contains(char::is_whitespace),
            "bad guest test name"
        );
        assert!(seen.insert(t), "duplicate guest test name");
    }
    assert_eq!(seen.len(), marker::GUEST_TESTS.len());
}

#[test]
fn exit_values_map_to_expected_statuses() {
    assert_eq!((marker::EXIT_TEST_PASS_VALUE << 1) | 1, 33);
    assert_eq!((marker::EXIT_TEST_FAIL_VALUE << 1) | 1, 35);
    assert_eq!((marker::EXIT_PANIC_VALUE << 1) | 1, 63);
    assert_eq!((marker::EXIT_INJECT_OK_VALUE << 1) | 1, 37);
    assert_eq!((marker::EXIT_INJECT_FAIL_VALUE << 1) | 1, 39);
    assert_eq!((marker::EXIT_BEHAVIOR_FAIL_VALUE << 1) | 1, 41);
}

#[test]
fn memory_type_numbers_match_the_specification() {
    // These values are the wire format between firmware and the kernel. They
    // were once numbered one higher than the specification (EfiLoaderData was
    // called 4, which is EfiBootServicesData), and every real boot was then
    // rejected with `bad-memory-map`. Pin them against the spec's ordering.
    assert_eq!(crate::validate::MEMORY_TYPE_LOADER_DATA, 2);
    assert_eq!(crate::validate::MEMORY_TYPE_CONVENTIONAL, 7);
}
