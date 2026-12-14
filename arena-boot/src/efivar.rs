//! Minimal UEFI (2.x) definitions used by the ArenaOS loader.
//!
//! Hand-written instead of an external crate: the loader needs six boot
//! services and two protocols, and an audited 200-line FFI surface is easier
//! to review than a general-purpose dependency tree. Structure layouts follow
//! the UEFI 2.10 specification, Table 4 (`EFI_BOOT_SERVICES`) and the GOP /
//! configuration-table definitions; the offsets the loader relies on are
//! pinned by compile-time assertions below, so an ordering mistake is a build
//! error rather than a boot-time fault.
//!
//! Conventions: `EfiStatus` is `usize` (UEFI `EFI_STATUS`); success is 0 and
//! error codes have the most significant bit set.

#![allow(non_snake_case)]

/// Page size used by UEFI `AllocatePages`.
pub const EFI_PAGE_SIZE: u64 = 4096;

/// `EFI_SUCCESS`.
pub const EFI_SUCCESS: usize = 0;
/// Highest bit of `EFI_STATUS` marks an error.
pub const EFI_ERROR_BIT: usize = 1 << (usize::BITS - 1);
/// `EFI_INVALID_PARAMETER` (code 2), typically a stale memory-map key here.
pub const EFI_INVALID_PARAMETER: usize = EFI_ERROR_BIT | 2;
/// `EFI_BUFFER_TOO_SMALL` (code 5).
pub const EFI_BUFFER_TOO_SMALL: usize = EFI_ERROR_BIT | 5;
/// `EFI_NOT_FOUND` (code 14).
pub const EFI_NOT_FOUND: usize = EFI_ERROR_BIT | 14;

/// `EFI_SYSTEM_TABLE` signature (`"IBI SYST"`).
pub const SYSTEM_TABLE_SIGNATURE: u64 = 0x5453_5953_2049_4249;

// `EFI_MEMORY_TYPE`, in the order the specification defines it. The values
// matter: they are what `AllocatePages` stores and what the memory map
// reports, and an off-by-one here silently changes the owner of a page. The
// comment on each line is the specification's name so the numbering can be
// checked at a glance.

/// `EfiReservedMemoryType`.
pub const EFI_RESERVED_MEMORY: u32 = 0;
/// `EfiLoaderCode`.
pub const EFI_LOADER_CODE: u32 = 1;
/// `EfiLoaderData` — the type the loader allocates its own pages as.
pub const EFI_LOADER_DATA: u32 = 2;
/// `EfiBootServicesCode` — boot-services/driver code; reclaimable.
pub const EFI_BOOT_SERVICES_CODE: u32 = 3;
/// `EfiBootServicesData` — boot-services/driver data; reclaimable.
pub const EFI_BOOT_SERVICES_DATA: u32 = 4;
/// `EfiRuntimeServicesCode`.
pub const EFI_RUNTIME_SERVICES_CODE: u32 = 5;
/// `EfiRuntimeServicesData`.
pub const EFI_RUNTIME_SERVICES_DATA: u32 = 6;
/// `EfiConventionalMemory` — free memory.
pub const EFI_CONVENTIONAL_MEMORY: u32 = 7;
/// `EfiUnusableMemory`.
pub const EFI_UNUSABLE_MEMORY: u32 = 8;
/// `EfiACPIReclaimMemory`.
pub const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
/// `EfiACPIMemoryNVS`.
pub const EFI_ACPI_MEMORY_NVS: u32 = 10;

/// `EFI_ALLOCATE_TYPE`.AllocateAddress.
pub const ALLOCATE_ADDRESS: u32 = 2;

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL` GUID {9042A9DE-23DC-4A38-96FB-7ADED080516A}.
pub const GRAPHICS_OUTPUT_PROTOCOL_GUID: Guid = Guid {
    data1: 0x9042_a9de,
    data2: 0x23dc,
    data3: 0x4a38,
    data4: [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
};

/// ACPI 2.0+ RSDP configuration-table GUID
/// {8868E871-E4F1-11D3-BC22-0080C73C8881}.
pub const ACPI_20_TABLE_GUID: Guid = Guid {
    data1: 0x8868_e871,
    data2: 0xe4f1,
    data3: 0x11d3,
    data4: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
};

/// ACPI 1.0 RSDP configuration-table GUID
/// {EB9D2D30-2D88-11D3-9A16-0090273FC14D}.
pub const ACPI_10_TABLE_GUID: Guid = Guid {
    data1: 0xeb9d_2d30,
    data2: 0x2d88,
    data3: 0x11d3,
    data4: [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
};

/// UEFI `EFI_GUID`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// `EFI_TABLE_HEADER`.
#[repr(C)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

/// `EFI_MEMORY_DESCRIPTOR` as reported by firmware (fields match
/// `arena_abi::handoff::MemoryDescriptor`, duplicated here so the loader can
/// pass the firmware buffer straight through without translation).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EfiMemoryDescriptor {
    pub type_id: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

/// `EFI_SYSTEM_TABLE` (only the fields the loader reads).
#[repr(C)]
pub struct SystemTable {
    pub hdr: TableHeader,
    pub firmware_vendor: *mut u16,
    pub firmware_revision: u32,
    pub console_in_handle: *mut core::ffi::c_void,
    pub con_in: *mut core::ffi::c_void,
    pub console_out_handle: *mut core::ffi::c_void,
    pub con_out: *mut core::ffi::c_void,
    pub standard_error_handle: *mut core::ffi::c_void,
    pub std_err: *mut core::ffi::c_void,
    pub runtime_services: *mut core::ffi::c_void,
    pub boot_services: *mut BootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *mut ConfigurationTable,
}

/// `EFI_CONFIGURATION_TABLE`.
#[repr(C)]
pub struct ConfigurationTable {
    pub vendor_guid: Guid,
    pub vendor_table: *mut core::ffi::c_void,
}

/// The subset of `EFI_BOOT_SERVICES` the loader uses, in specification order.
///
/// Fields the loader never calls are still present because their position is
/// part of the ABI; they are typed as opaque pointers. Offsets of the called
/// members are pinned by assertions at the bottom of this module.
#[repr(C)]
pub struct BootServices {
    pub hdr: TableHeader,
    pub raise_tpl: *mut core::ffi::c_void,
    pub restore_tpl: *mut core::ffi::c_void,
    pub allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> usize,
    pub free_pages: unsafe extern "efiapi" fn(u64, usize) -> usize,
    pub get_memory_map: unsafe extern "efiapi" fn(
        *mut usize,
        *mut EfiMemoryDescriptor,
        *mut usize,
        *mut usize,
        *mut u32,
    ) -> usize,
    pub allocate_pool: *mut core::ffi::c_void,
    pub free_pool: *mut core::ffi::c_void,
    pub create_event: *mut core::ffi::c_void,
    pub set_timer: *mut core::ffi::c_void,
    pub wait_for_event: *mut core::ffi::c_void,
    pub signal_event: *mut core::ffi::c_void,
    pub close_event: *mut core::ffi::c_void,
    pub check_event: *mut core::ffi::c_void,
    pub install_protocol_interface: *mut core::ffi::c_void,
    pub reinstall_protocol_interface: *mut core::ffi::c_void,
    pub uninstall_protocol_interface: *mut core::ffi::c_void,
    pub handle_protocol: unsafe extern "efiapi" fn(
        *mut core::ffi::c_void,
        *const Guid,
        *mut *mut core::ffi::c_void,
    ) -> usize,
    pub reserved: *mut core::ffi::c_void,
    pub register_protocol_notify: *mut core::ffi::c_void,
    pub locate_handle: *mut core::ffi::c_void,
    pub locate_device_path: *mut core::ffi::c_void,
    pub install_configuration_table: *mut core::ffi::c_void,
    pub load_image: *mut core::ffi::c_void,
    pub start_image: *mut core::ffi::c_void,
    pub exit: *mut core::ffi::c_void,
    pub unload_image: *mut core::ffi::c_void,
    pub exit_boot_services: unsafe extern "efiapi" fn(*mut core::ffi::c_void, usize) -> usize,
    pub get_next_monotonic_count: *mut core::ffi::c_void,
    pub stall: *mut core::ffi::c_void,
    pub set_watchdog_timer: unsafe extern "efiapi" fn(u32, u32, usize, *mut u16) -> usize,
    pub connect_controller: *mut core::ffi::c_void,
    pub disconnect_controller: *mut core::ffi::c_void,
    pub open_protocol: *mut core::ffi::c_void,
    pub close_protocol: *mut core::ffi::c_void,
    pub open_protocol_information: *mut core::ffi::c_void,
    pub protocols_per_handle: *mut core::ffi::c_void,
    pub locate_handle_buffer: *mut core::ffi::c_void,
    pub locate_protocol: unsafe extern "efiapi" fn(
        *const Guid,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> usize,
    pub install_multiple_protocol_interfaces: *mut core::ffi::c_void,
    pub uninstall_multiple_protocol_interfaces: *mut core::ffi::c_void,
    pub calculate_crc32: *mut core::ffi::c_void,
    pub copy_mem: *mut core::ffi::c_void,
    pub set_mem: *mut core::ffi::c_void,
    pub create_event_ex: *mut core::ffi::c_void,
}

// These offsets are the UEFI 2.10 specification layout. If a field above is
// reordered or mistyped, one of these assertions fails to compile.
const _: () = assert!(core::mem::offset_of!(BootServices, hdr) == 0);
const _: () = assert!(core::mem::offset_of!(BootServices, allocate_pages) == 40);
const _: () = assert!(core::mem::offset_of!(BootServices, get_memory_map) == 56);
const _: () = assert!(core::mem::offset_of!(BootServices, exit_boot_services) == 232);
const _: () = assert!(core::mem::offset_of!(BootServices, stall) == 248);
const _: () = assert!(core::mem::offset_of!(BootServices, set_watchdog_timer) == 256);
const _: () = assert!(core::mem::offset_of!(BootServices, locate_protocol) == 320);
const _: () = assert!(core::mem::offset_of!(SystemTable, boot_services) == 96);
// EFI_SYSTEM_TABLE: Hdr(24) + FirmwareVendor(8) + FirmwareRevision(4+4 pad) =
// 40, then eight pointers (40..104), BootServices at 96, then
// NumberOfTableEntries (usize, 8) at 104 and ConfigurationTable at 112.
const _: () = assert!(core::mem::offset_of!(SystemTable, configuration_table) == 112);

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE`.
#[repr(C)]
pub struct GraphicsOutputProtocolMode {
    pub max_mode: u32,
    pub mode: u32,
    pub info: *mut GraphicsOutputModeInformation,
    pub size_of_info: usize,
    pub frame_buffer_base: u64,
    pub frame_buffer_size: usize,
}

/// `EFI_GRAPHICS_OUTPUT_MODE_INFORMATION`.
#[repr(C)]
pub struct GraphicsOutputModeInformation {
    pub version: u32,
    pub horizontal_resolution: u32,
    pub vertical_resolution: u32,
    pub pixel_format: u32,
    pub pixel_information: PixelBitmask,
    pub pixels_per_scan_line: u32,
}

/// `EFI_PIXEL_BITMASK`.
#[repr(C)]
pub struct PixelBitmask {
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
    pub reserved_mask: u32,
}

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL` (only `mode` is used).
#[repr(C)]
pub struct GraphicsOutputProtocol {
    pub query_mode: *mut core::ffi::c_void,
    pub set_mode: *mut core::ffi::c_void,
    pub blt: *mut core::ffi::c_void,
    pub mode: *mut GraphicsOutputProtocolMode,
}

/// `EFI_LOADED_IMAGE_PROTOCOL`, only the fields the loader reads.
///
/// `ImageBase`/`ImageSize` describe where firmware placed this very loader;
/// the loader uses them to explain a reservation conflict with itself.
#[repr(C)]
pub struct LoadedImageProtocol {
    pub revision: u32,
    pub parent_handle: *mut core::ffi::c_void,
    pub system_table: *mut core::ffi::c_void,
    pub device_handle: *mut core::ffi::c_void,
    pub file_path: *mut core::ffi::c_void,
    pub reserved: *mut core::ffi::c_void,
    pub load_options_size: u32,
    pub load_options: *mut core::ffi::c_void,
    pub image_base: u64,
    pub image_size: usize,
}

/// `EFI_LOADED_IMAGE_PROTOCOL` GUID `{5B1B31A1-9562-11d2-8E3F-00A0C969723B}`.
pub const LOADED_IMAGE_PROTOCOL_GUID: Guid = Guid {
    data1: 0x5b1b_31a1,
    data2: 0x9562,
    data3: 0x11d2,
    data4: [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

// Layout, x86-64: Revision u32 (+4 pad), then six 8-byte fields, then
// LoadOptionsSize u32 (+4 pad), then LoadOptions/ImageBase/ImageSize.
// ImageBase is at 64 and the struct is 80 bytes.
const _: () = assert!(core::mem::size_of::<LoadedImageProtocol>() == 80);
const _: () = assert!(core::mem::offset_of!(LoadedImageProtocol, image_base) == 64);
const _: () = assert!(core::mem::offset_of!(LoadedImageProtocol, image_size) == 72);
const _: () = assert!(core::mem::size_of::<EfiMemoryDescriptor>() == 40);
const _: () = assert!(core::mem::size_of::<ConfigurationTable>() == 24);
const _: () = assert!(core::mem::size_of::<GraphicsOutputModeInformation>() == 36);
const _: () = assert!(core::mem::size_of::<GraphicsOutputProtocolMode>() == 40);
const _: () = assert!(core::mem::size_of::<GraphicsOutputProtocol>() == 32);
const _: () = assert!(core::mem::offset_of!(GraphicsOutputProtocol, mode) == 24);
const _: () = assert!(core::mem::offset_of!(GraphicsOutputProtocolMode, frame_buffer_base) == 24);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_table_signature_spells_ibi_syst_little_endian() {
        // UEFI stores the signature as the bytes "IBI SYST" in memory, and
        // x86-64 reads the first byte into the least significant position.
        // Checking the value only against a magic number is how this was once
        // wrong by two byte positions ("UIBISYST"), so the test compares the
        // *bytes* a firmware would place there.
        assert_eq!(SYSTEM_TABLE_SIGNATURE.to_le_bytes(), *b"IBI SYST");
    }
}
