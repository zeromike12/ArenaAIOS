#![no_std]
#![no_main]

// P00-E INFRASTRUCTURE FIXTURE — success case. NOT the ArenaOS kernel.
//
// Boots under OVMF, writes an exact serial marker, then signals QEMU via
// isa-debug-exit(0x10) -> exit status 33. The runner asserts marker + status.

#[path = "../common.rs"]
mod common;

#[export_name = "efi_main"]
pub extern "efiapi" fn efi_main(
    _image_handle: *mut core::ffi::c_void,
    system_table: *mut core::ffi::c_void,
) -> usize {
    common::serial_init();
    if system_table.is_null() {
        common::serial_print("P00E-FIXTURE-FAIL null-system-table\n");
        common::debug_exit(common::EXIT_FAILURE_VALUE);
    }
    common::serial_print("P00E-FIXTURE-PASS case=success\n");
    common::debug_exit(common::EXIT_SUCCESS_VALUE)
}
