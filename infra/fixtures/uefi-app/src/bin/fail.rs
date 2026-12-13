#![no_std]
#![no_main]

// P00-E INFRASTRUCTURE FIXTURE — intentional failure case. NOT the ArenaOS kernel.
//
// Proves that a genuine guest failure is detected as non-pass: the fixture
// signals isa-debug-exit(0x11) -> QEMU exit status 35, which the runner must
// classify as FAILED (a PASS classification here would be a test bug).

#[path = "../common.rs"]
mod common;

#[export_name = "efi_main"]
pub extern "efiapi" fn efi_main(
    _image_handle: *mut core::ffi::c_void,
    _system_table: *mut core::ffi::c_void,
) -> usize {
    common::serial_init();
    common::serial_print("P00E-FIXTURE-FAIL case=fail\n");
    common::debug_exit(common::EXIT_FAILURE_VALUE)
}
