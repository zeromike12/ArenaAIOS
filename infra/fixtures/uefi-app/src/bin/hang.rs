#![no_std]
#![no_main]

// P00-E INFRASTRUCTURE FIXTURE — hang case. NOT the ArenaOS kernel.
//
// Prints a marker and spins forever, never signaling isa-debug-exit. The
// runner must kill it at the bounded timeout and classify TIMEOUT (non-pass).

#[path = "../common.rs"]
mod common;

#[export_name = "efi_main"]
pub extern "efiapi" fn efi_main(
    _image_handle: *mut core::ffi::c_void,
    _system_table: *mut core::ffi::c_void,
) -> usize {
    common::serial_init();
    common::serial_print("P00E-FIXTURE-HANG case=hang\n");
    loop {
        core::hint::spin_loop();
    }
}
