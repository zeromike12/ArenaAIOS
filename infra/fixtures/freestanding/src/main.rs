#![no_std]
#![no_main]

// P00-E INFRASTRUCTURE FIXTURE — NOT the ArenaOS kernel.
//
// Purpose: prove that the pinned toolchain can produce a freestanding
// x86_64-unknown-none ELF that links and contains a valid entry symbol.
// CI only builds and inspects this binary (readelf); it is never executed.

#[no_mangle]
pub extern "C" fn _start() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
