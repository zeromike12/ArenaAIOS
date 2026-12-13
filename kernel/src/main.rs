#![no_std]
#![no_main]

use arena_boot_abi::{BootInfo, FLAG_FRAMEBUFFER_VALID};
use core::{panic::PanicInfo, ptr};

const DEBUG_EXIT_PORT:u16=0xf4;

#[no_mangle]
pub extern "C" fn kernel_entry(info:*const BootInfo)->! {
    serial_init();
    serial("ARENA-KERNEL entry post_exit_boot_services=true\n");
    if info.is_null() || (info as usize) % core::mem::align_of::<BootInfo>() != 0 {
        serial("ARENA-KERNEL HANDOFF_REJECT pointer\n"); test_exit(0x11)
    }
    // SAFETY: loader contract passes a page-resident BootInfo pointer in identity-mapped RAM.
    // It remains valid until the kernel introduces page-table ownership in P02.
    let handoff=unsafe{ptr::read(info)};
    if let Err(e)=handoff.validate() {
        serial("ARENA-KERNEL HANDOFF_REJECT invariant\n");
        match e { arena_boot_abi::BootInfoError::Version=>serial("ARENA-KERNEL HANDOFF_REJECT version\n"),
            arena_boot_abi::BootInfoError::Size=>serial("ARENA-KERNEL HANDOFF_REJECT size\n"), _=>serial("ARENA-KERNEL HANDOFF_REJECT fields\n") }
        #[cfg(feature="test-malformed-handoff")] test_exit(0x11);
        halt()
    }
    if !validate_memory_map(&handoff) { serial("ARENA-KERNEL HANDOFF_REJECT memory_map\n"); test_exit(0x11) }
    serial("ARENA-KERNEL HANDOFF_VALID version=1\n");
    serial("ARENA-KERNEL MEMORY_MAP_VALID\n");
    if handoff.flags & FLAG_FRAMEBUFFER_VALID != 0 { serial("ARENA-KERNEL FRAMEBUFFER_VALID\n"); }
    else { serial("ARENA-KERNEL FRAMEBUFFER_UNAVAILABLE\n"); }
    serial("ARENA-KERNEL normal_boot=ready\n");
    #[cfg(feature="test-failure")] { serial("ARENA-KERNEL TEST_FAIL intentional\n");test_exit(0x11); }
    #[cfg(feature="test-panic")] panic!("deliberate P00 guest panic");
    #[cfg(feature="test-hang")] { serial("ARENA-KERNEL TEST_HANG entered\n");loop{core::hint::spin_loop()} }
    #[cfg(feature="test-guest")] { serial("ARENA-KERNEL TEST_PASS\n");test_exit(0x10); }
    loop { unsafe{core::arch::asm!("hlt",options(nomem,nostack))} }
}

fn validate_memory_map(info:&BootInfo)->bool {
    if info.memory_map==0 || info.memory_map_size>16*1024*1024 || info.memory_descriptor_size<40 {return false}
    let count=info.memory_map_size/(info.memory_descriptor_size as u64);
    if count==0 || count>65536 {return false}
    for n in 0..count {
        let p=(info.memory_map as usize).checked_add((n*info.memory_descriptor_size as u64) as usize);
        let Some(p)=p else{return false};
        // UEFI descriptor prefix: type, pad, physical start, virtual start, pages, attributes.
        // SAFETY: map range/stride were validated above; each descriptor is at least 40 bytes.
        let d=unsafe{ptr::read_unaligned(p as *const MemoryDescriptorPrefix)};
        if d.pages==0 || d.pages.checked_mul(4096).and_then(|n|d.physical_start.checked_add(n)).is_none(){return false}
    }
    true
}
#[repr(C)]#[derive(Clone,Copy)]struct MemoryDescriptorPrefix{kind:u32,_pad:u32,physical_start:u64,virtual_start:u64,pages:u64,attributes:u64}

fn serial_init(){unsafe{outb(0x3f9,0);outb(0x3fb,0x80);outb(0x3f8,1);outb(0x3f9,0);outb(0x3fb,3);outb(0x3fa,0xc7);outb(0x3fc,0x0b)}}
fn serial(s:&str){for &b in s.as_bytes(){unsafe{outb(0x3f8,b)}}}
unsafe fn outb(port:u16,value:u8){core::arch::asm!("out dx, al",in("dx")port,in("al")value,options(nomem,nostack,preserves_flags));}
fn test_exit(value:u8)->! {
    #[cfg(any(feature="test-guest",feature="test-failure",feature="test-panic",feature="test-malformed-handoff"))]
    unsafe{outb(DEBUG_EXIT_PORT,value)};
    #[cfg(not(any(feature="test-guest",feature="test-failure",feature="test-panic",feature="test-malformed-handoff")))]
    {let _=value;}
    halt()
}
fn halt()->!{loop{unsafe{core::arch::asm!("cli; hlt",options(nomem,nostack))}}}
#[panic_handler]fn panic(_: &PanicInfo)->!{serial("ARENA-KERNEL PANIC\n");test_exit(0x1f)}
