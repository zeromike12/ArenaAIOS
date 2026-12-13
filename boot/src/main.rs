#![no_std]
#![no_main]

use arena_boot_abi::{BootInfo, FLAG_FRAMEBUFFER_VALID, HANDOFF_MAGIC, HANDOFF_VERSION};
use core::{ffi::c_void, panic::PanicInfo, ptr};

const PAGE: usize = 4096;
const EFI_LOADER_DATA: u32 = 2;
const ALLOCATE_ANY_PAGES: u32 = 0;
const ALLOCATE_ADDRESS: u32 = 2;
const EFI_INVALID_PARAMETER: usize = (1usize << (usize::BITS - 1)) | 2;
const MEMORY_MAP_CAPACITY: usize = 256 * 1024;
const STACK_PAGES: usize = 64;
const HANDOFF_PAGES: usize = 1;
const ELF_PATH: [u16; 15] = [b'\' as u16,b'k' as u16,b'e' as u16,b'r' as u16,b'n' as u16,b'e' as u16,b'l' as u16,b'.' as u16,b'e' as u16,b'l' as u16,b'f' as u16,0,0,0,0];
const LOADED_IMAGE_GUID: Guid = Guid::new(0x5b1b31a1,0x9562,0x11d2,[0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b]);
const SIMPLE_FS_GUID: Guid = Guid::new(0x964e5b22,0x6459,0x11d2,[0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b]);
const GOP_GUID: Guid = Guid::new(0x9042a9de,0x23dc,0x4a38,[0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a]);
const FILE_INFO_GUID: Guid = Guid::new(0x09576e92,0x6d3f,0x11d2,[0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b]);

#[repr(C)] #[derive(Clone,Copy)] struct Guid { a:u32,b:u16,c:u16,d:[u8;8] }
impl Guid { const fn new(a:u32,b:u16,c:u16,d:[u8;8])->Self{Self{a,b,c,d}} }
#[repr(C)] struct TableHeader { signature:u64, revision:u32, header_size:u32, crc32:u32, reserved:u32 }
#[repr(C)] struct SystemTable {
    hdr:TableHeader, firmware_vendor:*mut u16, firmware_revision:u32,
    console_in_handle:Handle, con_in:*mut c_void, console_out_handle:Handle, con_out:*mut c_void,
    stderr_handle:Handle, std_err:*mut c_void, runtime_services:*mut c_void,
    boot_services:*mut BootServices, table_entries:usize, configuration_table:*mut c_void,
}
type Handle=*mut c_void; type Status=usize;
#[repr(C)] struct BootServices {
    hdr:TableHeader,
    raise_tpl:usize, restore_tpl:usize,
    allocate_pages:unsafe extern "efiapi" fn(u32,u32,usize,*mut u64)->Status,
    free_pages:usize,
    get_memory_map:unsafe extern "efiapi" fn(*mut usize,*mut c_void,*mut usize,*mut usize,*mut u32)->Status,
    allocate_pool:unsafe extern "efiapi" fn(u32,usize,*mut *mut c_void)->Status,
    free_pool:usize, create_event:usize,set_timer:usize,wait_for_event:usize,signal_event:usize,close_event:usize,check_event:usize,
    install_protocol_interface:usize,reinstall_protocol_interface:usize,uninstall_protocol_interface:usize,
    handle_protocol:unsafe extern "efiapi" fn(Handle,*const Guid,*mut *mut c_void)->Status,
    reserved:usize,register_protocol_notify:usize,locate_handle:usize,locate_device_path:usize,install_configuration_table:usize,
    load_image:usize,start_image:usize,exit:usize,unload_image:usize,
    exit_boot_services:unsafe extern "efiapi" fn(Handle,usize)->Status,
    get_next_monotonic_count:usize,stall:usize,set_watchdog_timer:usize,connect_controller:usize,disconnect_controller:usize,
    open_protocol:usize,close_protocol:usize,open_protocol_information:usize,protocols_per_handle:usize,locate_handle_buffer:usize,
    locate_protocol:unsafe extern "efiapi" fn(*const Guid,*mut c_void,*mut *mut c_void)->Status,
    install_multiple_protocol_interfaces:usize,uninstall_multiple_protocol_interfaces:usize,calculate_crc32:usize,copy_mem:usize,set_mem:usize,create_event_ex:usize,
}
#[repr(C)] struct LoadedImage { revision:u32,parent:Handle,system_table:*mut SystemTable,device:Handle,file_path:*mut c_void,reserved:*mut c_void,options_size:u32,options:*mut c_void,image_base:*mut c_void,image_size:u64,code_type:u32,data_type:u32,unload:usize }
#[repr(C)] struct SimpleFs { revision:u64, open_volume:unsafe extern "efiapi" fn(*mut SimpleFs,*mut *mut FileProtocol)->Status }
#[repr(C)] struct FileProtocol {
    revision:u64,
    open:unsafe extern "efiapi" fn(*mut FileProtocol,*mut *mut FileProtocol,*const u16,u64,u64)->Status,
    close:unsafe extern "efiapi" fn(*mut FileProtocol)->Status,
    delete:usize,
    read:unsafe extern "efiapi" fn(*mut FileProtocol,*mut usize,*mut c_void)->Status,
    write:usize,get_position:usize,set_position:usize,
    get_info:unsafe extern "efiapi" fn(*mut FileProtocol,*const Guid,*mut usize,*mut c_void)->Status,
    set_info:usize,flush:usize,read_ex:usize,write_ex:usize,flush_ex:usize,
}
#[repr(C)] struct FileInfo { size:u64,file_size:u64,physical_size:u64,create_time:[u8;16],last_access_time:[u8;16],modification_time:[u8;16],attribute:u64 }
#[repr(C)] struct Gop { query_mode:usize,set_mode:usize,blt:usize,mode:*mut GopMode }
#[repr(C)] struct GopMode { max_mode:u32,mode:u32,info:*mut GopInfo,info_size:usize,framebuffer_base:u64,framebuffer_size:usize }
#[repr(C)] struct GopInfo { version:u32,width:u32,height:u32,pixel_format:u32,pixel_info:[u32;4],pixels_per_scan_line:u32 }
#[repr(C)] struct ElfHeader { ident:[u8;16],kind:u16,machine:u16,version:u32,entry:u64,phoff:u64,shoff:u64,flags:u32,ehsize:u16,phentsize:u16,phnum:u16,shentsize:u16,shnum:u16,shstrndx:u16 }
#[repr(C)] #[derive(Clone,Copy)] struct ProgramHeader { kind:u32,flags:u32,offset:u64,vaddr:u64,paddr:u64,filesz:u64,memsz:u64,align:u64 }

#[no_mangle]
pub extern "efiapi" fn efi_main(image:Handle, st:*mut SystemTable)->Status {
    unsafe { serial_init(); }
    if st.is_null() { fail("BOOT FAIL null system table\n"); }
    let bs=unsafe{(*st).boot_services}; if bs.is_null(){fail("BOOT FAIL null boot services\n")}
    say("ARENA-BOOT start\n");
    let kernel=unsafe{load_kernel(image,bs)};
    let stack=unsafe{alloc_pages(bs,ALLOCATE_ANY_PAGES,STACK_PAGES,0)};
    let info_page=unsafe{alloc_pages(bs,ALLOCATE_ANY_PAGES,HANDOFF_PAGES,0)};
    let mmap=unsafe{alloc_pages(bs,ALLOCATE_ANY_PAGES,MEMORY_MAP_CAPACITY/PAGE,0)};
    let mut info=BootInfo {magic:HANDOFF_MAGIC,version:HANDOFF_VERSION,size:BootInfo::ABI_SIZE as u32,flags:0,
        memory_map:mmap,memory_map_size:0,memory_descriptor_size:0,memory_descriptor_version:0,
        framebuffer_base:0,framebuffer_size:0,framebuffer_width:0,framebuffer_height:0,framebuffer_stride:0,framebuffer_format:0};
    unsafe{capture_gop(bs,&mut info)};
    #[cfg(feature="test-malformed-handoff")] { info.version=HANDOFF_VERSION+1; }
    unsafe { ptr::write(info_page as *mut BootInfo,info); }
    // The map buffer and every handoff object are allocated before ExitBootServices.
    // A stale key retry performs no intervening allocation or firmware calls.
    let (map_size,desc_size,desc_version)=unsafe{exit_with_retry(bs,image,mmap)};
    let info_ptr=info_page as *mut BootInfo;
    unsafe {
        (*info_ptr).memory_map_size=map_size as u64;
        (*info_ptr).memory_descriptor_size=desc_size as u32;
        (*info_ptr).memory_descriptor_version=desc_version;
    }
    // EBS succeeded. No UEFI boot-service calls are permitted from here.
    unsafe { core::arch::asm!("cli", options(nomem,nostack)); }
    say("ARENA-BOOT services-exited\n");
    let top=stack+(STACK_PAGES*PAGE) as u64;
    say("ARENA-BOOT transfer\n");
    // SAFETY: ELF entry and handoff are validated resident identity-mapped physical addresses;
    // stack is a 16-byte aligned loader-owned page allocation. We establish SysV entry alignment,
    // pass BootInfo in RDI, and never return. Interrupts are disabled.
    unsafe { core::arch::asm!("mov rsp, {stack}","and rsp, -16","sub rsp, 8","mov qword ptr [rsp], 0","mov rdi, {info}","jmp {entry}",
        stack=in(reg) top, info=in(reg) info_ptr as u64, entry=in(reg) kernel, options(noreturn)); }
}

unsafe fn load_kernel(image:Handle,bs:*mut BootServices)->u64 {
    let mut raw=ptr::null_mut();
    if ((*bs).handle_protocol)(image,&LOADED_IMAGE_GUID,&mut raw)!=0 || raw.is_null(){fail("BOOT FAIL loaded-image protocol\n")}
    let loaded=raw as *mut LoadedImage;
    let mut fsraw=ptr::null_mut();
    if ((*bs).handle_protocol)((*loaded).device,&SIMPLE_FS_GUID,&mut fsraw)!=0 || fsraw.is_null(){fail("BOOT FAIL filesystem protocol\n")}
    let mut root=ptr::null_mut(); if ((*(fsraw as *mut SimpleFs)).open_volume)(fsraw as *mut SimpleFs,&mut root)!=0 || root.is_null(){fail("BOOT FAIL volume open\n")}
    let mut file=ptr::null_mut();
    if ((*root).open)(root,&mut file,ELF_PATH.as_ptr(),1,0)!=0 || file.is_null(){fail("BOOT FAIL kernel.elf missing\n")}
    let mut info_len=0usize; let mut dummy=ptr::null_mut();
    let _=(((*file).get_info)(file,&FILE_INFO_GUID,&mut info_len,dummy));
    if info_len<core::mem::size_of::<FileInfo>() || info_len>4096 {fail("BOOT FAIL invalid ELF file info\n")}
    let mut infobuf=ptr::null_mut(); if ((*bs).allocate_pool)(EFI_LOADER_DATA,info_len,&mut infobuf)!=0 || infobuf.is_null(){fail("BOOT FAIL file-info allocation\n")}
    if ((*file).get_info)(file,&FILE_INFO_GUID,&mut info_len,infobuf)!=0 {fail("BOOT FAIL file-info read\n")}
    let file_len=(*(infobuf as *const FileInfo)).file_size as usize;
    if file_len<core::mem::size_of::<ElfHeader>() || file_len>64*1024*1024 {fail("BOOT FAIL kernel ELF size\n")}
    let mut bytes=ptr::null_mut(); if ((*bs).allocate_pool)(EFI_LOADER_DATA,file_len,&mut bytes)!=0 || bytes.is_null(){fail("BOOT FAIL ELF allocation\n")}
    let mut got=file_len; if ((*file).read)(file,&mut got,bytes)!=0 || got!=file_len {fail("BOOT FAIL ELF read\n")}
    let h=&*(bytes as *const ElfHeader);
    if &h.ident[0..7]!=b"\x7fELF\x02\x01\x01" || h.kind!=2 || h.machine!=62 || h.phentsize as usize!=core::mem::size_of::<ProgramHeader>() {fail("BOOT FAIL unsupported ELF\n")}
    let phoff=h.phoff as usize; let phbytes=(h.phnum as usize).checked_mul(h.phentsize as usize).unwrap_or(usize::MAX);
    if phoff.checked_add(phbytes).filter(|&x|x<=file_len).is_none() || h.phnum==0 {fail("BOOT FAIL ELF program table\n")}
    let mut entry_ok=false;
    for i in 0..h.phnum as usize {
        let p=ptr::read_unaligned((bytes as *const u8).add(phoff + i*core::mem::size_of::<ProgramHeader>()) as *const ProgramHeader);
        if p.kind!=1 {continue}
        if p.memsz<p.filesz || p.memsz==0 || p.memsz>64*1024*1024
            || p.offset.checked_add(p.filesz).filter(|&x|x<=file_len as u64).is_none()
            || p.vaddr<0x10_0000 || p.vaddr>=0x1_0000_0000 || p.vaddr%PAGE as u64!=0
            || p.flags&!7!=0 || p.flags&3==3 {fail("BOOT FAIL invalid ELF load segment\n")}
        let start=p.vaddr; let end=match start.checked_add(p.memsz){Some(v)=>v,None=>fail("BOOT FAIL ELF address overflow\n")};
        let page_end=match end.checked_add(PAGE as u64-1){Some(v)=>v&!((PAGE as u64)-1),None=>fail("BOOT FAIL ELF segment rounding\n")};
        let pages=((page_end-start)/PAGE as u64) as usize;
        let _physical=alloc_pages(bs,ALLOCATE_ADDRESS,pages,start);
        ptr::copy_nonoverlapping((bytes as *const u8).add(p.offset as usize),start as *mut u8,p.filesz as usize);
        ptr::write_bytes((start+p.filesz) as *mut u8,0,(p.memsz-p.filesz) as usize);
        if h.entry>=start && h.entry<end {entry_ok=true}
    }
    if !entry_ok {fail("BOOT FAIL ELF entry not loadable\n")}
    let _=(((*file).close)(file)); let _=(((*root).close)(root));
    say("ARENA-BOOT ELF loaded\n"); h.entry
}
unsafe fn alloc_pages(bs:*mut BootServices,kind:u32,pages:usize,address:u64)->u64 {
    let mut at=address;
    if ((*bs).allocate_pages)(kind,EFI_LOADER_DATA,pages,&mut at)!=0 || at==0 {fail("BOOT FAIL page allocation\n")}
    at
}
unsafe fn capture_gop(bs:*mut BootServices,info:&mut BootInfo) {
    let mut raw=ptr::null_mut();
    if ((*bs).locate_protocol)(&GOP_GUID,ptr::null_mut(),&mut raw)!=0 || raw.is_null(){say("ARENA-BOOT GOP unavailable\n");return}
    let gop=raw as *mut Gop; if (*gop).mode.is_null() || (*(*gop).mode).info.is_null(){say("ARENA-BOOT GOP metadata unavailable\n");return}
    let m=&*(*gop).mode;let i=&*m.info;
    if m.framebuffer_base==0 || i.width==0 || i.height==0 || i.pixels_per_scan_line<i.width {say("ARENA-BOOT GOP invalid\n");return}
    info.flags|=FLAG_FRAMEBUFFER_VALID;info.framebuffer_base=m.framebuffer_base;info.framebuffer_size=m.framebuffer_size as u64;
    info.framebuffer_width=i.width;info.framebuffer_height=i.height;info.framebuffer_stride=i.pixels_per_scan_line;info.framebuffer_format=i.pixel_format;
    say("ARENA-BOOT GOP captured\n");
}
unsafe fn exit_with_retry(bs:*mut BootServices,image:Handle,buffer:u64)->(usize,usize,u32) {
    let mut size=MEMORY_MAP_CAPACITY; let mut key=0usize;let mut ds=0usize;let mut dv=0u32;let mut retried=false;
    for attempt in 0..8 {
        size=MEMORY_MAP_CAPACITY;
        let status=((*bs).get_memory_map)(&mut size,buffer as *mut c_void,&mut key,&mut ds,&mut dv);
        if status!=0 || ds<40 || size==0 || size>MEMORY_MAP_CAPACITY {fail("BOOT FAIL GetMemoryMap\n")}
        #[cfg(feature="test-stale-map")]
        if attempt==0 { say("ARENA-BOOT TEST_STALE_MAP invalidate-key\n"); let _=alloc_pages(bs,ALLOCATE_ANY_PAGES,1,0); }
        let exit_status=((*bs).exit_boot_services)(image,key);
        if exit_status==0 {
            #[cfg(feature="test-stale-map")]
            if attempt==0 {say("ARENA-BOOT EBS_STALE_RETRY_FAIL unexpected-first-key-success\n");halt()}
            if retried {say("ARENA-BOOT EBS_STALE_RETRY_PASS\n")}
            return(size,ds,dv)
        }
        if exit_status!=EFI_INVALID_PARAMETER {fail("BOOT FAIL ExitBootServices status\n")}
        retried=true;say("ARENA-BOOT EBS stale-key retry\n");
    }
    fail("BOOT FAIL ExitBootServices retries exhausted\n")
}
fn say(s:&str){for &b in s.as_bytes(){unsafe{outb(0x3f8,b)}}}
unsafe fn serial_init(){outb(0x3f9,0);outb(0x3fb,0x80);outb(0x3f8,1);outb(0x3f9,0);outb(0x3fb,3);outb(0x3fa,0xc7);outb(0x3fc,0x0b);}
unsafe fn outb(port:u16,value:u8){core::arch::asm!("out dx, al",in("dx")port,in("al")value,options(nomem,nostack,preserves_flags));}
fn fail(s:&str)->!{say(s);halt()}
fn halt()->!{loop{unsafe{core::arch::asm!("cli; hlt",options(nomem,nostack))}}}
#[panic_handler] fn panic(_: &PanicInfo)->!{say("ARENA-BOOT PANIC\n");halt()}
