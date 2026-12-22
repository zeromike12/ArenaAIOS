//! The loader's boot sequence.
//!
//! Order matters and is documented in `docs/BOOT-ABI.md`:
//! parse+validate → allocate (`AllocateAnyPages`, `EfiLoaderData`) →
//! load + relocate (`R_X86_64_RELATIVE`) → capture metadata → capture map →
//! fill handoff → pre-flight validate → `ExitBootServices` (with stale-map
//! retry) → jump. Nothing after the successful exit touches a boot service,
//! and firmware-owned `EfiBootServices*` memory is never modified or freed
//! while boot services are active.
//!
//! # Ownership and lifetimes
//!
//! | Region | Allocated via | Lifetime |
//! |---|---|---|
//! | Kernel image window (`image_size`) | `AllocatePages(AllocateAnyPages, EfiLoaderData)` | handed to kernel |
//! | Initial stack (`KERNEL_STACK_SIZE`, 96 KiB) | `AllocatePages(AllocateAnyPages, EfiLoaderData)` | handed to kernel |
//! | Handoff (`BootInfo`, 4 KiB) | `AllocatePages(AllocateAnyPages, EfiLoaderData)` | handed to kernel |
//! | Loader arena (`LOADER_ARENA_SIZE`, 1 MiB) | `AllocatePages(AllocateAnyPages, EfiLoaderData)` | handed to kernel |
//! | Memory map descriptors | offset 0 of the arena | handed to kernel |
//! | Segment records | offset 512 KiB of the arena | handed to kernel |
//!
//! Everything the loader needs after `ExitBootServices` lives in those
//! `EfiLoaderData` allocations or the loader's own `EfiLoaderCode`/`EfiLoaderData`
//! image. After `ExitBootServices` succeeds, the only operations are port-I/O
//! diagnostics, optional fault injection on the handoff page, `cli`, and the
//! register-level jump in `arch::jump_to_kernel`.

use crate::arch;
use crate::efivar::{
    self, BootServices, ConfigurationTable, EfiMemoryDescriptor, GraphicsOutputProtocol, Guid,
    SystemTable, ACPI_10_TABLE_GUID, ACPI_20_TABLE_GUID, ALLOCATE_ANY_PAGES, EFI_LOADER_DATA,
    GRAPHICS_OUTPUT_PROTOCOL_GUID,
};
use crate::serial;
// Both live in this crate's library target (see `main.rs`).
use crate::{kernel_image, sha256};
use arena_abi::elf::{
    align_down, align_up, decode_rela, LoadError, KERNEL_STACK_SIZE, LOADER_ARENA_SIZE,
    LOADER_MAX_SEGMENTS, PAGE_SIZE, PF_W, R_X86_64_RELATIVE,
};
use arena_abi::handoff::{
    BootInfo, FramebufferInfo, KernelImageInfo, MemoryMapInfo, SegmentRecord, ABI_VERSION,
    BOOT_INFO_MAGIC, BOOT_INFO_SIZE, KERNEL_BOOT_STACK_VIRT_TOP, KERNEL_VIRT_BASE,
};
use arena_abi::{marker, BOOT_VARIANT_NORMAL, BOOT_VARIANT_TEST};
use arena_boot::kernel_image::ParsedKernel;

/// Result of a failed boot attempt (a successful jump never returns).
pub enum Outcome {
    /// A documented failure; the string is the stable evidence token.
    Failed(&'static str),
}

/// Maximum `ExitBootServices` attempts (1 initial + 4 stale-map retries).
const EXIT_ATTEMPTS: u32 = 5;

/// Capacity of one memory-map buffer, in bytes.
///
/// OVMF reports about 130 descriptors of 48 bytes (~6.2 KiB) at boot, so this
/// gives a large margin. The map is always bounds-checked and a larger map is
/// rejected as `memory-map-invalid` rather than overrunning the buffer.
const MAP_BUFFER_BYTES: usize = 32 * 1024;

/// Byte offset inside the loader arena where `SegmentRecord[8]` is stored.
const SEGMENTS_ARENA_OFFSET: u64 = 512 * 1024;

/// Number of 4 KiB pages reserved for the bootstrap higher-half 4-level page
/// tables (`page 0 = boot_pml4`, `pages 1..16 = PDPT/PD/PT`).
const BOOT_PT_PAGES: u64 = 16;

/// Byte size of the bootstrap page-table arena (`64 KiB`).
const BOOT_PT_ARENA_SIZE: u64 = BOOT_PT_PAGES * PAGE_SIZE;

/// `CR4` bit 12: 57-bit 5-level paging (rejected; Boot ABI v2 requires 4-level).
const CR4_LA57: u64 = 1 << 12;

/// Page-table entry Present bit.
const PTE_PRESENT: u64 = 1 << 0;

/// Page-table entry Writable bit.
const PTE_WRITABLE: u64 = 1 << 1;

/// Physical frame address mask in a 4-level PTE (bits `12..52`).
const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Run the loader. Returns only on failure; a successful boot jumps into the
/// kernel and never returns.
///
/// # Safety
///
/// Called exactly once from `efi_main` with a valid, signature-checked
/// `EFI_SYSTEM_TABLE`, the image handle provided by firmware, and the embedded
/// kernel bytes.
pub unsafe fn run(
    image_handle: *mut core::ffi::c_void,
    st: &SystemTable,
    blob: &[u8],
    // `'static`: the kind is a compile-time constant from `option_env!`, and
    // the handoff record keeps it for the boot's duration.
    kind: &'static str,
) -> Outcome {
    // SAFETY: firmware guarantees a valid boot services table for the lifetime
    // of an application; dereferencing it before ExitBootServices is allowed.
    let bs: &BootServices = match unsafe { st.boot_services.as_ref() } {
        Some(bs) => bs,
        None => return Outcome::Failed("null-boot-services"),
    };

    serial::print(marker::BOOT);
    serial::print(" stage=start image=");
    serial::print(kind);
    serial::print(" abi=");
    serial::print_u64(ABI_VERSION as u64);
    serial::print(" blobs=");
    serial::print_u64(blob.len() as u64);
    serial::print(" rsp=");
    serial::print_hex(arch::read_rsp());
    serial::print(" cr3=");
    serial::print_hex(arch::read_cr3());
    serial::print(" cpu=");
    serial::print(ascii(&arch::cpu_vendor()));
    serial::print("\n");

    // ---- parse + validate the relocatable PIE kernel image ---------------
    let parsed: ParsedKernel = match kernel_image::parse(blob) {
        Ok(p) => p,
        Err(e) => {
            serial::print(marker::BOOT);
            serial::print(" stage=reject reason=");
            serial::print(e.as_str());
            serial::print("\n");
            if let Some((count, headers)) = kernel_image::raw_program_headers(blob) {
                for seg in headers.iter().take(count) {
                    serial::print(marker::BOOT);
                    serial::print(" phdr type=");
                    serial::print_u64(seg.p_type as u64);
                    serial::print(" flags=");
                    serial::print_u64(seg.p_flags as u64);
                    serial::print(" off=");
                    serial::print_hex(seg.p_offset);
                    serial::print(" vaddr=");
                    serial::print_hex(seg.p_vaddr);
                    serial::print(" paddr=");
                    serial::print_hex(seg.p_paddr);
                    serial::print(" filesz=");
                    serial::print_hex(seg.p_filesz);
                    serial::print(" memsz=");
                    serial::print_hex(seg.p_memsz);
                    serial::print("\n");
                }
            }
            return Outcome::Failed(load_error_token(e));
        }
    };
    serial::print(marker::BOOT);
    serial::print(" stage=parsed segments=");
    serial::print_u64(parsed.segment_count as u64);
    serial::print(" relocs=");
    serial::print_u64(parsed.relocs.count as u64);
    serial::print(" entry=");
    serial::print_hex(parsed.entry);
    serial::print(" image_start=");
    serial::print_hex(parsed.policy.image_start);
    serial::print(" image_end=");
    serial::print_hex(parsed.policy.image_end);
    serial::print("\n");
    for seg in parsed.segments.iter().take(parsed.segment_count) {
        serial::print(marker::BOOT);
        serial::print(" segment vaddr=");
        serial::print_hex(seg.p_vaddr);
        serial::print(" memsz=");
        serial::print_hex(seg.p_memsz);
        serial::print(" filesz=");
        serial::print_hex(seg.p_filesz);
        serial::print(" flags=");
        serial::print_u64(seg.p_flags as u64);
        serial::print("\n");
    }

    // Boot ABI v2 constructs 4-level bootstrap page tables; fail cleanly
    // before ExitBootServices if 5-level paging (`CR4.LA57`) is active.
    if (arch::read_cr4() & CR4_LA57) != 0 {
        return Outcome::Failed("la57-unsupported");
    }

    // ---- allocate memory via UEFI AllocateAnyPages (EfiLoaderData) -------
    let image_size = parsed.policy.image_end - parsed.policy.image_start;
    let load_base = match allocate_loader_pages(bs, image_size, "image") {
        Ok(addr) => addr,
        Err(r) => return r,
    };
    let stack_base = match allocate_loader_pages(bs, KERNEL_STACK_SIZE, "stack") {
        Ok(addr) => addr,
        Err(r) => return r,
    };
    let handoff_phys = match allocate_loader_pages(bs, PAGE_SIZE, "handoff") {
        Ok(addr) => addr,
        Err(r) => return r,
    };
    let arena_base = match allocate_loader_pages(bs, LOADER_ARENA_SIZE, "arena") {
        Ok(addr) => addr,
        Err(r) => return r,
    };
    let boot_pt_base = match allocate_loader_pages(bs, BOOT_PT_ARENA_SIZE, "boot-pt") {
        Ok(addr) => addr,
        Err(r) => return r,
    };

    let regions = [
        (load_base, image_size),
        (stack_base, KERNEL_STACK_SIZE),
        (handoff_phys, PAGE_SIZE),
        (arena_base, LOADER_ARENA_SIZE),
        (boot_pt_base, BOOT_PT_ARENA_SIZE),
    ];
    if !all_disjoint(&regions) {
        return Outcome::Failed("alloc-overlap");
    }

    // Zero the stack, handoff, arena, and bootstrap page-table pages before
    // writing anything into them so stale conventional RAM contents cannot
    // reach the kernel.
    // SAFETY: each region was legitimately allocated as `EfiLoaderData` above
    // and verified non-overlapping.
    unsafe {
        core::ptr::write_bytes(stack_base as *mut u8, 0, KERNEL_STACK_SIZE as usize);
        core::ptr::write_bytes(handoff_phys as *mut u8, 0, PAGE_SIZE as usize);
        core::ptr::write_bytes(arena_base as *mut u8, 0, LOADER_ARENA_SIZE as usize);
        core::ptr::write_bytes(boot_pt_base as *mut u8, 0, BOOT_PT_ARENA_SIZE as usize);
    }

    serial::print(marker::BOOT);
    serial::print(" stage=reserved");
    serial::print_kv_hex(" image", load_base);
    serial::print_kv_hex(" stack", stack_base);
    serial::print_kv_hex(" handoff", handoff_phys);
    serial::print_kv_hex(" arena", arena_base);
    serial::print_kv_hex(" boot_pt", boot_pt_base);
    serial::print("\n");

    // ---- load and relocate the kernel image to KERNEL_VIRT_BASE ----------
    load_and_zero_image(&parsed, load_base, image_size);

    // 1. Copy fidelity before applying relocations: for each segment,
    //    `file[p_offset..][..p_filesz]` must match the copied bytes byte-for-byte.
    let mut copy_matches = true;
    for seg in &parsed.segments[..parsed.segment_count] {
        if seg.p_filesz == 0 {
            continue;
        }
        let end = (seg.p_offset + seg.p_filesz) as usize;
        let from_file = &blob[seg.p_offset as usize..end];
        let dst = load_base + (seg.p_vaddr - parsed.policy.image_start);
        // SAFETY: the window was allocated above and segment bounds were
        // validated by `arena_abi::elf`.
        let in_memory = unsafe { core::slice::from_raw_parts(dst as *const u8, from_file.len()) };
        if from_file != in_memory {
            copy_matches = false;
        }
    }
    if !copy_matches {
        serial::print(marker::BOOT);
        serial::print(" stage=loaded copy-mismatch\n");
        return Outcome::Failed("image-memory-mismatch");
    }

    // 2. Apply validated `R_X86_64_RELATIVE` relocations targeting `KERNEL_VIRT_BASE`.
    if !apply_relocations(&parsed, load_base, KERNEL_VIRT_BASE) {
        serial::print(marker::BOOT);
        serial::print(" stage=loaded reloc-mismatch\n");
        return Outcome::Failed("relocation-failed");
    }

    // 3. Compute the window digest *after* higher-half relocation so it matches
    //    what the kernel recomputes over `[KERNEL_VIRT_BASE .. +image_size)`.
    // SAFETY: the window was allocated above and is identity-mapped.
    let window =
        unsafe { core::slice::from_raw_parts(load_base as *const u8, image_size as usize) };
    let window_digest = sha256::digest(window);
    serial::print(marker::BOOT);
    serial::print(" stage=loaded copy_fidelity=ok window_sha256=");
    print_digest(&window_digest);
    serial::print("\n");

    // 4. Pre-build bootstrap higher-half 4-level page tables in `boot_pt_base`
    //    (page 0 = boot_pml4, pages 1..16 = PDPT/PD/PT).
    // SAFETY: `boot_pt_base` is a zeroed, page-aligned `BOOT_PT_ARENA_SIZE`
    // `EfiLoaderData` allocation, identity-mapped while boot services run.
    let boot_pt_used =
        match unsafe { build_bootstrap_tables(boot_pt_base, &parsed, load_base, stack_base) } {
            Ok(pages) => pages,
            Err(reason) => return Outcome::Failed(reason),
        };
    serial::print(marker::BOOT);
    serial::print(" stage=boot-pt");
    serial::print_kv_hex(" pml4", boot_pt_base);
    serial::print_kv(" pages", boot_pt_used);
    serial::print_kv_hex(" virt_base", KERNEL_VIRT_BASE);
    serial::print_kv_hex(" stack_top", KERNEL_BOOT_STACK_VIRT_TOP);
    serial::print("\n");

    // ---- capture firmware metadata --------------------------------------
    let fb = query_framebuffer(bs);
    let rsdp = find_acpi_rsdp(st);
    match fb {
        Some(f) => {
            serial::print(marker::BOOT);
            serial::print(" stage=framebuffer");
            serial::print_kv(" width", f.width as u64);
            serial::print_kv(" height", f.height as u64);
            serial::print_kv(" stride", f.stride as u64);
            serial::print_kv(" format", f.pixel_format as u64);
            serial::print_kv_hex(" base", f.address);
            serial::print("\n");
        }
        None => {
            serial::print(marker::BOOT);
            serial::print(" stage=framebuffer status=absent\n");
        }
    }
    if let Some(r) = rsdp {
        serial::print(marker::BOOT);
        serial::print(" stage=acpi rsdp=");
        serial::print_hex(r);
        serial::print("\n");
    }

    // ---- fill the handoff (refreshed by every exit attempt) -------------
    let segments_addr = arena_base + SEGMENTS_ARENA_OFFSET;
    let entry_off = parsed.entry - parsed.policy.image_start;
    let entry_phys = load_base + entry_off;
    let reloc_virt_entry = KERNEL_VIRT_BASE + entry_off;
    let variant = if kind == "normal" {
        BOOT_VARIANT_NORMAL
    } else {
        BOOT_VARIANT_TEST
    };
    let behavior = match kind {
        "normal" => 0u32,
        "hang" => 2,
        "panic" => 3,
        "fatalexc" => 4,
        "doublefault" => 5,
        "guardfault" => 6,
        _ => 1,
    };
    let handoff = HandoffParams {
        kind,
        variant,
        behavior,
        image_start: load_base,
        image_size,
        virtual_base: KERNEL_VIRT_BASE,
        entry_virt: reloc_virt_entry,
        entry_phys,
        stack_virt_top: KERNEL_BOOT_STACK_VIRT_TOP,
        stack_phys_base: stack_base,
        boot_pt_base,
        image_sha256: window_digest,
        segments_addr,
        framebuffer: fb,
        acpi_rsdp: rsdp,
    };

    // Populate the relocated segment records once inside the arena.
    // SAFETY: `segments_addr` points into the allocated arena; the array is
    // sized `LOADER_MAX_SEGMENTS` and `segment_count <= LOADER_MAX_SEGMENTS`.
    unsafe {
        let seg_ptr = segments_addr as *mut SegmentRecord;
        core::ptr::write_bytes(
            seg_ptr as *mut u8,
            0,
            LOADER_MAX_SEGMENTS * core::mem::size_of::<SegmentRecord>(),
        );
        for (i, seg) in parsed.segments[..parsed.segment_count].iter().enumerate() {
            let rel_start = align_down(seg.p_vaddr) - parsed.policy.image_start;
            let rel_end = align_up(seg.p_vaddr + seg.p_memsz).unwrap_or(seg.p_vaddr + seg.p_memsz)
                - parsed.policy.image_start;
            let phys_start = load_base + rel_start;
            let virt_start = KERNEL_VIRT_BASE + rel_start;
            *seg_ptr.add(i) = SegmentRecord {
                physical_start: phys_start,
                virtual_start: virt_start,
                mem_size: rel_end - rel_start,
                flags: seg.p_flags,
                reserved: 0,
            };
        }
    }

    // SAFETY: `handoff_phys` and `arena_base` were allocated via AllocateAnyPages
    // (`EfiLoaderData`), are identity-mapped, and remain loader-owned until jump.
    let info_ptr = handoff_phys as *mut BootInfo;
    let first_map = match capture_memory_map(bs, arena_base) {
        Ok(m) => m,
        Err(r) => return r,
    };
    if !unsafe { write_handoff(info_ptr, &handoff, &first_map) } {
        return Outcome::Failed("preflight-handoff-invalid");
    }

    // ---- exit boot services (with stale-map retry) -----------------------
    // SAFETY: all loader allocations are complete; the arena and handoff are
    // in place; the retry loop is documented in `exit_boot_services`.
    let map_key =
        match unsafe { exit_boot_services(bs, image_handle, info_ptr, &handoff, arena_base) } {
            Ok(key) => key,
            Err(r) => return r,
        };
    serial::print(marker::BOOT_EXITOK);
    serial::print_kv(" map_key", map_key);
    serial::print(" backend=exitbootservices\n");
    serial::print(marker::BOOT);
    serial::print(" stage=jump entry=");
    serial::print_hex(reloc_virt_entry);
    serial::print_kv_hex(" entry_phys", entry_phys);
    serial::print_kv_hex(" boot_cr3", boot_pt_base);
    serial::print_kv_hex(" handoff", handoff_phys);
    serial::print_kv_hex(" stack_top", KERNEL_BOOT_STACK_VIRT_TOP);
    serial::print("\n");

    // ---- fault injection (only compiled into fault-build loaders) --------
    if crate::fault::active() {
        serial::print(marker::BOOT);
        serial::print(" stage=fault-inject kind=");
        serial::print(crate::fault::label());
        serial::print("\n");
        // SAFETY: handoff page is allocated `EfiLoaderData` and writable;
        // boot services are gone, nothing here calls firmware.
        if let Some(applied) = unsafe { crate::fault::corrupt(info_ptr) } {
            serial::print(marker::BOOT);
            serial::print(" stage=fault-applied kind=");
            serial::print(applied);
            serial::print("\n");
        }
    }

    // SAFETY: all regions legitimately allocated as `EfiLoaderData`,
    // bootstrap higher-half tables are built, and boot services have exited.
    // Re-verify `CR4.LA57 == 0`, mirror OVMF's active lower-half `PML4[0..256]`
    // into `boot_pml4[0..256]` so loader instructions and `BootInfo` stay
    // mapped across `mov cr3`, and transfer control to `reloc_virt_entry`.
    unsafe {
        arch::disable_interrupts();
        if (arch::read_cr4() & CR4_LA57) != 0 {
            post_exit_halt("la57-unsupported");
        }
        let old_cr3 = arch::read_cr3() & PTE_ADDR_MASK;
        if old_cr3 == 0 || !old_cr3.is_multiple_of(PAGE_SIZE) || old_cr3 == boot_pt_base {
            post_exit_halt("bad-firmware-cr3");
        }
        let src_pml4 = old_cr3 as *const u64;
        let dst_pml4 = boot_pt_base as *mut u64;
        for i in 0..256usize {
            core::ptr::write_volatile(dst_pml4.add(i), core::ptr::read_volatile(src_pml4.add(i)));
        }
        arch::jump_to_kernel(
            boot_pt_base,
            reloc_virt_entry,
            handoff_phys,
            KERNEL_BOOT_STACK_VIRT_TOP,
        );
    }
}

/// Fail closed after `ExitBootServices` (firmware is gone, so we cannot return).
fn post_exit_halt(reason: &str) -> ! {
    serial::print(marker::BOOT_FAIL);
    serial::print(" reason=");
    serial::print(reason);
    serial::print("\n");
    loop {
        arch::halt();
    }
}

fn ascii(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes).unwrap_or("unknown")
}

fn print_digest(d: &[u8; 32]) {
    for b in d {
        serial::print_hex_byte(*b);
    }
}

fn load_error_token(e: LoadError) -> &'static str {
    match e {
        LoadError::NotElf => "kernel-not-elf",
        LoadError::NotElf64 => "kernel-not-elf64",
        LoadError::NotLittleEndian => "kernel-not-little-endian",
        LoadError::WrongMachine => "kernel-wrong-machine",
        LoadError::NotExecutable => "kernel-not-executable",
        LoadError::BadProgramHeaderSize => "kernel-bad-phentsize",
        LoadError::BadSegmentCount => "kernel-bad-segment-count",
        LoadError::ProgramHeadersOutOfFile => "kernel-phdr-out-of-file",
        LoadError::SegmentOutsideWindow => "kernel-segment-outside-window",
        LoadError::SegmentFileOutOfBounds => "kernel-segment-file-out-of-bounds",
        LoadError::SegmentMemorySmallerThanFile => "kernel-memsz-lt-filesz",
        LoadError::SegmentNotIdentityMapped => "kernel-not-identity-mapped",
        LoadError::SegmentOverlap => "kernel-segment-overlap",
        LoadError::EntryNotExecutable => "kernel-entry-not-executable",
        LoadError::TooManySegments => "kernel-too-many-segments",
        LoadError::NoLoadableSegments => "kernel-no-loadable-segments",
        LoadError::UnsupportedProgramHeader => "kernel-unsupported-phdr",
        LoadError::BadDynamicTable => "kernel-bad-dynamic-table",
        LoadError::DynamicLinkageNotAllowed => "kernel-dynamic-linkage-not-allowed",
        LoadError::UnsupportedRelocation => "kernel-unsupported-relocation",
        LoadError::RelocationOutOfBounds => "kernel-relocation-out-of-bounds",
    }
}

/// Allocate `len` bytes from firmware-free `EfiConventionalMemory` as
/// `EfiLoaderData` using `AllocateAnyPages`.
///
/// Firmware-owned `EfiBootServicesCode`/`EfiBootServicesData` regions are never
/// touched or freed before `ExitBootServices`.
fn allocate_loader_pages(bs: &BootServices, len: u64, what: &str) -> Result<u64, Outcome> {
    if len == 0 || !len.is_multiple_of(PAGE_SIZE) {
        return Err(Outcome::Failed("alloc-bad-size"));
    }
    let pages = (len / PAGE_SIZE) as usize;
    let mut addr: u64 = 0;
    // SAFETY: `AllocatePages(AllocateAnyPages, EfiLoaderData, ...)` is a
    // standard UEFI boot service that returns an identity-mapped physical
    // address from `EfiConventionalMemory` marked as `EfiLoaderData`.
    let status =
        unsafe { (bs.allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, pages, &mut addr) };
    if status != efivar::EFI_SUCCESS || addr < PAGE_SIZE || !addr.is_multiple_of(PAGE_SIZE) {
        serial::print(marker::BOOT);
        serial::print(" stage=alloc-failed region=");
        serial::print(what);
        serial::print(" status=");
        serial::print_hex(status as u64);
        serial::print_kv(" pages", pages as u64);
        serial::print_kv_hex(" addr", addr);
        serial::print("\n");
        return Err(Outcome::Failed("alloc-failed"));
    }
    Ok(addr)
}

fn all_disjoint(regions: &[(u64, u64)]) -> bool {
    for (i, &(a_start, a_len)) in regions.iter().enumerate() {
        let Some(a_end) = a_start.checked_add(a_len) else {
            return false;
        };
        for &(b_start, b_len) in regions.iter().skip(i + 1) {
            let Some(b_end) = b_start.checked_add(b_len) else {
                return false;
            };
            if a_start < b_end && b_start < a_end {
                return false;
            }
        }
    }
    true
}

/// Zero-fill `[load_base, load_base + image_size)` and copy each `PT_LOAD`
/// segment relative to `parsed.policy.image_start`.
fn load_and_zero_image(parsed: &ParsedKernel<'_>, load_base: u64, image_size: u64) {
    // SAFETY: `load_base..load_base + image_size` was allocated as `EfiLoaderData`
    // and is identity-mapped.
    unsafe {
        core::ptr::write_bytes(load_base as *mut u8, 0, image_size as usize);
    }
    for seg in &parsed.segments[..parsed.segment_count] {
        if seg.p_filesz == 0 {
            continue;
        }
        let src = &parsed.bytes[seg.p_offset as usize..(seg.p_offset + seg.p_filesz) as usize];
        let dst = load_base + (seg.p_vaddr - parsed.policy.image_start);
        // SAFETY: window allocated; segment bounds validated by `arena_abi::elf`.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len());
        }
    }
}

/// Apply all pre-validated `R_X86_64_RELATIVE` relocations to the loaded image,
/// resolving every relocated pointer against `virt_base` (`KERNEL_VIRT_BASE`).
fn apply_relocations(parsed: &ParsedKernel<'_>, load_base: u64, virt_base: u64) -> bool {
    let link_base = parsed.policy.image_start;
    for idx in 0..parsed.relocs.count {
        let Some(rela) = decode_rela(parsed.bytes, parsed.relocs, idx) else {
            return false;
        };
        if rela.r_type != R_X86_64_RELATIVE {
            continue;
        }
        let Some(rel_off) = rela.r_offset.checked_sub(link_base) else {
            return false;
        };
        let Some(target) = load_base.checked_add(rel_off) else {
            return false;
        };
        let relocated = (virt_base as i128) + (rela.r_addend as i128) - (link_base as i128);
        if relocated < 0 || relocated > u64::MAX as i128 {
            return false;
        }
        let value = relocated as u64;
        // SAFETY: `validate_dynamic_relocations` proved `r_offset` is 8-byte
        // aligned and lies inside a writable `PT_LOAD` segment of this window.
        unsafe {
            let ptr = target as *mut u64;
            core::ptr::write(ptr, value);
            if core::ptr::read(ptr) != value {
                return false;
            }
        }
    }
    true
}

/// Sequential 4-level bootstrap page-table builder backed by `boot_pt_base`
/// (`page 0 = boot_pml4`, `pages 1..BOOT_PT_PAGES = PDPT/PD/PT`).
struct BootPtBuilder {
    arena_base: u64,
    next_page: u64,
}

impl BootPtBuilder {
    fn new(arena_base: u64) -> Self {
        Self {
            arena_base,
            next_page: 1,
        }
    }

    /// Allocate the next pre-zeroed 4 KiB page-table frame from the arena.
    fn alloc_table(&mut self) -> Result<u64, &'static str> {
        if self.next_page >= BOOT_PT_PAGES {
            return Err("boot-pt-exhausted");
        }
        let phys = self.arena_base + self.next_page * PAGE_SIZE;
        self.next_page += 1;
        Ok(phys)
    }

    /// Return the child page-table physical address at `table_phys[idx]`,
    /// allocating a fresh table if absent.
    ///
    /// # Safety
    ///
    /// `table_phys` must be a page-aligned frame inside `boot_pt_base`,
    /// identity-mapped writable while boot services are active.
    unsafe fn ensure_child(&mut self, table_phys: u64, idx: usize) -> Result<u64, &'static str> {
        let slot = (table_phys as *mut u64).add(idx);
        // SAFETY: `idx < 512` and `table_phys` is a valid 4 KiB frame in our arena.
        let cur = unsafe { core::ptr::read_volatile(slot) };
        if (cur & PTE_PRESENT) != 0 {
            return Ok(cur & PTE_ADDR_MASK);
        }
        let child = self.alloc_table()?;
        if (child & !PTE_ADDR_MASK) != 0 {
            return Err("boot-pt-phys-out-of-range");
        }
        // SAFETY: as above; `child` is page-aligned and pre-zeroed.
        unsafe { core::ptr::write_volatile(slot, child | PTE_PRESENT | PTE_WRITABLE) };
        Ok(child)
    }

    /// Map one 4 KiB higher-half page `vaddr -> paddr` (`NX = 0` because OVMF
    /// may have `EFER.NXE = 0`; the kernel's `mm::init_memory` enforces `NX`
    /// and strict W^X).
    ///
    /// # Safety
    ///
    /// `self.arena_base` must be a zeroed `BOOT_PT_ARENA_SIZE` region,
    /// identity-mapped writable.
    unsafe fn map_page(
        &mut self,
        vaddr: u64,
        paddr: u64,
        writable: bool,
    ) -> Result<(), &'static str> {
        if !vaddr.is_multiple_of(PAGE_SIZE)
            || !paddr.is_multiple_of(PAGE_SIZE)
            || (paddr & !PTE_ADDR_MASK) != 0
        {
            return Err("boot-pt-bad-addr");
        }
        let i4 = ((vaddr >> 39) & 0x1FF) as usize;
        let i3 = ((vaddr >> 30) & 0x1FF) as usize;
        let i2 = ((vaddr >> 21) & 0x1FF) as usize;
        let i1 = ((vaddr >> 12) & 0x1FF) as usize;
        if i4 < 256 {
            return Err("boot-pt-lower-half");
        }
        // SAFETY: every allocated table lies inside our identity-mapped arena.
        let pdpt = unsafe { self.ensure_child(self.arena_base, i4)? };
        let pd = unsafe { self.ensure_child(pdpt, i3)? };
        let pt = unsafe { self.ensure_child(pd, i2)? };
        let leaf = (pt as *mut u64).add(i1);
        // SAFETY: `i1 < 512` inside allocated 4 KiB PT frame.
        if (unsafe { core::ptr::read_volatile(leaf) } & PTE_PRESENT) != 0 {
            return Err("boot-pt-duplicate");
        }
        let flags = if writable {
            PTE_PRESENT | PTE_WRITABLE
        } else {
            PTE_PRESENT
        };
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile(leaf, paddr | flags) };
        Ok(())
    }
}

/// Pre-build higher-half bootstrap 4-level page tables in `boot_pt_base`
/// mapping every `PT_LOAD` segment at `KERNEL_VIRT_BASE + seg_off` and the
/// boot stack at `[KERNEL_BOOT_STACK_VIRT_TOP - KERNEL_STACK_SIZE, KERNEL_BOOT_STACK_VIRT_TOP)`.
///
/// Returns the total number of 4 KiB pages consumed from `boot_pt_base`.
///
/// # Safety
///
/// `boot_pt_base` must be a zeroed, page-aligned `BOOT_PT_ARENA_SIZE`
/// `EfiLoaderData` allocation, identity-mapped writable.
unsafe fn build_bootstrap_tables(
    boot_pt_base: u64,
    parsed: &ParsedKernel<'_>,
    load_base: u64,
    stack_base: u64,
) -> Result<u64, &'static str> {
    let mut builder = BootPtBuilder::new(boot_pt_base);

    for seg in &parsed.segments[..parsed.segment_count] {
        let rel_start = align_down(seg.p_vaddr) - parsed.policy.image_start;
        let rel_end = align_up(seg.p_vaddr + seg.p_memsz).map_err(|_| "boot-pt-seg-overflow")?
            - parsed.policy.image_start;
        let writable = (seg.p_flags & PF_W) != 0;
        let mut off = rel_start;
        while off < rel_end {
            let va = KERNEL_VIRT_BASE
                .checked_add(off)
                .ok_or("boot-pt-va-overflow")?;
            let pa = load_base.checked_add(off).ok_or("boot-pt-pa-overflow")?;
            // SAFETY: delegated to caller's arena invariant.
            unsafe { builder.map_page(va, pa, writable)? };
            off += PAGE_SIZE;
        }
    }

    let stack_virt_bottom = KERNEL_BOOT_STACK_VIRT_TOP - KERNEL_STACK_SIZE;
    let mut off = 0u64;
    while off < KERNEL_STACK_SIZE {
        let va = stack_virt_bottom + off;
        let pa = stack_base
            .checked_add(off)
            .ok_or("boot-pt-stack-overflow")?;
        // SAFETY: delegated to caller's arena invariant.
        unsafe { builder.map_page(va, pa, true)? };
        off += PAGE_SIZE;
    }

    Ok(builder.next_page)
}

/// Physical memory map captured into the loader arena.
struct CapturedMap {
    entries_addr: u64,
    count: u64,
    stride: u64,
    version: u64,
    key: u64,
}

/// Capture the UEFI memory map into the allocated arena (`arena_base`).
fn capture_memory_map(bs: &BootServices, arena_base: u64) -> Result<CapturedMap, Outcome> {
    let mut size;
    let mut key = 0usize;
    let mut descriptor_size = 0usize;
    let mut descriptor_version = 0u32;
    for attempt in 0..4 {
        let buf = arena_base as *mut EfiMemoryDescriptor;
        size = MAP_BUFFER_BYTES;
        // SAFETY: boot service call with a buffer inside the allocated arena.
        let status = unsafe {
            (bs.get_memory_map)(
                &mut size,
                buf,
                &mut key,
                &mut descriptor_size,
                &mut descriptor_version,
            )
        };
        if status == efivar::EFI_SUCCESS {
            if descriptor_size < core::mem::size_of::<EfiMemoryDescriptor>()
                || size > MAP_BUFFER_BYTES
                || descriptor_size > arena_abi::elf::MAX_DESCRIPTOR_STRIDE as usize
            {
                return Err(Outcome::Failed("memory-map-invalid"));
            }
            let count = (size / descriptor_size) as u64;
            serial::print(marker::BOOT);
            serial::print(" stage=memory-map");
            serial::print_kv(" entries", count);
            serial::print_kv(" stride", descriptor_size as u64);
            serial::print_kv(" version", descriptor_version as u64);
            serial::print_kv_hex(" buffer", buf as u64);
            serial::print("\n");
            return Ok(CapturedMap {
                entries_addr: buf as u64,
                count,
                stride: descriptor_size as u64,
                version: descriptor_version as u64,
                key: key as u64,
            });
        }
        if status == efivar::EFI_BUFFER_TOO_SMALL && attempt + 1 < 4 {
            serial::print(marker::BOOT);
            serial::print(" stage=memory-map-grow");
            serial::print_kv(" requested", size as u64);
            serial::print("\n");
            if size > MAP_BUFFER_BYTES {
                return Err(Outcome::Failed("memory-map-too-large"));
            }
            continue;
        }
        serial::print(marker::BOOT);
        serial::print(" stage=memory-map-failed status=");
        serial::print_hex(status as u64);
        serial::print("\n");
        return Err(Outcome::Failed("memory-map-failed"));
    }
    Err(Outcome::Failed("memory-map-retries-exhausted"))
}

/// Locate the ACPI RSDP in the configuration table.
fn find_acpi_rsdp(st: &SystemTable) -> Option<u64> {
    for want in [ACPI_20_TABLE_GUID, ACPI_10_TABLE_GUID] {
        if let Some(t) = find_table(st, &want) {
            if t != 0 {
                return Some(t);
            }
        }
    }
    None
}

fn find_table(st: &SystemTable, want: &Guid) -> Option<u64> {
    if st.configuration_table.is_null() {
        return None;
    }
    for i in 0..st.number_of_table_entries {
        // SAFETY: firmware guarantees `configuration_table` has
        // `number_of_table_entries` contiguous entries.
        let entry: &ConfigurationTable = unsafe { &*st.configuration_table.add(i) };
        if entry.vendor_guid == *want {
            return Some(entry.vendor_table as u64);
        }
    }
    None
}

/// Query GOP mode metadata (no pixel writes; the kernel owns the framebuffer).
fn query_framebuffer(bs: &BootServices) -> Option<FramebufferInfo> {
    let mut iface: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: LocateProtocol is a documented boot service; `iface` receives
    // the protocol pointer.
    let status = unsafe {
        (bs.locate_protocol)(
            &GRAPHICS_OUTPUT_PROTOCOL_GUID,
            core::ptr::null_mut(),
            &mut iface,
        )
    };
    if status != efivar::EFI_SUCCESS || iface.is_null() {
        return None;
    }
    // SAFETY: LocateProtocol returned a valid EFI_GRAPHICS_OUTPUT_PROTOCOL.
    let gop = unsafe { &*(iface as *const GraphicsOutputProtocol) };
    if gop.mode.is_null() {
        return None;
    }
    // SAFETY: `mode` is firmware-owned and valid while boot services exist.
    let mode = unsafe { &*gop.mode };
    if mode.info.is_null() || mode.frame_buffer_base == 0 {
        return None;
    }
    // SAFETY: `info` describes the active mode.
    let mi = unsafe { &*mode.info };
    let info = FramebufferInfo {
        address: mode.frame_buffer_base,
        size: mode.frame_buffer_size as u64,
        width: mi.horizontal_resolution,
        height: mi.vertical_resolution,
        stride: mi.pixels_per_scan_line,
        pixel_format: mi.pixel_format,
        red_mask: mi.pixel_information.red_mask,
        green_mask: mi.pixel_information.green_mask,
        blue_mask: mi.pixel_information.blue_mask,
        reserved_pixels: mi
            .pixels_per_scan_line
            .saturating_sub(mi.horizontal_resolution),
    };
    if info.is_usable() {
        Some(info)
    } else {
        None
    }
}

/// Call `ExitBootServices` with fresh-map retry.
///
/// # Safety
///
/// Caller must have finished all allocations and must not use boot services
/// after `EFI_SUCCESS` is returned.
unsafe fn exit_boot_services(
    bs: &BootServices,
    image_handle: *mut core::ffi::c_void,
    info_ptr: *mut BootInfo,
    handoff: &HandoffParams,
    arena_base: u64,
) -> Result<u64, Outcome> {
    // SAFETY: documented boot service.
    unsafe {
        (bs.set_watchdog_timer)(0, 0, 0, core::ptr::null_mut());
    }

    let mut last_status = 0usize;
    for attempt in 1..=EXIT_ATTEMPTS {
        let map = capture_memory_map(bs, arena_base)?;
        // SAFETY: `info_ptr` is the allocated handoff page; the arena arrays
        // it references are populated and identity-mapped.
        if !unsafe { write_handoff(info_ptr, handoff, &map) } {
            return Err(Outcome::Failed("preflight-handoff-invalid"));
        }
        // SAFETY: `map.key` is from the immediately preceding GetMemoryMap call.
        let status = unsafe { (bs.exit_boot_services)(image_handle, map.key as usize) };
        if status == efivar::EFI_SUCCESS {
            return Ok(map.key);
        }
        last_status = status;
        if status == efivar::EFI_INVALID_PARAMETER && attempt < EXIT_ATTEMPTS {
            serial::print(marker::BOOT_EXITSTALE);
            serial::print_kv(" attempt", attempt as u64);
            serial::print("\n");
            continue;
        }
        serial::print(marker::BOOT);
        serial::print(" stage=exit-boot-services-failed status=");
        serial::print_hex(status as u64);
        serial::print("\n");
        return Err(Outcome::Failed("exit-boot-services-failed"));
    }
    serial::print(marker::BOOT);
    serial::print(" stage=exit-boot-services-failed status=");
    serial::print_hex(last_status as u64);
    serial::print("\n");
    Err(Outcome::Failed("exit-boot-services-retries-exhausted"))
}

/// Parameters the handoff writer needs; captured once after loading.
struct HandoffParams {
    kind: &'static str,
    variant: u32,
    behavior: u32,
    image_start: u64,
    image_size: u64,
    virtual_base: u64,
    entry_virt: u64,
    entry_phys: u64,
    stack_virt_top: u64,
    stack_phys_base: u64,
    boot_pt_base: u64,
    image_sha256: [u8; 32],
    segments_addr: u64,
    framebuffer: Option<FramebufferInfo>,
    acpi_rsdp: Option<u64>,
}

/// Count present segment records (evidence only).
///
/// # Safety
///
/// The handoff must already be written with valid segment bounds (it is
/// validated before this is called).
unsafe fn segment_count_of(info_ptr: *const BootInfo) -> u64 {
    // SAFETY: called only after `validate` accepted the handoff.
    let info = unsafe { &*info_ptr };
    let mut n = 0u64;
    let mut cursor = info.kernel.segments as usize;
    for _ in 0..LOADER_MAX_SEGMENTS {
        // SAFETY: validated record array inside the arena.
        let s = unsafe { core::ptr::read(cursor as *const SegmentRecord) };
        if s.is_present() {
            n += 1;
        }
        cursor += core::mem::size_of::<SegmentRecord>();
    }
    n
}

/// Write the complete handoff for `map` and run the kernel's own validation
/// rules over it (pre-flight).
///
/// # Safety
///
/// `info_ptr` must be the allocated, writable handoff page; `handoff` addresses
/// must lie in the allocated `EfiLoaderData` regions.
unsafe fn write_handoff(
    info_ptr: *mut BootInfo,
    handoff: &HandoffParams,
    map: &CapturedMap,
) -> bool {
    // SAFETY: contract delegated to the caller.
    unsafe {
        core::ptr::write_bytes(info_ptr as *mut u8, 0, BOOT_INFO_SIZE);
        let info = BootInfo {
            magic: BOOT_INFO_MAGIC,
            abi_version: ABI_VERSION,
            size: BOOT_INFO_SIZE as u32,
            flags: arena_abi::handoff::FLAG_BOOT_VARIANT_VALID,
            boot_variant: handoff.variant,
            acpi_rsdp_present: handoff.acpi_rsdp.is_some() as u32,
            framebuffer_present: handoff.framebuffer.is_some() as u32,
            test_behavior: handoff.behavior,
            memory_map: MemoryMapInfo {
                count: map.count,
                entries: map.entries_addr,
                descriptor_size: map.stride,
                descriptor_version: map.version,
                key: map.key,
            },
            acpi_rsdp: handoff.acpi_rsdp.unwrap_or(0),
            framebuffer: handoff.framebuffer.unwrap_or(FramebufferInfo::NONE),
            kernel: KernelImageInfo {
                load_address: handoff.image_start,
                image_size: handoff.image_size,
                image_sha256: handoff.image_sha256,
                entry: handoff.entry_virt,
                entry_phys: handoff.entry_phys,
                stack_top: handoff.stack_virt_top,
                stack_size: KERNEL_STACK_SIZE,
                mapped_pages: (handoff.image_size / PAGE_SIZE + KERNEL_STACK_SIZE / PAGE_SIZE)
                    as u16,
                reserved0: 0,
                reserved1: 0,
                segments: handoff.segments_addr,
                virtual_base: handoff.virtual_base,
            },
            stack_phys_base: handoff.stack_phys_base,
            reserved: [0; 2],
        };
        core::ptr::write(info_ptr, info);
    }
    // SAFETY: handoff written above; `validate` bounds-checks the arrays.
    let info_ref = unsafe { &*info_ptr };
    let validation = arena_abi::validate::validate(info_ref);
    match validation {
        Ok(v) => {
            // Verify the bootstrap page-table arena is also owned in `EfiLoaderData`.
            // SAFETY: `validate` just bounds-checked `info_ref.memory_map`.
            if !unsafe {
                arena_abi::validate::range_is_owned(
                    &info_ref.memory_map,
                    handoff.boot_pt_base,
                    BOOT_PT_ARENA_SIZE,
                )
            } {
                serial::print(marker::BOOT);
                serial::print(" stage=reject reason=preflight:boot-pt-unowned\n");
                return false;
            }
            serial::print(marker::BOOT);
            serial::print(" stage=handoff image=");
            serial::print(handoff.kind);
            serial::print(" behavior=");
            serial::print(v.behavior.as_str());
            serial::print_kv(" variant", v.boot_variant as u64);
            serial::print_kv(" mm_entries", v.memory_map_entries);
            serial::print_kv(" usable_pages", v.usable_pages);
            serial::print_kv(" fb", v.framebuffer as u64);
            serial::print_kv(" acpi", v.acpi_rsdp_present as u64);
            serial::print_kv(" segments", segment_count_of(info_ptr));
            serial::print("\n");
            true
        }
        Err(e) => {
            serial::print(marker::BOOT);
            serial::print(" stage=reject reason=preflight:");
            serial::print(e.as_str());
            serial::print("\n");
            false
        }
    }
}
