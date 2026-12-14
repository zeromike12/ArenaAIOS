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
    LOADER_MAX_SEGMENTS, PAGE_SIZE, R_X86_64_RELATIVE,
};
use arena_abi::handoff::{
    BootInfo, FramebufferInfo, KernelImageInfo, MemoryMapInfo, SegmentRecord, ABI_VERSION,
    BOOT_INFO_MAGIC, BOOT_INFO_SIZE,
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

    let regions = [
        (load_base, image_size),
        (stack_base, KERNEL_STACK_SIZE),
        (handoff_phys, PAGE_SIZE),
        (arena_base, LOADER_ARENA_SIZE),
    ];
    if !all_disjoint(&regions) {
        return Outcome::Failed("alloc-overlap");
    }

    // Zero the stack, handoff, and arena pages before writing anything into
    // them so stale conventional RAM contents cannot reach the kernel.
    // SAFETY: each region was legitimately allocated as `EfiLoaderData` above
    // and verified non-overlapping.
    unsafe {
        core::ptr::write_bytes(stack_base as *mut u8, 0, KERNEL_STACK_SIZE as usize);
        core::ptr::write_bytes(handoff_phys as *mut u8, 0, PAGE_SIZE as usize);
        core::ptr::write_bytes(arena_base as *mut u8, 0, LOADER_ARENA_SIZE as usize);
    }
    let stack_top = stack_base + KERNEL_STACK_SIZE;

    serial::print(marker::BOOT);
    serial::print(" stage=reserved");
    serial::print_kv_hex(" image", load_base);
    serial::print_kv_hex(" stack", stack_base);
    serial::print_kv_hex(" handoff", handoff_phys);
    serial::print_kv_hex(" arena", arena_base);
    serial::print("\n");

    // ---- load and relocate the kernel image ------------------------------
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

    // 2. Apply validated `R_X86_64_RELATIVE` relocations to writable slots.
    if !apply_relocations(&parsed, load_base) {
        serial::print(marker::BOOT);
        serial::print(" stage=loaded reloc-mismatch\n");
        return Outcome::Failed("relocation-failed");
    }

    // 3. Compute the window digest *after* relocation so it matches what the
    //    kernel recomputes over its own relocated window.
    // SAFETY: the window was allocated above and is identity-mapped.
    let window =
        unsafe { core::slice::from_raw_parts(load_base as *const u8, image_size as usize) };
    let window_digest = sha256::digest(window);
    serial::print(marker::BOOT);
    serial::print(" stage=loaded copy_fidelity=ok window_sha256=");
    print_digest(&window_digest);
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
    let reloc_entry = load_base + (parsed.entry - parsed.policy.image_start);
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
        entry: reloc_entry,
        stack_top,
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
            *seg_ptr.add(i) = SegmentRecord {
                physical_start: phys_start,
                virtual_start: phys_start,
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
    serial::print_hex(reloc_entry);
    serial::print_kv_hex(" handoff", handoff_phys);
    serial::print_kv_hex(" stack_top", stack_top);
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
    // identity-mapped and validated; boot services have exited; `reloc_entry`
    // lies inside an executable relocated segment.
    unsafe {
        arch::disable_interrupts();
        arch::jump_to_kernel(reloc_entry, handoff_phys, stack_top);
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

/// Apply all pre-validated `R_X86_64_RELATIVE` relocations to the loaded image.
fn apply_relocations(parsed: &ParsedKernel<'_>, load_base: u64) -> bool {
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
        let relocated = (load_base as i128) + (rela.r_addend as i128) - (link_base as i128);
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
    entry: u64,
    stack_top: u64,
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
                entry: handoff.entry,
                entry_phys: handoff.entry,
                stack_top: handoff.stack_top,
                stack_size: KERNEL_STACK_SIZE,
                mapped_pages: (handoff.image_size / PAGE_SIZE + KERNEL_STACK_SIZE / PAGE_SIZE)
                    as u16,
                reserved0: 0,
                reserved1: 0,
                segments: handoff.segments_addr,
                reserved2: 0,
            },
            reserved: [0; 3],
        };
        core::ptr::write(info_ptr, info);
    }
    // SAFETY: handoff written above; `validate` bounds-checks the arrays.
    let validation = arena_abi::validate::validate(unsafe { &*info_ptr });
    match validation {
        Ok(v) => {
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
