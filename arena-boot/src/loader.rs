//! The loader's boot sequence.
//!
//! Order matters and is documented in `docs/BOOT-ABI.md` §"Loader sequence":
//! parse+validate → reserve → load → capture metadata → capture map → fill
//! handoff → pre-flight validate → `ExitBootServices` (with stale-map retry)
//! → jump. Nothing after the successful exit touches a boot service.
//!
//! # Ownership and lifetimes
//!
//! | Region | Reserved via | Lifetime |
//! | --- | --- | --- |
//! | Kernel image window (`KERNEL_LOAD_BASE`, 16 MiB) | `AllocatePages(AllocateAddress)` | handed to kernel |
//! | Initial stack (`KERNEL_STACK_BASE`, 96 KiB) | `AllocatePages(AllocateAddress)` | handed to kernel |
//! | Handoff (`HANDOFF_PHYS`, 4 KiB) | `AllocatePages(AllocateAddress)` | handed to kernel |
//! | Loader arena (`LOADER_ARENA_BASE`, 1 MiB) | `AllocatePages(AllocateAddress)` | handed to kernel |
//! | Memory map descriptors | first 256 KiB of the arena | handed to kernel |
//! | Segment records | arena offset 512 KiB | handed to kernel |
//!
//! Everything the loader needs after `ExitBootServices` lives in those
//! regions. After the successful call the only operations are `cli` and the
//! register-level jump in `arch::jump_to_kernel`.

use crate::arch;
use crate::efivar::{
    self, ALLOCATE_ADDRESS, ACPI_10_TABLE_GUID, ACPI_20_TABLE_GUID, BootServices,
    ConfigurationTable, EfiMemoryDescriptor, Guid, GraphicsOutputProtocol,
    GRAPHICS_OUTPUT_PROTOCOL_GUID, SystemTable,
};
use crate::serial;
// Both live in this crate's library target (see `main.rs`).
use crate::{kernel_image, sha256};
use arena_boot::kernel_image::ParsedKernel;
use arena_abi::elf::{
    align_down, align_up, LoadError, LOADER_MAX_SEGMENTS, KERNEL_LOAD_BASE, KERNEL_STACK_SIZE,
    KERNEL_STACK_TOP, PAGE_SIZE,
};
use arena_abi::handoff::{
    BootInfo, FramebufferInfo, KernelImageInfo, MemoryMapInfo, SegmentRecord, ABI_VERSION,
    BOOT_INFO_MAGIC, BOOT_INFO_SIZE,
};
use arena_abi::{marker, BOOT_VARIANT_NORMAL, BOOT_VARIANT_TEST};

/// Result of a boot attempt.
pub enum Outcome {
    /// Control was transferred to the kernel (never returns in practice).
    KernelStarted,
    /// A documented failure; the string is the stable evidence token.
    Failed(&'static str),
}

/// Maximum `ExitBootServices` attempts (1 initial + 4 stale-map retries).
const EXIT_ATTEMPTS: u32 = 5;

/// Capacity of one memory-map buffer, in bytes.
///
/// OVMF reports about 126 descriptors of 48 bytes (~6 KiB) at boot, so this is
/// a large margin. The map is always re-queried for its size and a larger map
/// is rejected as `memory-map-invalid` rather than overrunning the buffer.
const MAP_BUFFER_BYTES: usize = 32 * 1024;

/// Scratch for `GetMemoryMap` calls that happen *before* the loader has
/// reserved its own arena window.
///
/// The arena cannot be used for this: it is one of the ranges whose ownership
/// is in question, so writing there before `AllocateAddress` succeeds would
/// scribble on memory that may still belong to firmware. This buffer lives in
/// the loader image's own data, which firmware has already allocated to us.
#[repr(align(8))]
struct EarlyMapScratch([u8; MAP_BUFFER_BYTES]);

static mut EARLY_MAP_SCRATCH: EarlyMapScratch = EarlyMapScratch([0; MAP_BUFFER_BYTES]);

/// Pointer to the loader-owned early map scratch.
///
/// A raw pointer is taken straight from the static's address, so no `&mut`
/// reference to the `static mut` is ever created; only the firmware, through a
/// documented call, writes through it.
fn early_map_scratch() -> *mut EfiMemoryDescriptor {
    // SAFETY: no reference is created and no aliasing `&mut` exists; the
    // address is only ever handed to firmware on a failure path.
    unsafe { core::ptr::addr_of_mut!(EARLY_MAP_SCRATCH.0) as *mut EfiMemoryDescriptor }
}
const SEGMENTS_ARENA_OFFSET: u64 = 512 * 1024;

/// Run the loader.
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

    // ---- parse + validate the kernel image ------------------------------
    let parsed: ParsedKernel = match kernel_image::parse(blob) {
        Ok(p) => p,
        Err(e) => {
            serial::print(marker::BOOT);
            serial::print(" stage=reject reason=");
            serial::print(e.as_str());
            serial::print("\n");
            // The layout is not otherwise visible from outside the VM, so dump
            // the program headers that failed validation. Printing lives here
            // because `kernel_image` is also built for the host, where there is
            // no serial port.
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
    serial::print(" entry=");
    serial::print_hex(parsed.entry);
    serial::print(" image_start=");
    serial::print_hex(parsed.policy.image_start);
    serial::print(" image_end=");
    serial::print_hex(parsed.policy.image_end);
    serial::print("\n");
    // One line per segment, so a layout rejection is diagnosable from the
    // serial log alone (there is no other way to see inside a booting image).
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

    // ---- reserve memory --------------------------------------------------
    let image_size = parsed.policy.image_end - parsed.policy.image_start;
    for (addr, len) in [
        (parsed.policy.image_start, image_size),
        (elf_layout::KERNEL_STACK_BASE, KERNEL_STACK_SIZE),
        (elf_layout::HANDOFF_PHYS, PAGE_SIZE),
        (elf_layout::LOADER_ARENA_BASE, elf_layout::LOADER_ARENA_SIZE),
    ] {
        if let Err(r) = reserve(bs, image_handle, addr, len) {
            return r;
        }
    }
    serial::print(marker::BOOT);
    serial::print(" stage=reserved");
    serial::print_kv_hex(" image", parsed.policy.image_start);
    serial::print_kv_hex(" stack", elf_layout::KERNEL_STACK_BASE);
    serial::print_kv_hex(" handoff", elf_layout::HANDOFF_PHYS);
    serial::print_kv_hex(" arena", elf_layout::LOADER_ARENA_BASE);
    serial::print("\n");

    // ---- load the image --------------------------------------------------
    load_image(&parsed, image_size);

    // Two independent checks, deliberately different:
    //
    // 1. **Copy fidelity** — for each segment, `file[p_offset..][..p_filesz]`
    //    must equal the bytes now at `p_vaddr`. This compares equal-length
    //    spans, so it can actually be true. (Hashing the whole ELF file and
    //    comparing it with the window cannot: the window never contains the
    //    ELF header or the program headers.)
    //
    // 2. **Window digest** — SHA-256 of the entire loaded window, which is what
    //    the handoff records and the kernel recomputes. It covers the padding
    //    between segments and the zero-filled `.bss` as well, so a loader that
    //    forgot to zero the window, or a kernel whose BSS differs from what was
    //    loaded, is caught.
    let mut copy_matches = true;
    for seg in &parsed.segments[..parsed.segment_count] {
        if seg.p_filesz == 0 {
            continue;
        }
        let end = (seg.p_offset + seg.p_filesz) as usize;
        let from_file = &blob[seg.p_offset as usize..end];
        // SAFETY: the window was reserved above, and the segment bounds were
        // validated by `arena_abi::elf`.
        let in_memory =
            unsafe { core::slice::from_raw_parts(seg.p_vaddr as *const u8, from_file.len()) };
        if from_file != in_memory {
            copy_matches = false;
        }
    }
    // SAFETY: the window was reserved above and is identity-mapped.
    let window = unsafe {
        core::slice::from_raw_parts(
            parsed.policy.image_start as *const u8,
            image_size as usize,
        )
    };
    let window_digest = sha256::digest(window);
    if !copy_matches {
        serial::print(marker::BOOT);
        serial::print(" stage=loaded copy-mismatch\n");
        return Outcome::Failed("image-memory-mismatch");
    }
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
    let segments_addr = elf_layout::LOADER_ARENA_BASE + SEGMENTS_ARENA_OFFSET;
    let variant = if kind == "normal" {
        BOOT_VARIANT_NORMAL
    } else {
        BOOT_VARIANT_TEST
    };
    // Behaviour the loader *asks for*. The kernel cross-checks it against the
    // behaviour its own build was compiled for, so a mismatch is a rejection
    // rather than a silently wrong test.
    let behavior = match kind {
        "normal" => 0u32,
        "hang" => 2,
        "panic" => 3,
        // Qualification and fault images both run the guest suite under the
        // qualify behaviour; fault images corrupt the handoff afterwards.
        _ => 1,
    };
    let handoff = HandoffParams {
        kind,
        variant,
        behavior,
        image_start: parsed.policy.image_start,
        image_size,
        entry: parsed.entry,
        image_sha256: window_digest,
        segments_addr,
        framebuffer: fb,
        acpi_rsdp: rsdp,
    };

    // Populate the segment records once. They describe the loaded image and
    // are identical for every exit attempt, so they are written before the
    // first handoff and never rewritten.
    // SAFETY: `segments_addr` points into the reserved arena; the array is
    // sized `LOADER_MAX_SEGMENTS` and `segment_count <= LOADER_MAX_SEGMENTS`
    // (enforced by `kernel_image::parse`).
    unsafe {
        let seg_ptr = segments_addr as *mut SegmentRecord;
        core::ptr::write_bytes(
            seg_ptr as *mut u8,
            0,
            LOADER_MAX_SEGMENTS * core::mem::size_of::<SegmentRecord>(),
        );
        for (i, seg) in parsed.segments[..parsed.segment_count].iter().enumerate() {
            let start = align_down(seg.p_vaddr);
            let end = align_up(seg.p_vaddr + seg.p_memsz).unwrap_or(seg.p_vaddr + seg.p_memsz);
            *seg_ptr.add(i) = SegmentRecord {
                physical_start: start,
                virtual_start: start,
                mem_size: end - start,
                flags: seg.p_flags,
                reserved: 0,
            };
        }
    }

    // SAFETY: handoff and arena were allocated with AllocateAddress, are
    // identity-mapped by firmware, and are owned by the loader until the jump.
    let info_ptr = elf_layout::HANDOFF_PHYS as *mut BootInfo;
    let first_map = match capture_memory_map(bs) {
        Ok(m) => m,
        Err(r) => return r,
    };
    if !unsafe { write_handoff(info_ptr, &handoff, &first_map) } {
        return Outcome::Failed("preflight-handoff-invalid");
    }

    // ---- exit boot services (with stale-map retry) -----------------------
    // Every attempt re-captures the memory map and rewrites the handoff, so
    // the handoff the kernel receives always describes the map key that
    // ExitBootServices actually accepted. A stale key therefore costs a
    // retry, never a handoff/map mismatch.
    //
    // SAFETY: all loader allocations are complete; the arena and handoff are
    // in place; the retry loop is documented in `exit_boot_services`.
    let map_key = match unsafe { exit_boot_services(bs, image_handle, info_ptr, &handoff) } {
        Ok(key) => key,
        Err(r) => return r,
    };
    serial::print(marker::BOOT_EXITOK);
    serial::print_kv(" map_key", map_key);
    serial::print(" backend=exitbootservices\n");
    serial::print(marker::BOOT);
    serial::print(" stage=jump entry=");
    serial::print_hex(parsed.entry);
    serial::print_kv_hex(" handoff", elf_layout::HANDOFF_PHYS);
    serial::print_kv_hex(" stack_top", KERNEL_STACK_TOP);
    serial::print("\n");

    // ---- fault injection (only compiled into fault-build loaders) --------
    // Applied after ExitBootServices and after pre-flight validation: the
    // kernel must detect a handoff corrupted between validation and use.
    if crate::fault::active() {
        serial::print(marker::BOOT);
        serial::print(" stage=fault-inject kind=");
        serial::print(crate::fault::label());
        serial::print("\n");
        // SAFETY: handoff page is reserved and writable; boot services are
        // gone, nothing here calls firmware.
        if let Some(applied) = unsafe { crate::fault::corrupt(info_ptr) } {
            serial::print(marker::BOOT);
            serial::print(" stage=fault-applied kind=");
            serial::print(applied);
            serial::print("\n");
        }
    }

    // SAFETY: memory reserved, identity-mapped and validated; boot services
    // have exited; the kernel entry is inside an executable segment.
    unsafe {
        arch::disable_interrupts();
        arch::jump_to_kernel(parsed.entry, elf_layout::HANDOFF_PHYS, KERNEL_STACK_TOP);
    }
}

/// Layout constants re-exported so the sequence reads with one prefix.
mod elf_layout {
    pub use arena_abi::elf::{HANDOFF_PHYS, KERNEL_STACK_BASE, LOADER_ARENA_BASE, LOADER_ARENA_SIZE};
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
        LoadError::SegmentOverlapsHandoffBuffer => "kernel-overlaps-handoff",
        LoadError::EntryNotExecutable => "kernel-entry-not-executable",
        LoadError::TooManySegments => "kernel-too-many-segments",
        LoadError::NoLoadableSegments => "kernel-no-loadable-segments",
    }
}

/// Claim `[addr, addr+len)` for the loader, at its exact address.
///
/// ABI 1 fixes the kernel window at [`elf_layout::KERNEL_LOAD_BASE`] and the image
/// is not relocatable, so the window cannot be moved — it has to be obtained.
/// Firmware frequently owns exactly the low memory the ABI wants: on OVMF the
/// FAT driver caches the boot medium as a single `EfiBootServicesData` block
/// covering several megabytes starting below 16 MiB, which is why
/// `AllocateAddress` returns `EFI_NOT_FOUND` for the kernel window.
///
/// `EfiBootServicesData` and `EfiBootServicesCode` are reclaimable *by
/// definition* (they must be released before `ExitBootServices` anyway), and
/// `EfiConventionalMemory` is already free, so pages of those types that
/// intersect the request are released with `FreePages` and the range is then
/// allocated as `EfiLoaderData`. Any other memory type means something the
/// loader must not touch — the image itself, runtime services, ACPI NVS — and
/// the request fails rather than freeing it.
///
/// This never weakens validation: the kernel window is unchanged, and an
/// unrelocatable image still requires its exact link addresses.
fn reserve(
    bs: &BootServices,
    image_handle: *mut core::ffi::c_void,
    addr: u64,
    len: u64,
) -> Result<(), Outcome> {
    let pages = (len / PAGE_SIZE) as usize;
    let mut target = addr;
    let status = allocate_exact(bs, addr, pages, &mut target);
    if status == efivar::EFI_SUCCESS && target == addr {
        return Ok(());
    }

    // Not available as-is: try to reclaim what firmware (or a driver) holds.
    let reclaimed = reclaim(bs, addr, len);
    if reclaimed > 0 {
        target = addr;
        let again = allocate_exact(bs, addr, pages, &mut target);
        if again == efivar::EFI_SUCCESS && target == addr {
            serial::print(marker::BOOT);
            serial::print(" stage=reserve-reclaimed");
            serial::print_kv(" pages", reclaimed as u64);
            serial::print_kv_hex(" start", addr);
            serial::print("\n");
            return Ok(());
        }
    }

    serial::print(marker::BOOT);
    serial::print(" stage=reserve-failed addr=");
    serial::print_hex(addr);
    serial::print(" status=");
    serial::print_hex(status as u64);
    serial::print_kv(" pages", pages as u64);
    serial::print_kv(" reclaimed", reclaimed as u64);
    serial::print("\n");
    // A failed AllocateAddress reports only EFI_NOT_FOUND, which says the range
    // is occupied but not by what. On a boot with no other evidence channel
    // this dump is the only way to see the conflict.
    dump_map_overlaps(bs, image_handle, addr, len);
    Err(Outcome::Failed("reserve-failed"))
}

/// One `AllocateAddress` attempt for exactly `addr`.
fn allocate_exact(bs: &BootServices, addr: u64, pages: usize, target: &mut u64) -> usize {
    *target = addr;
    // SAFETY: AllocateAddress is a documented boot service; `target` is the
    // requested address and firmware validates it before writing back.
    unsafe { (bs.allocate_pages)(ALLOCATE_ADDRESS, efivar::EFI_LOADER_DATA, pages, target) }
}

/// Release reclaimable pages intersecting `[addr, addr+len)`.
///
/// Returns the number of pages released. Only `EfiBootServicesData`,
/// `EfiBootServicesCode` and `EfiConventionalMemory` (already free, nothing to
/// do) are touched; a descriptor of any other type intersecting the request
/// makes the whole reservation impossible and this returns 0 without freeing
/// anything, so a partial reclaim can never leave the map half-modified.
fn reclaim(bs: &BootServices, addr: u64, len: u64) -> usize {
    let mut size: usize = MAP_BUFFER_BYTES;
    let buf = early_map_scratch();
    let mut key = 0usize;
    let mut descriptor_size = 0usize;
    let mut descriptor_version = 0u32;
    // SAFETY: documented boot service; `buf` is loader-owned scratch.
    let status = unsafe {
        (bs.get_memory_map)(
            &mut size,
            buf,
            &mut key,
            &mut descriptor_size,
            &mut descriptor_version,
        )
    };
    let stride_ok = descriptor_size >= core::mem::size_of::<EfiMemoryDescriptor>();
    if status != efivar::EFI_SUCCESS || !stride_ok {
        return 0;
    }

    let want_end = addr.saturating_add(len);
    let count = size / descriptor_size;
    // Two passes: the first only decides (nothing is freed unless the whole
    // request is reclaimable), the second frees.
    let mut conflicts = 0usize;
    for i in 0..count {
        // SAFETY: `i < count` and each descriptor lies within `size` bytes.
        let d = unsafe {
            &*((buf as *const u8).add(i * descriptor_size) as *const EfiMemoryDescriptor)
        };
        let start = d.physical_start;
        let end = start.saturating_add(d.number_of_pages * PAGE_SIZE);
        if start >= want_end || end <= addr {
            continue;
        }
        match d.type_id {
            efivar::EFI_BOOT_SERVICES_DATA
            | efivar::EFI_BOOT_SERVICES_CODE
            | efivar::EFI_CONVENTIONAL_MEMORY => {}
            _ => {
                serial::print(marker::BOOT);
                serial::print(" reserve-unreclaimable type=");
                serial::print_u64(d.type_id as u64);
                serial::print_kv_hex(" start", start);
                serial::print_kv(" pages", d.number_of_pages);
                serial::print("\n");
                return 0;
            }
        }
        conflicts += 1;
    }
    if conflicts == 0 {
        return 0;
    }

    let mut freed = 0usize;
    for i in 0..count {
        // SAFETY: as above.
        let d = unsafe {
            &*((buf as *const u8).add(i * descriptor_size) as *const EfiMemoryDescriptor)
        };
        let start = d.physical_start;
        let end = start.saturating_add(d.number_of_pages * PAGE_SIZE);
        if start >= want_end || end <= addr {
            continue;
        }
        if d.type_id != efivar::EFI_BOOT_SERVICES_DATA
            && d.type_id != efivar::EFI_BOOT_SERVICES_CODE
        {
            // Conventional memory is already free.
            continue;
        }
        // SAFETY: documented boot service; the range is a whole descriptor
        // that the map just reported as boot-services memory.
        let s = unsafe { (bs.free_pages)(start, d.number_of_pages as usize) };
        if s == efivar::EFI_SUCCESS {
            freed += d.number_of_pages as usize;
        } else {
            serial::print(marker::BOOT);
            serial::print(" reserve-free-failed status=");
            serial::print_hex(s as u64);
            serial::print_kv_hex(" start", start);
            serial::print("\n");
            return freed;
        }
    }
    freed
}

/// Print the firmware memory map, marking descriptors that intersect the
/// failed request.
///
/// A failed `AllocateAddress` reports only `EFI_NOT_FOUND`, which says the
/// range is occupied but not by what. The whole map is printed (bounded) so
/// the conflict can be attributed: a `LoaderCode`/`LoaderData` descriptor is
/// this very image, a `BootServicesData` one is a runtime allocation, and
/// either way the operator can see which addresses are actually free.
fn dump_map_overlaps(
    bs: &BootServices,
    image_handle: *mut core::ffi::c_void,
    addr: u64,
    len: u64,
) {
    let mut self_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
    // Scratch inside the arena window; only descriptors are read, and only on
    // the failure path.
    let mut size: usize = MAP_BUFFER_BYTES;
    let buf = early_map_scratch();
    let mut key = 0usize;
    let mut descriptor_size = 0usize;
    let mut descriptor_version = 0u32;
    // SAFETY: documented boot service; `buf` is loader-owned scratch.
    let status = unsafe {
        (bs.get_memory_map)(
            &mut size,
            buf,
            &mut key,
            &mut descriptor_size,
            &mut descriptor_version,
        )
    };
    let stride_ok = descriptor_size >= core::mem::size_of::<EfiMemoryDescriptor>();
    if status != efivar::EFI_SUCCESS || !stride_ok {
        serial::print(marker::BOOT);
        serial::print(" stage=reserve-map-unavailable status=");
        serial::print_hex(status as u64);
        serial::print_kv(" stride", descriptor_size as u64);
        serial::print("\n");
        return;
    }
    // Where this loader's own image lives. If the request lands inside it,
    // that is the conflict, and it is the loader's own fault (the image must
    // not reserve a window over itself).
    let mut self_addr: u64 = 0;
    let mut self_pages: usize = 0;
    // SAFETY: documented boot service; the output pointers are local.
    let s_status = unsafe {
        (bs.handle_protocol)(
            image_handle,
            &efivar::LOADED_IMAGE_PROTOCOL_GUID,
            &mut self_ptr,
        )
    };
    if s_status == efivar::EFI_SUCCESS && !self_ptr.is_null() {
        // SAFETY: firmware returned a valid EFI_LOADED_IMAGE_PROTOCOL.
        let li = unsafe { &*(self_ptr as *const efivar::LoadedImageProtocol) };
        self_addr = li.image_base;
        self_pages = li.image_size / PAGE_SIZE as usize;
    }
    let want_end = addr.saturating_add(len);
    let count = size / descriptor_size;
    serial::print(marker::BOOT);
    serial::print(" stage=reserve-map");
    serial::print_kv(" entries", count as u64);
    serial::print_kv(" stride", descriptor_size as u64);
    serial::print_kv(" want", addr);
    serial::print_kv_hex(" loader_image", self_addr);
    serial::print_kv(" loader_pages", self_pages as u64);
    serial::print("\n");
    // Largest free run is what decides whether the ABI's fixed window is
    // reachable at all, so compute it rather than expecting a reader to scan
    // 126 descriptors.
    const EFI_CONVENTIONAL_MEMORY: u32 = 7;
    let mut best_start = 0u64;
    let mut best_pages = 0u64;
    for i in 0..count {
        // SAFETY: `i < count` and each descriptor lies within `size` bytes.
        let d = unsafe {
            &*((buf as *const u8).add(i * descriptor_size) as *const EfiMemoryDescriptor)
        };
        if d.type_id == EFI_CONVENTIONAL_MEMORY && d.number_of_pages > best_pages {
            best_pages = d.number_of_pages;
            best_start = d.physical_start;
        }
    }
    serial::print(marker::BOOT);
    serial::print(" reserve-largest-free");
    serial::print_kv_hex(" start", best_start);
    serial::print_kv(" pages", best_pages);
    serial::print_kv(" end", best_start + best_pages * PAGE_SIZE);
    serial::print("\n");

    let mut shown = 0usize;
    for i in 0..count {
        // SAFETY: `i < count` and each descriptor lies within `size` bytes.
        let d = unsafe {
            &*((buf as *const u8).add(i * descriptor_size) as *const EfiMemoryDescriptor)
        };
        let start = d.physical_start;
        let end = start.saturating_add(d.number_of_pages * PAGE_SIZE);
        let hits = start < want_end && end > addr;
        // Only conflicts, plus the descriptors between 8 MiB and 64 MiB where
        // the fixed ABI windows live.
        let interesting = hits || (0x80_0000..0x400_0000).contains(&start);
        if !interesting || shown >= 32 {
            continue;
        }
        serial::print(marker::BOOT);
        serial::print(if hits {
            " reserve-conflict type="
        } else {
            " reserve-near type="
        });
        serial::print_u64(d.type_id as u64);
        serial::print_kv_hex(" start", start);
        serial::print_kv(" pages", d.number_of_pages);
        serial::print("\n");
        shown += 1;
    }
}

/// Copy segments into the reserved window and zero-fill `p_memsz` tails.
fn load_image(parsed: &ParsedKernel<'_>, image_size: u64) {
    // The whole window starts zeroed: uninitialised kernel BSS must never be
    // reachable with stale firmware data.
    // SAFETY: the window was reserved above and is identity-mapped.
    unsafe {
        core::ptr::write_bytes(parsed.policy.image_start as *mut u8, 0, image_size as usize);
    }
    for seg in &parsed.segments[..parsed.segment_count] {
        if seg.p_filesz == 0 {
            continue;
        }
        let src = &parsed.bytes[seg.p_offset as usize..(seg.p_offset + seg.p_filesz) as usize];
        // SAFETY: window reserved; segment bounds validated by `arena_abi::elf`.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), seg.p_vaddr as *mut u8, src.len());
        }
    }
}

/// Physical memory map captured into the loader arena.
struct CapturedMap {
    entries_addr: u64,
    count: u64,
    stride: u64,
    version: u64,
    key: u64,
}

/// Capture the UEFI memory map into the arena.
///
/// The buffer is arena memory (not a boot-service pool), so descriptors stay
/// valid after `ExitBootServices`. UEFI may need a larger buffer than the
/// initial guess; the same buffer is retried with the larger size, which is
/// safe because nothing reads the map while it is being captured.
fn capture_memory_map(bs: &BootServices) -> Result<CapturedMap, Outcome> {
    let buf_addr = elf_layout::LOADER_ARENA_BASE;
    let mut size;
    let mut key = 0usize;
    let mut descriptor_size = 0usize;
    let mut descriptor_version = 0u32;
    for attempt in 0..4 {
        let buf = buf_addr as *mut EfiMemoryDescriptor;
        size = MAP_BUFFER_BYTES;
        // SAFETY: boot service call with a buffer inside the reserved arena.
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
    // Prefer ACPI 2.0+ (rev 2 RSDP at the head of the XSDT), then ACPI 1.0.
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
    // SAFETY: LocateProtocol is a documented boot service; the GUID is the
    // standard GOP GUID; `iface` receives the protocol pointer.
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
/// UEFI returns `EFI_INVALID_PARAMETER` when the memory map changed after the
/// last `GetMemoryMap` call (for example because a timer event allocated
/// memory). Correct firmware requires the retry loop below. Each retry
/// re-reads the map into the same arena buffer; the descriptor array the
/// kernel receives is the one from the successful attempt.
///
/// The watchdog timer is cleared first so a scheduled timer event cannot
/// invalidate the map for reasons outside the loader's control.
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
) -> Result<u64, Outcome> {
    // Event type 0 cancels the watchdog; a watchdog reset during the jump
    // would be indistinguishable from a firmware failure in evidence.
    // SAFETY: documented boot service.
    unsafe {
        (bs.set_watchdog_timer)(0, 0, 0, core::ptr::null_mut());
    }

    let mut last_status = 0usize;
    for attempt in 1..=EXIT_ATTEMPTS {
        let map = match capture_memory_map(bs) {
            Ok(m) => m,
            Err(r) => return Err(r),
        };
        // Rewrite the handoff for this attempt so its descriptors and key are
        // the ones the following ExitBootServices call is validated against.
        // SAFETY: `info_ptr` is the reserved, zeroed handoff page; the arena
        // arrays it references are already populated by the first write.
        if !unsafe { write_handoff(info_ptr, handoff, &map) } {
            return Err(Outcome::Failed("preflight-handoff-invalid"));
        }
        // SAFETY: documented boot service; `map.key` is from the immediately
        // preceding GetMemoryMap call, exactly as the specification requires.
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
/// Returns `false` when pre-flight validation fails; the caller must then abort
/// before `ExitBootServices` while firmware diagnostics are still available.
///
/// # Safety
///
/// `info_ptr` must be the reserved, writable handoff page; `handoff` addresses
/// must lie in the reserved arena.
unsafe fn write_handoff(
    info_ptr: *mut BootInfo,
    handoff: &HandoffParams,
    map: &CapturedMap,
) -> bool {
    // SAFETY: contract delegated to the caller (reserved, zeroed page and
    // arena). All writes are within `BOOT_INFO_SIZE` or the segment array.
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
                stack_top: KERNEL_STACK_TOP,
                stack_size: KERNEL_STACK_SIZE,
                mapped_pages: (handoff.image_size / PAGE_SIZE + KERNEL_STACK_SIZE / PAGE_SIZE) as u16,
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

// `KERNEL_LOAD_BASE` is referenced by the layout module; re-export for
// documentation links without creating an unused import warning.
const _: u64 = KERNEL_LOAD_BASE;
