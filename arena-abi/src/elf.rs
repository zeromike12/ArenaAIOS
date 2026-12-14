//! Kernel ELF loader contract.
//!
//! The loader embeds the kernel image and maps it itself (no firmware
//! `LoadImage`), which gives full control over placement, zero-fill and
//! duplicate-load detection. This module defines what a valid image is and
//! the loader's fixed memory layout so the kernel and the host tools can
//! assume exactly the same rules.
//!
//! # Load model (ABI version 1)
//!
//! * Identity mapping: physical address == virtual address for the image,
//!   its stack, the memory map and the handoff itself.
//! * Every `PT_LOAD` segment is page-aligned down/up; `p_memsz` beyond
//!   `p_filesz` is zero-filled; `p_vaddr == p_paddr` is required.
//! * Segments must not overlap, and must not overlap the fixed layout ranges
//!   in [`LoaderPolicy`](crate::elf::LoaderPolicy) or the firmware memory map
//!   regions owned by UEFI.
//! * No relocation: the kernel is linked as a position-fixed binary at
//!   [`LoaderPolicy::KERNEL_LOAD_BASE`].

/// Identity-mapped base of the kernel image window.
///
/// 16 MiB is used by the qualification VM (256 MiB RAM); the loader fails
/// closed if the firmware memory map marks any of the window as reserved.
pub const KERNEL_LOAD_BASE: u64 = 0x0100_0000;

/// Size of the kernel image window (kernel + zero-fill).
pub const KERNEL_WINDOW_SIZE: u64 = 16 * 1024 * 1024;

/// Physical base address of the `BootInfo` handoff buffer.
pub const HANDOFF_PHYS: u64 = 0x00C0_0000;

/// Physical base address of the kernel's initial stack region.
pub const KERNEL_STACK_BASE: u64 = 0x00B0_0000;

/// Bytes of stack allocated (grows down from the top).
pub const KERNEL_STACK_SIZE: u64 = 96 * 1024;

/// Initial `rsp` value: `KERNEL_STACK_BASE + KERNEL_STACK_SIZE`.
pub const KERNEL_STACK_TOP: u64 = KERNEL_STACK_BASE + KERNEL_STACK_SIZE;

/// Page size assumed throughout the loader and kernel (4 KiB).
pub const PAGE_SIZE: u64 = 4096;

/// ELF machine type for x86-64.
pub const EM_X86_64: u16 = 62;

/// System V ABI class 2: 64-bit.
pub const ELFCLASS64: u8 = 2;

/// Little-endian ELF data encoding.
pub const ELFDATA2LSB: u8 = 1;

/// `ET_EXEC`: fixed-address executable.
pub const ET_EXEC: u16 = 2;

/// `PT_LOAD` program header type.
pub const PT_LOAD: u32 = 1;

/// Maximum PT_LOAD segments the loader accepts / records.
pub const LOADER_MAX_SEGMENTS: usize = 8;

/// Size of the x86-64 ELF64 program header in bytes (`e_phentsize`).
pub const ELF64_PHDR_SIZE: usize = 56;

/// Heap size the loader allocates (UEFI `AllocatePool` is avoided; the loader
/// uses a fixed static bump buffer) for ELF parsing transient state.
pub const LOADER_HEAP_SIZE: usize = 64 * 1024;

/// Physical base of the loader's fixed-size scratch arena (memory map buffer,
/// ELF verification copy, segment records). Chosen to sit between the handoff
/// and the kernel window and must be free in the firmware map.
pub const LOADER_ARENA_BASE: u64 = 0x00C1_0000;

/// Bytes reserved for the loader arena: two memory-map buffers, the segment
/// record array, and slack for UEFI request-size growth.
pub const LOADER_ARENA_SIZE: u64 = 1024 * 1024;

/// Upper bound accepted for a single memory descriptor stride.
pub const MAX_DESCRIPTOR_STRIDE: u64 = 4096;

/// Validated description of the kernel image, produced by [`validate_segments`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoaderPolicy {
    /// Highest page-aligned end address of any segment.
    pub image_end: u64,
    /// Lowest page-aligned start address.
    pub image_start: u64,
    /// Number of `PT_LOAD` segments actually present.
    pub segment_count: usize,
}

impl LoaderPolicy {
    /// Zero policy (no image).
    pub const EMPTY: Self = Self {
        image_end: 0,
        image_start: 0,
        segment_count: 0,
    };
}

/// One program header, as seen by the loader and by host tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramSegment {
    /// `p_type` (`PT_LOAD` = 1).
    pub p_type: u32,
    /// `p_flags` (X=1, W=2, R=4).
    pub p_flags: u32,
    /// `p_offset` in the ELF file.
    pub p_offset: u64,
    /// `p_vaddr`.
    pub p_vaddr: u64,
    /// `p_paddr` (must equal `p_vaddr`).
    pub p_paddr: u64,
    /// `p_filesz`.
    pub p_filesz: u64,
    /// `p_memsz` (>= `p_filesz`).
    pub p_memsz: u64,
}

impl ProgramSegment {
    /// Empty segment.
    pub const ZERO: Self = Self {
        p_type: 0,
        p_flags: 0,
        p_offset: 0,
        p_vaddr: 0,
        p_paddr: 0,
        p_filesz: 0,
        p_memsz: 0,
    };

    /// Whether the segment is loadable.
    pub fn is_load(&self) -> bool {
        self.p_type == PT_LOAD
    }
}

impl Default for ProgramSegment {
    fn default() -> Self {
        Self::ZERO
    }
}

/// Why a kernel image is rejected. `Copy` so the loader can print and exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// `e_ident` does not begin with the ELF magic.
    NotElf,
    /// `EI_CLASS != ELFCLASS64`.
    NotElf64,
    /// `EI_DATA != ELFDATA2LSB`.
    NotLittleEndian,
    /// `e_machine` is not x86-64.
    WrongMachine,
    /// `e_type` is not `ET_EXEC`.
    NotExecutable,
    /// `e_phentsize` is not the 56-byte x86-64 program header size.
    BadProgramHeaderSize,
    /// `e_phnum` is zero or exceeds [`LOADER_MAX_SEGMENTS`].
    BadSegmentCount,
    /// Program headers extend past the ELF bytes that were read.
    ProgramHeadersOutOfFile,
    /// A segment lies outside the kernel window
    /// [`KERNEL_LOAD_BASE`] ..= [`KERNEL_LOAD_BASE`]+[`KERNEL_WINDOW_SIZE`].
    SegmentOutsideWindow,
    /// A segment's file range extends past the ELF bytes that were read.
    SegmentFileOutOfBounds,
    /// `p_memsz < p_filesz`.
    SegmentMemorySmallerThanFile,
    /// `p_vaddr != p_paddr` (no relocation in ABI 1).
    SegmentNotIdentityMapped,
    /// Two segments overlap after page alignment.
    SegmentOverlap,
    /// A segment would overlap the handoff buffer.
    SegmentOverlapsHandoffBuffer,
    /// Entry point is not inside an executable segment.
    EntryNotExecutable,
    /// More than [`LOADER_MAX_SEGMENTS`] `PT_LOAD` segments.
    TooManySegments,
    /// No `PT_LOAD` segments at all.
    NoLoadableSegments,
}

impl LoadError {
    /// Stable machine-readable name for logs.
    pub fn as_str(&self) -> &'static str {
        match self {
            LoadError::NotElf => "not-elf",
            LoadError::NotElf64 => "not-elf64",
            LoadError::NotLittleEndian => "not-little-endian",
            LoadError::WrongMachine => "wrong-machine",
            LoadError::NotExecutable => "not-executable",
            LoadError::BadProgramHeaderSize => "bad-program-header-size",
            LoadError::BadSegmentCount => "bad-segment-count",
            LoadError::ProgramHeadersOutOfFile => "program-headers-out-of-file",
            LoadError::SegmentOutsideWindow => "segment-outside-window",
            LoadError::SegmentFileOutOfBounds => "segment-file-out-of-bounds",
            LoadError::SegmentMemorySmallerThanFile => "segment-memsz-smaller-than-filesz",
            LoadError::SegmentNotIdentityMapped => "segment-not-identity-mapped",
            LoadError::SegmentOverlap => "segment-overlap",
            LoadError::SegmentOverlapsHandoffBuffer => "segment-overlaps-handoff-buffer",
            LoadError::EntryNotExecutable => "entry-not-executable",
            LoadError::TooManySegments => "too-many-segments",
            LoadError::NoLoadableSegments => "no-loadable-segments",
        }
    }
}

/// Header fields the loader validates before touching program headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfHeader {
    /// `e_ident[EI_CLASS]`.
    pub class: u8,
    /// `e_ident[EI_DATA]`.
    pub data: u8,
    /// `e_type`.
    pub elf_type: u16,
    /// `e_machine`.
    pub machine: u16,
    /// `e_entry`.
    pub entry: u64,
    /// `e_phoff`.
    pub phoff: u64,
    /// `e_phentsize`.
    pub phentsize: u16,
    /// `e_phnum`.
    pub phnum: u16,
}

/// Validate the file/header-level properties of a kernel image.
///
/// Host unit tested; the loader runs this same function over the real bytes.
pub fn validate_header(hdr: &ElfHeader, file_len: usize) -> Result<(), LoadError> {
    if hdr.class != ELFCLASS64 {
        return Err(LoadError::NotElf64);
    }
    if hdr.data != ELFDATA2LSB {
        return Err(LoadError::NotLittleEndian);
    }
    if hdr.machine != EM_X86_64 {
        return Err(LoadError::WrongMachine);
    }
    if hdr.elf_type != ET_EXEC {
        return Err(LoadError::NotExecutable);
    }
    if hdr.phentsize as usize != ELF64_PHDR_SIZE {
        return Err(LoadError::BadProgramHeaderSize);
    }
    if hdr.phnum == 0 {
        return Err(LoadError::BadSegmentCount);
    }
    let ph_end = (hdr.phoff as usize)
        .checked_add((hdr.phnum as usize).saturating_mul(hdr.phentsize as usize))
        .ok_or(LoadError::ProgramHeadersOutOfFile)?;
    if ph_end > file_len {
        return Err(LoadError::ProgramHeadersOutOfFile);
    }
    Ok(())
}

/// Validate all `PT_LOAD` segments of a kernel image.
///
/// Enforces window bounds, identity mapping, file bounds, page-aligned
/// non-overlap, and that the entry point lies inside an executable segment.
pub fn validate_segments(
    segments: &[ProgramSegment],
    entry: u64,
    file_len: usize,
) -> Result<LoaderPolicy, LoadError> {
    let mut policy = LoaderPolicy::EMPTY;
    let mut count = 0usize;
    let mut lowest = u64::MAX;
    let mut highest = 0u64;
    let mut seen = [ProgramSegment::ZERO; LOADER_MAX_SEGMENTS];
    let mut seen_n = 0usize;

    for seg in segments {
        if !seg.is_load() {
            continue;
        }
        count += 1;
        if count > LOADER_MAX_SEGMENTS {
            return Err(LoadError::TooManySegments);
        }
        if seg.p_memsz < seg.p_filesz {
            return Err(LoadError::SegmentMemorySmallerThanFile);
        }
        if seg.p_vaddr != seg.p_paddr {
            return Err(LoadError::SegmentNotIdentityMapped);
        }
        let file_end = seg
            .p_offset
            .checked_add(seg.p_filesz)
            .ok_or(LoadError::SegmentFileOutOfBounds)?;
        if file_end as usize > file_len {
            return Err(LoadError::SegmentFileOutOfBounds);
        }
        if seg.p_vaddr > u64::MAX - seg.p_memsz {
            return Err(LoadError::SegmentOutsideWindow);
        }
        let start = align_down(seg.p_vaddr);
        let end = align_up(seg.p_vaddr + seg.p_memsz)?;
        let window_end = KERNEL_LOAD_BASE + KERNEL_WINDOW_SIZE;
        if start < KERNEL_LOAD_BASE || end > window_end {
            return Err(LoadError::SegmentOutsideWindow);
        }
        // Handoff buffer and arena must stay untouched.
        let guarded_start = HANDOFF_PHYS;
        let guarded_end = LOADER_ARENA_BASE + LOADER_ARENA_SIZE;
        if start < guarded_end && end > guarded_start {
            return Err(LoadError::SegmentOverlapsHandoffBuffer);
        }
        for prev in seen.iter().take(seen_n) {
            let pstart = align_down(prev.p_vaddr);
            let pend = align_up(prev.p_vaddr + prev.p_memsz)?;
            if start < pend && end > pstart {
                return Err(LoadError::SegmentOverlap);
            }
        }
        seen[seen_n] = *seg;
        seen_n += 1;
        if start < lowest {
            lowest = start;
        }
        if end > highest {
            highest = end;
        }
    }

    if count == 0 {
        return Err(LoadError::NoLoadableSegments);
    }

    let mut entry_ok = false;
    for seg in seen.iter().take(seen_n) {
        if seg.p_vaddr <= entry && entry < seg.p_vaddr + seg.p_memsz {
            if seg.p_flags & 1 == 0 {
                return Err(LoadError::EntryNotExecutable);
            }
            entry_ok = true;
        }
    }
    if !entry_ok {
        return Err(LoadError::EntryNotExecutable);
    }

    policy.image_start = lowest;
    policy.image_end = highest;
    policy.segment_count = count;
    Ok(policy)
}

/// Round `v` down to a 4 KiB boundary.
pub const fn align_down(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

/// Round `v` up to a 4 KiB boundary, rejecting overflow.
pub const fn align_up(v: u64) -> Result<u64, LoadError> {
    match v.checked_add(PAGE_SIZE - 1) {
        Some(x) => Ok(x & !(PAGE_SIZE - 1)),
        None => Err(LoadError::SegmentOutsideWindow),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(vaddr: u64, memsz: u64, filesz: u64, flags: u32) -> ProgramSegment {
        ProgramSegment {
            p_type: PT_LOAD,
            p_flags: flags,
            p_offset: 0,
            p_vaddr: vaddr,
            p_paddr: vaddr,
            p_filesz: filesz,
            p_memsz: memsz,
        }
    }

    #[test]
    fn accepts_a_single_windowed_segment() {
        let s = [seg(KERNEL_LOAD_BASE, 0x3000, 0x3000, 5)];
        let p = validate_segments(&s, KERNEL_LOAD_BASE + 0x10, 0x3000).unwrap();
        assert_eq!(p.segment_count, 1);
        assert_eq!(p.image_start, KERNEL_LOAD_BASE);
        assert_eq!(p.image_end, KERNEL_LOAD_BASE + 0x3000);
    }

    #[test]
    fn rejects_low_segment() {
        let s = [seg(0x10_0000, 0x1000, 0x1000, 5)];
        assert_eq!(
            validate_segments(&s, 0x10_0010, 0x1000),
            Err(LoadError::SegmentOutsideWindow)
        );
    }

    #[test]
    fn rejects_overlap() {
        let s = [
            seg(KERNEL_LOAD_BASE, 0x2000, 0x2000, 5),
            seg(KERNEL_LOAD_BASE + 0x1000, 0x2000, 0x2000, 5),
        ];
        assert_eq!(
            validate_segments(&s, KERNEL_LOAD_BASE, 0x2000),
            Err(LoadError::SegmentOverlap)
        );
    }

    #[test]
    fn rejects_non_executable_entry() {
        let s = [seg(KERNEL_LOAD_BASE, 0x1000, 0x1000, 6)];
        assert_eq!(
            validate_segments(&s, KERNEL_LOAD_BASE + 0x10, 0x1000),
            Err(LoadError::EntryNotExecutable)
        );
    }

    #[test]
    fn rejects_image_in_handoff_range() {
        let s = [seg(HANDOFF_PHYS, 0x1000, 0x1000, 5)];
        assert_eq!(
            validate_segments(&s, HANDOFF_PHYS, 0x1000),
            Err(LoadError::SegmentOverlapsHandoffBuffer)
        );
    }

    #[test]
    fn rejects_memsz_smaller_than_filesz() {
        let s = [seg(KERNEL_LOAD_BASE, 0x1000, 0x2000, 5)];
        assert_eq!(
            validate_segments(&s, KERNEL_LOAD_BASE, 0x2000),
            Err(LoadError::SegmentMemorySmallerThanFile)
        );
    }

    #[test]
    fn rejects_physical_mismatch() {
        let mut s = seg(KERNEL_LOAD_BASE, 0x1000, 0x1000, 5);
        s.p_paddr = KERNEL_LOAD_BASE + 0x1000;
        assert_eq!(
            validate_segments(&[s], KERNEL_LOAD_BASE, 0x1000),
            Err(LoadError::SegmentNotIdentityMapped)
        );
    }

    #[test]
    fn alignment_helpers() {
        assert_eq!(align_down(0x1fff), 0x1000);
        assert_eq!(align_up(0x1001).unwrap(), 0x2000);
        assert_eq!(align_up(u64::MAX), Err(LoadError::SegmentOutsideWindow));
    }

    #[test]
    fn header_rejects_wrong_class_and_machine() {
        let hdr = ElfHeader {
            class: 1,
            data: ELFDATA2LSB,
            elf_type: ET_EXEC,
            machine: EM_X86_64,
            entry: 0,
            phoff: 64,
            phentsize: 56,
            phnum: 4,
        };
        assert_eq!(validate_header(&hdr, 0x1000), Err(LoadError::NotElf64));
        let hdr = ElfHeader { machine: 3, ..hdr };
        assert_eq!(validate_header(&hdr, 0x1000), Err(LoadError::WrongMachine));
        let hdr = ElfHeader { phnum: 0, ..hdr };
        assert_eq!(
            validate_header(&hdr, 0x1000),
            Err(LoadError::BadSegmentCount)
        );
        let hdr = ElfHeader {
            phoff: 0xfff,
            ..hdr
        };
        assert_eq!(
            validate_header(&hdr, 0x1000),
            Err(LoadError::ProgramHeadersOutOfFile)
        );
    }
}
