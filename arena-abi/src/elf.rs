//! Kernel ELF loader contract (ABI version 1, relocatable static PIE).
//!
//! The loader embeds the kernel ELF and maps it itself (no firmware
//! `LoadImage`), which gives full control over placement, zero-fill,
//! relocation and duplicate-load detection. This module defines what a valid
//! image is and the loader's size/alignment limits so the kernel and the host
//! tools enforce the exact same rules.
//!
//! # Load model (ABI version 1)
//!
//! * Relocatable static PIE (`ET_DYN`): the kernel is linked from base `0x0`
//!   with `R_X86_64_RELATIVE` relocations only (no external symbols, no
//!   `PT_INTERP`, no `DT_NEEDED`, no PLT/GOT symbol imports).
//! * Identity mapping: the loader allocates physical memory for the kernel
//!   window, stack, handoff page and arena using UEFI
//!   `AllocatePages(AllocateAnyPages, EfiLoaderData, ...)`.
//! * Every `PT_LOAD` segment is page-aligned down/up; `p_memsz` beyond
//!   `p_filesz` is zero-filled; `p_vaddr == p_paddr` is required.
//! * Segments must fit within [`KERNEL_WINDOW_SIZE`], must not overlap after
//!   page alignment, and `e_entry` must lie inside an executable segment.
//! * Every relocation target must be 8-byte aligned inside a writable `PT_LOAD`
//!   segment and resolve inside the loaded image window.

/// Maximum size of the kernel image window (kernel + zero-fill).
pub const KERNEL_WINDOW_SIZE: u64 = 16 * 1024 * 1024;

/// Bytes of stack allocated (grows down from `stack_top`).
pub const KERNEL_STACK_SIZE: u64 = 96 * 1024;

/// Page size assumed throughout the loader and kernel (4 KiB).
pub const PAGE_SIZE: u64 = 4096;

/// ELF machine type for x86-64.
pub const EM_X86_64: u16 = 62;

/// System V ABI class 2: 64-bit.
pub const ELFCLASS64: u8 = 2;

/// Little-endian ELF data encoding.
pub const ELFDATA2LSB: u8 = 1;

/// `ET_DYN`: relocatable position-independent executable.
pub const ET_DYN: u16 = 3;

/// `PT_LOAD` program header type.
pub const PT_LOAD: u32 = 1;

/// `PT_DYNAMIC` program header type.
pub const PT_DYNAMIC: u32 = 2;

/// `PT_INTERP` program header type (forbidden in a freestanding kernel).
pub const PT_INTERP: u32 = 3;

/// `PT_TLS` program header type (forbidden in P00 kernel).
pub const PT_TLS: u32 = 7;

/// Segment flag: executable.
pub const PF_X: u32 = 1;

/// Segment flag: writable.
pub const PF_W: u32 = 2;

/// Maximum `PT_LOAD` segments the loader accepts / records.
pub const LOADER_MAX_SEGMENTS: usize = 8;

/// Maximum total ELF program headers accepted.
pub const ELF64_MAX_PHDRS: usize = 64;

/// Size of the x86-64 ELF64 program header in bytes (`e_phentsize`).
pub const ELF64_PHDR_SIZE: usize = 56;

/// Size of one `Elf64_Dyn` entry in bytes.
pub const ELF64_DYN_SIZE: usize = 16;

/// Size of one `Elf64_Rela` entry in bytes.
pub const ELF64_RELA_SIZE: usize = 24;

/// Maximum `R_X86_64_RELATIVE` entries accepted in one kernel image.
pub const MAX_RELOCATIONS: usize = 4096;

/// `DT_NULL` dynamic tag.
pub const DT_NULL: i64 = 0;
/// `DT_NEEDED` dynamic tag (forbidden).
pub const DT_NEEDED: i64 = 1;
/// `DT_PLTRELSZ` dynamic tag (forbidden).
pub const DT_PLTRELSZ: i64 = 2;
/// `DT_RELA` dynamic tag.
pub const DT_RELA: i64 = 7;
/// `DT_RELASZ` dynamic tag.
pub const DT_RELASZ: i64 = 8;
/// `DT_RELAENT` dynamic tag.
pub const DT_RELAENT: i64 = 9;
/// `DT_REL` dynamic tag (forbidden).
pub const DT_REL: i64 = 17;
/// `DT_RELSZ` dynamic tag (forbidden).
pub const DT_RELSZ: i64 = 18;
/// `DT_JMPREL` dynamic tag (forbidden).
pub const DT_JMPREL: i64 = 23;

/// `R_X86_64_NONE` relocation type.
pub const R_X86_64_NONE: u32 = 0;
/// `R_X86_64_RELATIVE` relocation type (`*target = base + addend`).
pub const R_X86_64_RELATIVE: u32 = 8;

/// Bytes allocated for the loader arena: two memory-map buffers, the segment
/// record array, and slack for UEFI request-size growth.
pub const LOADER_ARENA_SIZE: u64 = 1024 * 1024;

/// Upper bound accepted for a single memory descriptor stride.
pub const MAX_DESCRIPTOR_STRIDE: u64 = 4096;

/// Validated description of the kernel image, produced by [`validate_segments`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoaderPolicy {
    /// Highest page-aligned end address of any segment (relative to link base).
    pub image_end: u64,
    /// Lowest page-aligned start address (relative to link base).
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

/// Validated `R_X86_64_RELATIVE` relocation table slice inside the ELF file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocTable {
    /// Byte offset inside the ELF file where `.rela.dyn` starts.
    pub file_offset: usize,
    /// Number of [`ELF64_RELA_SIZE`]-byte entries in `.rela.dyn`.
    pub count: usize,
}

impl RelocTable {
    /// Empty relocation table.
    pub const EMPTY: Self = Self {
        file_offset: 0,
        count: 0,
    };
}

/// Decoded `Elf64_Rela` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// Link-time virtual offset to patch.
    pub r_offset: u64,
    /// Relocation type (`R_X86_64_*`).
    pub r_type: u32,
    /// Symbol index (must be 0 for `R_X86_64_RELATIVE`).
    pub r_sym: u32,
    /// Signed addend added to the load bias.
    pub r_addend: i64,
}

/// One program header, as seen by the loader and by host tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramSegment {
    /// `p_type` (`PT_LOAD` = 1, `PT_DYNAMIC` = 2, ...).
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
    /// `e_type` is not `ET_DYN` (static PIE).
    NotExecutable,
    /// `e_phentsize` is not the 56-byte x86-64 program header size.
    BadProgramHeaderSize,
    /// `e_phnum` is zero or exceeds [`ELF64_MAX_PHDRS`].
    BadSegmentCount,
    /// Program headers extend past the ELF bytes that were read.
    ProgramHeadersOutOfFile,
    /// A segment lies outside `[0, KERNEL_WINDOW_SIZE)`.
    SegmentOutsideWindow,
    /// A segment's file range extends past the ELF bytes that were read.
    SegmentFileOutOfBounds,
    /// `p_memsz < p_filesz`.
    SegmentMemorySmallerThanFile,
    /// `p_vaddr != p_paddr`.
    SegmentNotIdentityMapped,
    /// Two segments overlap after page alignment.
    SegmentOverlap,
    /// Entry point is not inside an executable segment.
    EntryNotExecutable,
    /// More than [`LOADER_MAX_SEGMENTS`] `PT_LOAD` segments.
    TooManySegments,
    /// No `PT_LOAD` segments at all.
    NoLoadableSegments,
    /// Forbidden or duplicate program header (`PT_INTERP`, `PT_TLS`, multiple `PT_DYNAMIC`).
    UnsupportedProgramHeader,
    /// Malformed `PT_DYNAMIC` table.
    BadDynamicTable,
    /// Dynamic linkage tags (`DT_NEEDED`, `DT_JMPREL`, `DT_REL`) are forbidden.
    DynamicLinkageNotAllowed,
    /// Relocation type or symbol index is not `R_X86_64_RELATIVE` (sym 0).
    UnsupportedRelocation,
    /// Relocation target offset or addend lies outside a writable segment / window.
    RelocationOutOfBounds,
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
            LoadError::EntryNotExecutable => "entry-not-executable",
            LoadError::TooManySegments => "too-many-segments",
            LoadError::NoLoadableSegments => "no-loadable-segments",
            LoadError::UnsupportedProgramHeader => "unsupported-program-header",
            LoadError::BadDynamicTable => "bad-dynamic-table",
            LoadError::DynamicLinkageNotAllowed => "dynamic-linkage-not-allowed",
            LoadError::UnsupportedRelocation => "unsupported-relocation",
            LoadError::RelocationOutOfBounds => "relocation-out-of-bounds",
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

/// Validate the file/header-level properties of a relocatable PIE kernel image.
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
    if hdr.elf_type != ET_DYN {
        return Err(LoadError::NotExecutable);
    }
    if hdr.phentsize as usize != ELF64_PHDR_SIZE {
        return Err(LoadError::BadProgramHeaderSize);
    }
    if hdr.phnum == 0 || hdr.phnum as usize > ELF64_MAX_PHDRS {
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

/// Validate all `PT_LOAD` segments of a PIE kernel image.
///
/// Enforces window size bounds, identity link-time `p_vaddr == p_paddr`, file
/// bounds, page-aligned non-overlap, and that the entry point lies inside an
/// executable segment.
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
        if end > KERNEL_WINDOW_SIZE {
            return Err(LoadError::SegmentOutsideWindow);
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
    let window_span = highest
        .checked_sub(lowest)
        .ok_or(LoadError::SegmentOutsideWindow)?;
    if window_span == 0 || window_span > KERNEL_WINDOW_SIZE {
        return Err(LoadError::SegmentOutsideWindow);
    }

    let mut entry_ok = false;
    for seg in seen.iter().take(seen_n) {
        if seg.p_vaddr <= entry && entry < seg.p_vaddr + seg.p_memsz {
            if seg.p_flags & PF_X == 0 {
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

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, LoadError> {
    let s = bytes.get(off..off + 8).ok_or(LoadError::BadDynamicTable)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_i64_le(bytes: &[u8], off: usize) -> Result<i64, LoadError> {
    Ok(read_u64_le(bytes, off)? as i64)
}

/// Decode one `Elf64_Rela` entry from `bytes` starting at `table.file_offset`.
///
/// Returns `None` if `index >= table.count` or the bytes are out of range.
pub fn decode_rela(bytes: &[u8], table: RelocTable, index: usize) -> Option<Relocation> {
    if index >= table.count {
        return None;
    }
    let off = table.file_offset.checked_add(index * ELF64_RELA_SIZE)?;
    let s = bytes.get(off..off + ELF64_RELA_SIZE)?;
    let r_offset = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
    let r_info = u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]);
    let r_addend = i64::from_le_bytes([s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]]);
    Some(Relocation {
        r_offset,
        r_type: (r_info & 0xffff_ffff) as u32,
        r_sym: (r_info >> 32) as u32,
        r_addend,
    })
}

/// Parse and validate `PT_DYNAMIC` and every `R_X86_64_RELATIVE` relocation.
///
/// Rejects dynamic linkage (`DT_NEEDED`, `DT_REL`, `DT_JMPREL`), unknown
/// relocation types, nonzero symbol indices, unaligned targets, targets outside
/// a writable `PT_LOAD` segment, and out-of-window addends.
pub fn validate_dynamic_relocations(
    load_segments: &[ProgramSegment],
    policy: &LoaderPolicy,
    dynamic_seg: Option<ProgramSegment>,
    bytes: &[u8],
) -> Result<RelocTable, LoadError> {
    let Some(dyn_seg) = dynamic_seg else {
        return Ok(RelocTable::EMPTY);
    };
    let dyn_off = usize::try_from(dyn_seg.p_offset).map_err(|_| LoadError::BadDynamicTable)?;
    let dyn_sz = usize::try_from(dyn_seg.p_filesz).map_err(|_| LoadError::BadDynamicTable)?;
    let dyn_end = dyn_off
        .checked_add(dyn_sz)
        .ok_or(LoadError::BadDynamicTable)?;
    if dyn_end > bytes.len()
        || dyn_sz == 0
        || !dyn_sz.is_multiple_of(ELF64_DYN_SIZE)
        || dyn_sz > 4096
    {
        return Err(LoadError::BadDynamicTable);
    }

    let mut rela_addr: Option<u64> = None;
    let mut rela_sz: u64 = 0;
    let mut rela_ent: Option<u64> = None;
    let mut saw_null = false;

    for off in (dyn_off..dyn_end).step_by(ELF64_DYN_SIZE) {
        let tag = read_i64_le(bytes, off)?;
        let val = read_u64_le(bytes, off + 8)?;
        match tag {
            DT_NULL => {
                saw_null = true;
                break;
            }
            DT_NEEDED | DT_REL | DT_RELSZ | DT_JMPREL | DT_PLTRELSZ => {
                return Err(LoadError::DynamicLinkageNotAllowed);
            }
            DT_RELA => rela_addr = Some(val),
            DT_RELASZ => rela_sz = val,
            DT_RELAENT => rela_ent = Some(val),
            _ => {}
        }
    }
    if !saw_null {
        return Err(LoadError::BadDynamicTable);
    }
    if rela_sz == 0 {
        return Ok(RelocTable::EMPTY);
    }

    let rela_vaddr = rela_addr.ok_or(LoadError::BadDynamicTable)?;
    if rela_ent != Some(ELF64_RELA_SIZE as u64) || !rela_sz.is_multiple_of(ELF64_RELA_SIZE as u64) {
        return Err(LoadError::BadDynamicTable);
    }
    let count = (rela_sz / ELF64_RELA_SIZE as u64) as usize;
    if count > MAX_RELOCATIONS {
        return Err(LoadError::BadDynamicTable);
    }
    let rela_vaddr_end = rela_vaddr
        .checked_add(rela_sz)
        .ok_or(LoadError::BadDynamicTable)?;

    // Locate the `.rela.dyn` table inside one PT_LOAD segment's file bytes.
    let mut file_offset: Option<usize> = None;
    for seg in load_segments {
        let seg_file_end = seg.p_vaddr.saturating_add(seg.p_filesz);
        if rela_vaddr >= seg.p_vaddr && rela_vaddr_end <= seg_file_end {
            let delta = rela_vaddr - seg.p_vaddr;
            let foff = seg
                .p_offset
                .checked_add(delta)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or(LoadError::BadDynamicTable)?;
            let fend = foff
                .checked_add(rela_sz as usize)
                .ok_or(LoadError::BadDynamicTable)?;
            if fend <= bytes.len() {
                file_offset = Some(foff);
                break;
            }
        }
    }
    let file_offset = file_offset.ok_or(LoadError::BadDynamicTable)?;
    let table = RelocTable { file_offset, count };

    for idx in 0..count {
        let rela = decode_rela(bytes, table, idx).ok_or(LoadError::BadDynamicTable)?;
        if rela.r_sym != 0 {
            return Err(LoadError::UnsupportedRelocation);
        }
        match rela.r_type {
            R_X86_64_NONE => {}
            R_X86_64_RELATIVE => {
                if !rela.r_offset.is_multiple_of(8) {
                    return Err(LoadError::RelocationOutOfBounds);
                }
                let slot_end = rela
                    .r_offset
                    .checked_add(8)
                    .ok_or(LoadError::RelocationOutOfBounds)?;
                let in_writable = load_segments.iter().any(|seg| {
                    (seg.p_flags & PF_W) != 0
                        && rela.r_offset >= seg.p_vaddr
                        && slot_end <= seg.p_vaddr.saturating_add(seg.p_memsz)
                });
                if !in_writable {
                    return Err(LoadError::RelocationOutOfBounds);
                }
                let addend = rela.r_addend as i128;
                if addend < policy.image_start as i128 || addend > policy.image_end as i128 {
                    return Err(LoadError::RelocationOutOfBounds);
                }
            }
            _ => return Err(LoadError::UnsupportedRelocation),
        }
    }

    Ok(table)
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
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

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

    fn push_dyn(buf: &mut Vec<u8>, tag: i64, val: u64) {
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(&val.to_le_bytes());
    }

    fn push_rela(buf: &mut Vec<u8>, offset: u64, r_type: u32, r_sym: u32, addend: i64) {
        buf.extend_from_slice(&offset.to_le_bytes());
        let info = ((r_sym as u64) << 32) | (r_type as u64);
        buf.extend_from_slice(&info.to_le_bytes());
        buf.extend_from_slice(&addend.to_le_bytes());
    }

    #[test]
    fn accepts_a_single_windowed_segment() {
        let s = [seg(0, 0x3000, 0x3000, 5)];
        let p = validate_segments(&s, 0x10, 0x3000).unwrap();
        assert_eq!(p.segment_count, 1);
        assert_eq!(p.image_start, 0);
        assert_eq!(p.image_end, 0x3000);
    }

    #[test]
    fn rejects_segment_past_window() {
        let s = [seg(KERNEL_WINDOW_SIZE, 0x1000, 0x1000, 5)];
        assert_eq!(
            validate_segments(&s, KERNEL_WINDOW_SIZE + 0x10, 0x1000),
            Err(LoadError::SegmentOutsideWindow)
        );
    }

    #[test]
    fn rejects_overlap() {
        let s = [seg(0, 0x2000, 0x2000, 5), seg(0x1000, 0x2000, 0x2000, 5)];
        assert_eq!(
            validate_segments(&s, 0, 0x2000),
            Err(LoadError::SegmentOverlap)
        );
    }

    #[test]
    fn rejects_non_executable_entry() {
        let s = [seg(0, 0x1000, 0x1000, 6)];
        assert_eq!(
            validate_segments(&s, 0x10, 0x1000),
            Err(LoadError::EntryNotExecutable)
        );
    }

    #[test]
    fn rejects_memsz_smaller_than_filesz() {
        let s = [seg(0, 0x1000, 0x2000, 5)];
        assert_eq!(
            validate_segments(&s, 0, 0x2000),
            Err(LoadError::SegmentMemorySmallerThanFile)
        );
    }

    #[test]
    fn rejects_physical_mismatch() {
        let mut s = seg(0, 0x1000, 0x1000, 5);
        s.p_paddr = 0x1000;
        assert_eq!(
            validate_segments(&[s], 0, 0x1000),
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
    fn header_rejects_wrong_class_machine_and_type() {
        let valid = ElfHeader {
            class: ELFCLASS64,
            data: ELFDATA2LSB,
            elf_type: ET_DYN,
            machine: EM_X86_64,
            entry: 0,
            phoff: 64,
            phentsize: 56,
            phnum: 4,
        };
        assert_eq!(validate_header(&valid, 0x1000), Ok(()));
        assert_eq!(
            validate_header(&ElfHeader { class: 1, ..valid }, 0x1000),
            Err(LoadError::NotElf64)
        );
        assert_eq!(
            validate_header(
                &ElfHeader {
                    machine: 3,
                    ..valid
                },
                0x1000
            ),
            Err(LoadError::WrongMachine)
        );
        assert_eq!(
            validate_header(
                &ElfHeader {
                    elf_type: 2,
                    ..valid
                },
                0x1000
            ),
            Err(LoadError::NotExecutable)
        );
        assert_eq!(
            validate_header(&ElfHeader { phnum: 0, ..valid }, 0x1000),
            Err(LoadError::BadSegmentCount)
        );
        assert_eq!(
            validate_header(
                &ElfHeader {
                    phoff: 0xfff,
                    ..valid
                },
                0x1000
            ),
            Err(LoadError::ProgramHeadersOutOfFile)
        );
    }

    #[test]
    fn dynamic_relocations_accept_valid_relative_and_reject_violations() {
        let mut bytes = vec![0u8; 0x3000];
        // Layout:
        // [0x0000..0x1000): RX code
        // [0x1000..0x2000): R rodata + .rela.dyn (vaddr 0x1100, foff 0x1100)
        // [0x2000..0x3000): RW data + .dynamic (vaddr 0x2100, foff 0x2100)
        let load = [
            ProgramSegment {
                p_type: PT_LOAD,
                p_flags: 5,
                p_offset: 0,
                p_vaddr: 0,
                p_paddr: 0,
                p_filesz: 0x100,
                p_memsz: 0x100,
            },
            ProgramSegment {
                p_type: PT_LOAD,
                p_flags: 4,
                p_offset: 0x1000,
                p_vaddr: 0x1000,
                p_paddr: 0x1000,
                p_filesz: 0x200,
                p_memsz: 0x200,
            },
            ProgramSegment {
                p_type: PT_LOAD,
                p_flags: 6,
                p_offset: 0x2000,
                p_vaddr: 0x2000,
                p_paddr: 0x2000,
                p_filesz: 0x200,
                p_memsz: 0x200,
            },
        ];
        let policy = validate_segments(&load, 0, bytes.len()).unwrap();

        let mut rela = Vec::new();
        push_rela(&mut rela, 0x2008, R_X86_64_RELATIVE, 0, 0x1020);
        bytes[0x1100..0x1100 + rela.len()].copy_from_slice(&rela);

        let mut dyn_bytes = Vec::new();
        push_dyn(&mut dyn_bytes, DT_RELA, 0x1100);
        push_dyn(&mut dyn_bytes, DT_RELASZ, rela.len() as u64);
        push_dyn(&mut dyn_bytes, DT_RELAENT, ELF64_RELA_SIZE as u64);
        push_dyn(&mut dyn_bytes, DT_NULL, 0);
        bytes[0x2100..0x2100 + dyn_bytes.len()].copy_from_slice(&dyn_bytes);

        let dyn_seg = ProgramSegment {
            p_type: PT_DYNAMIC,
            p_flags: 6,
            p_offset: 0x2100,
            p_vaddr: 0x2100,
            p_paddr: 0x2100,
            p_filesz: dyn_bytes.len() as u64,
            p_memsz: dyn_bytes.len() as u64,
        };

        let tbl = validate_dynamic_relocations(&load, &policy, Some(dyn_seg), &bytes).unwrap();
        assert_eq!(tbl.count, 1);
        assert_eq!(tbl.file_offset, 0x1100);
        let decoded = decode_rela(&bytes, tbl, 0).unwrap();
        assert_eq!(decoded.r_offset, 0x2008);
        assert_eq!(decoded.r_type, R_X86_64_RELATIVE);
        assert_eq!(decoded.r_addend, 0x1020);

        // Reject relocation targeting read-only segment (W^X).
        let mut ro_bytes = bytes.clone();
        let mut bad_rela = Vec::new();
        push_rela(&mut bad_rela, 0x1008, R_X86_64_RELATIVE, 0, 0x20);
        ro_bytes[0x1100..0x1100 + bad_rela.len()].copy_from_slice(&bad_rela);
        assert_eq!(
            validate_dynamic_relocations(&load, &policy, Some(dyn_seg), &ro_bytes),
            Err(LoadError::RelocationOutOfBounds)
        );

        // Reject unaligned relocation target.
        let mut unaligned = bytes.clone();
        bad_rela.clear();
        push_rela(&mut bad_rela, 0x2004, R_X86_64_RELATIVE, 0, 0x20);
        unaligned[0x1100..0x1100 + bad_rela.len()].copy_from_slice(&bad_rela);
        assert_eq!(
            validate_dynamic_relocations(&load, &policy, Some(dyn_seg), &unaligned),
            Err(LoadError::RelocationOutOfBounds)
        );

        // Reject unsupported relocation type (e.g. R_X86_64_64 = 1).
        let mut bad_type = bytes.clone();
        bad_rela.clear();
        push_rela(&mut bad_rela, 0x2008, 1, 0, 0x20);
        bad_type[0x1100..0x1100 + bad_rela.len()].copy_from_slice(&bad_rela);
        assert_eq!(
            validate_dynamic_relocations(&load, &policy, Some(dyn_seg), &bad_type),
            Err(LoadError::UnsupportedRelocation)
        );

        // Reject DT_NEEDED dynamic linkage.
        let mut needed = bytes.clone();
        let mut bad_dyn = Vec::new();
        push_dyn(&mut bad_dyn, DT_NEEDED, 0);
        push_dyn(&mut bad_dyn, DT_NULL, 0);
        needed[0x2100..0x2100 + bad_dyn.len()].copy_from_slice(&bad_dyn);
        assert_eq!(
            validate_dynamic_relocations(&load, &policy, Some(dyn_seg), &needed),
            Err(LoadError::DynamicLinkageNotAllowed)
        );
    }
}
