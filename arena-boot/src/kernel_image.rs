//! Parsing and validation of the embedded kernel ELF.
//!
//! Parsing happens here; *policy* (window bounds, overlap, entry executability)
//! is delegated to [`arena_abi::elf`], the same code the kernel and host tests
//! use. The loader only adds the UEFI-specific step of copying bytes into the
//! reserved image window.

use arena_abi::elf::{self, ElfHeader, LoadError, ProgramSegment};
use arena_abi::marker;

use crate::serial;

/// Print every program header of a kernel image, for failure diagnosis.
///
/// Emitted only after a rejection: the loader has no other way to show an
/// operator why a layout was refused, and the headers are exactly the input
/// to that decision.
pub fn dump_program_headers(bytes: &[u8]) {
    let Ok(hdr) = read_header(bytes) else {
        return;
    };
    for i in 0..hdr.phnum as usize {
        let off = hdr.phoff as usize + i * hdr.phentsize as usize;
        let (Ok(p_type), Ok(p_flags), Ok(p_offset), Ok(vaddr), Ok(paddr), Ok(filesz), Ok(memsz)) = (
            read_u32(bytes, off),
            read_u32(bytes, off + 4),
            read_u64(bytes, off + 8),
            read_u64(bytes, off + 16),
            read_u64(bytes, off + 24),
            read_u64(bytes, off + 32),
            read_u64(bytes, off + 40),
        ) else {
            return;
        };
        serial::print(marker::BOOT);
        serial::print(" phdr type=");
        serial::print_u64(p_type as u64);
        serial::print(" flags=");
        serial::print_u64(p_flags as u64);
        serial::print(" off=");
        serial::print_hex(p_offset);
        serial::print(" vaddr=");
        serial::print_hex(vaddr);
        serial::print(" paddr=");
        serial::print_hex(paddr);
        serial::print(" filesz=");
        serial::print_hex(filesz);
        serial::print(" memsz=");
        serial::print_hex(memsz);
        serial::print("\n");
    }
}

/// Parsed view of a kernel ELF: header, loadable segments, entry.
pub struct ParsedKernel<'a> {
    /// Raw ELF bytes.
    pub bytes: &'a [u8],
    /// Validated segments (only `PT_LOAD` entries).
    pub segments: [ProgramSegment; elf::LOADER_MAX_SEGMENTS],
    /// Number of entries in `segments`.
    pub segment_count: usize,
    /// Entry point (virtual == physical after validation).
    pub entry: u64,
    /// Validated placement policy.
    pub policy: elf::LoaderPolicy,
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, LoadError> {
    let s = bytes.get(off..off + 2).ok_or(LoadError::ProgramHeadersOutOfFile)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, LoadError> {
    let s = bytes.get(off..off + 4).ok_or(LoadError::ProgramHeadersOutOfFile)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64, LoadError> {
    let s = bytes
        .get(off..off + 8)
        .ok_or(LoadError::ProgramHeadersOutOfFile)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_header(bytes: &[u8]) -> Result<ElfHeader, LoadError> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return Err(LoadError::NotElf);
    }
    Ok(ElfHeader {
        class: bytes[4],
        data: bytes[5],
        elf_type: read_u16(bytes, 16)?,
        machine: read_u16(bytes, 18)?,
        entry: read_u64(bytes, 24)?,
        phoff: read_u64(bytes, 32)?,
        phentsize: read_u16(bytes, 54)?,
        phnum: read_u16(bytes, 56)?,
    })
}

/// Parse and fully validate a kernel ELF.
///
/// The rules are [`elf::validate_header`] and [`elf::validate_segments`], which
/// are host-tested against the same corpus the kernel trusts.
pub fn parse(bytes: &[u8]) -> Result<ParsedKernel<'_>, LoadError> {
    let hdr = read_header(bytes)?;
    elf::validate_header(&hdr, bytes.len())?;
    if hdr.phnum as usize > elf::LOADER_MAX_SEGMENTS {
        return Err(LoadError::TooManySegments);
    }

    let mut all = [ProgramSegment::ZERO; elf::LOADER_MAX_SEGMENTS];
    let mut n = 0usize;
    for i in 0..hdr.phnum as usize {
        let off = hdr.phoff as usize + i * hdr.phentsize as usize;
        let p = ProgramSegment {
            p_type: read_u32(bytes, off)?,
            p_flags: read_u32(bytes, off + 4)?,
            p_offset: read_u64(bytes, off + 8)?,
            p_vaddr: read_u64(bytes, off + 16)?,
            p_paddr: read_u64(bytes, off + 24)?,
            p_filesz: read_u64(bytes, off + 32)?,
            p_memsz: read_u64(bytes, off + 40)?,
        };
        if p.is_load() {
            all[n] = p;
            n += 1;
        }
    }
    let policy = elf::validate_segments(&all[..n], hdr.entry, bytes.len())?;
    Ok(ParsedKernel {
        bytes,
        segments: all,
        segment_count: n,
        entry: hdr.entry,
        policy,
    })
}
