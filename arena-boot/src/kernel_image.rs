//! Parsing and validation of the embedded relocatable PIE kernel ELF.
//!
//! Parsing happens here; *policy* (window bounds, overlap, entry
//! executability, `R_X86_64_RELATIVE` relocation validation) is delegated to
//! [`arena_abi::elf`], the same code host tests exercise.

use arena_abi::elf::{self, ElfHeader, LoadError, ProgramSegment, RelocTable};

/// Decode every program header without applying the placement policy.
///
/// Used only to explain a rejection: `parse` stops at the first policy
/// violation, and on a firmware boot there is no other way to observe the
/// layout that was refused. Returns the number of headers, or `None` if the
/// headers themselves can't be read.
pub fn raw_program_headers(
    bytes: &[u8],
) -> Option<(usize, [ProgramSegment; elf::LOADER_MAX_SEGMENTS])> {
    let hdr = read_header(bytes).ok()?;
    let mut all = [ProgramSegment::ZERO; elf::LOADER_MAX_SEGMENTS];
    let mut n = 0usize;
    for i in 0..(hdr.phnum as usize).min(elf::ELF64_MAX_PHDRS) {
        if n >= elf::LOADER_MAX_SEGMENTS {
            break;
        }
        let off = hdr.phoff as usize + i * hdr.phentsize as usize;
        all[n] = ProgramSegment {
            p_type: read_u32(bytes, off).ok()?,
            p_flags: read_u32(bytes, off + 4).ok()?,
            p_offset: read_u64(bytes, off + 8).ok()?,
            p_vaddr: read_u64(bytes, off + 16).ok()?,
            p_paddr: read_u64(bytes, off + 24).ok()?,
            p_filesz: read_u64(bytes, off + 32).ok()?,
            p_memsz: read_u64(bytes, off + 40).ok()?,
        };
        n += 1;
    }
    Some((n, all))
}

/// Parsed view of a relocatable kernel ELF: header, loadable segments,
/// entry offset, and validated `R_X86_64_RELATIVE` relocations.
pub struct ParsedKernel<'a> {
    /// Raw ELF bytes.
    pub bytes: &'a [u8],
    /// Validated segments (only `PT_LOAD` entries).
    pub segments: [ProgramSegment; elf::LOADER_MAX_SEGMENTS],
    /// Number of entries in `segments`.
    pub segment_count: usize,
    /// Link-time entry point (relative to link base).
    pub entry: u64,
    /// Validated placement policy.
    pub policy: elf::LoaderPolicy,
    /// Validated `R_X86_64_RELATIVE` relocation slice inside `bytes`.
    pub relocs: RelocTable,
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, LoadError> {
    let s = bytes
        .get(off..off + 2)
        .ok_or(LoadError::ProgramHeadersOutOfFile)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, LoadError> {
    let s = bytes
        .get(off..off + 4)
        .ok_or(LoadError::ProgramHeadersOutOfFile)?;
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

/// Parse and fully validate a relocatable PIE kernel ELF.
///
/// The rules are [`elf::validate_header`], [`elf::validate_segments`], and
/// [`elf::validate_dynamic_relocations`], which are host-tested against the
/// same corpus the kernel trusts.
pub fn parse(bytes: &[u8]) -> Result<ParsedKernel<'_>, LoadError> {
    let hdr = read_header(bytes)?;
    elf::validate_header(&hdr, bytes.len())?;

    let mut all = [ProgramSegment::ZERO; elf::LOADER_MAX_SEGMENTS];
    let mut n = 0usize;
    let mut dynamic_seg: Option<ProgramSegment> = None;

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
        match p.p_type {
            elf::PT_LOAD => {
                if n >= elf::LOADER_MAX_SEGMENTS {
                    return Err(LoadError::TooManySegments);
                }
                all[n] = p;
                n += 1;
            }
            elf::PT_DYNAMIC => {
                if dynamic_seg.is_some() {
                    return Err(LoadError::UnsupportedProgramHeader);
                }
                dynamic_seg = Some(p);
            }
            elf::PT_INTERP | elf::PT_TLS => {
                return Err(LoadError::UnsupportedProgramHeader);
            }
            _ => {}
        }
    }
    let policy = elf::validate_segments(&all[..n], hdr.entry, bytes.len())?;
    let relocs = elf::validate_dynamic_relocations(&all[..n], &policy, dynamic_seg, bytes)?;
    Ok(ParsedKernel {
        bytes,
        segments: all,
        segment_count: n,
        entry: hdr.entry,
        policy,
        relocs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal ELF64 static-PIE image (`ET_DYN`) with one `PT_LOAD` segment.
    fn tiny_elf(payload: &[u8]) -> Vec<u8> {
        const EHDR: usize = 64;
        const PHDR: usize = 56;
        let seg_off = EHDR + PHDR;
        let mut f = vec![0u8; seg_off + payload.len()];
        f[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        f[4] = 2; // ELFCLASS64
        f[5] = 1; // ELFDATA2LSB
        f[6] = 1; // EV_CURRENT
        f[16..18].copy_from_slice(&elf::ET_DYN.to_le_bytes()); // ET_DYN
        f[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        f[20..24].copy_from_slice(&1u32.to_le_bytes()); // version
        f[24..32].copy_from_slice(&0u64.to_le_bytes()); // entry
        f[32..40].copy_from_slice(&(EHDR as u64).to_le_bytes()); // phoff
        f[52..54].copy_from_slice(&(EHDR as u16).to_le_bytes()); // ehsize
        f[54..56].copy_from_slice(&(PHDR as u16).to_le_bytes()); // phentsize
        f[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        let p = EHDR;
        f[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        f[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // R|X
        f[p + 8..p + 16].copy_from_slice(&(seg_off as u64).to_le_bytes());
        f[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes());
        f[p + 24..p + 32].copy_from_slice(&0u64.to_le_bytes());
        f[p + 32..p + 40].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        f[p + 40..p + 48].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        f[seg_off..].copy_from_slice(payload);
        f
    }

    #[test]
    fn raw_program_headers_matches_parse_for_a_valid_image() {
        let elf = tiny_elf(b"HELLO-WORLD");
        let parsed = parse(&elf).expect("valid image");
        let (count, headers) = raw_program_headers(&elf).expect("headers");
        assert_eq!(count, parsed.segment_count);
        assert_eq!(headers[0].p_vaddr, parsed.segments[0].p_vaddr);
        assert_eq!(headers[0].p_filesz, parsed.segments[0].p_filesz);
    }

    #[test]
    fn rejects_non_pie_et_exec_and_pt_interp() {
        let mut exec = tiny_elf(b"HELLO-WORLD");
        exec[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        assert_eq!(parse(&exec).err(), Some(LoadError::NotExecutable));

        let mut interp = tiny_elf(b"HELLO-WORLD");
        interp[64..68].copy_from_slice(&elf::PT_INTERP.to_le_bytes());
        assert_eq!(
            parse(&interp).err(),
            Some(LoadError::UnsupportedProgramHeader)
        );
    }

    #[test]
    fn segment_file_bytes_are_the_bytes_that_get_loaded() {
        // The loader hashes, per segment, `file[p_offset..][..p_filesz]` and
        // compares it with the mapped copy. For that to be a meaningful
        // integrity check the file slice must be exactly the payload.
        let payload = b"HELLO-WORLD";
        let elf = tiny_elf(payload);
        let parsed = parse(&elf).expect("valid image");
        let seg = parsed.segments[0];
        let start = seg.p_offset as usize;
        let end = start + seg.p_filesz as usize;
        assert_eq!(&elf[start..end], payload);
    }

    #[test]
    fn whole_file_digest_is_not_the_segment_digest() {
        // Documents the defect this replaced: hashing the entire ELF and
        // comparing it against the loaded window can never match, because the
        // window does not contain the ELF header or program headers.
        let elf = tiny_elf(b"HELLO-WORLD");
        let parsed = parse(&elf).expect("valid image");
        let window_len: usize = parsed.segments[..parsed.segment_count]
            .iter()
            .map(|s| s.p_memsz as usize)
            .sum();
        assert!(elf.len() > window_len, "file must exceed the loaded window");
    }
}
