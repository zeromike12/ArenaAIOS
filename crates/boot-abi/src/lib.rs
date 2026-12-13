#![no_std]

//! Stable, versioned boot handoff shared by the ArenaOS UEFI loader and kernel.

pub const HANDOFF_MAGIC: u64 = 0x4152_454e_414f_5330; // "ARENAOS0"
pub const HANDOFF_VERSION: u32 = 1;
pub const REQUIRED_FLAGS: u64 = 0;
pub const FLAG_FRAMEBUFFER_VALID: u64 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub size: u32,
    pub flags: u64,
    /// Physical address, identity-mapped at handoff; valid until P02 changes mappings.
    pub memory_map: u64,
    pub memory_map_size: u64,
    pub memory_descriptor_size: u32,
    pub memory_descriptor_version: u32,
    /// GOP framebuffer physical address and geometry; zeroed when unavailable.
    pub framebuffer_base: u64,
    pub framebuffer_size: u64,
    pub framebuffer_width: u32,
    pub framebuffer_height: u32,
    pub framebuffer_stride: u32,
    pub framebuffer_format: u32,
}

impl BootInfo {
    pub const ABI_SIZE: usize = core::mem::size_of::<Self>();

    /// Validate structural invariants before the kernel trusts any pointer.
    pub fn validate(&self) -> Result<(), BootInfoError> {
        if self.magic != HANDOFF_MAGIC { return Err(BootInfoError::Magic); }
        if self.version != HANDOFF_VERSION { return Err(BootInfoError::Version); }
        if self.size as usize != Self::ABI_SIZE { return Err(BootInfoError::Size); }
        if self.flags & !FLAG_FRAMEBUFFER_VALID != REQUIRED_FLAGS { return Err(BootInfoError::Flags); }
        if self.memory_map == 0 || self.memory_map % 8 != 0 || self.memory_map_size == 0
            || self.memory_descriptor_size < 40 || self.memory_descriptor_version != 1
            || self.memory_map.checked_add(self.memory_map_size).is_none() {
            return Err(BootInfoError::MemoryMap);
        }
        if self.memory_map_size % self.memory_descriptor_size as u64 != 0 {
            return Err(BootInfoError::MemoryMap);
        }
        if self.flags & FLAG_FRAMEBUFFER_VALID != 0 {
            if self.framebuffer_base == 0 || self.framebuffer_size == 0
                || self.framebuffer_base.checked_add(self.framebuffer_size).is_none()
                || self.framebuffer_width == 0 || self.framebuffer_height == 0
                || self.framebuffer_stride < self.framebuffer_width || self.framebuffer_format > 3 {
                return Err(BootInfoError::Framebuffer);
            }
            let needed = (self.framebuffer_stride as u64)
                .checked_mul(self.framebuffer_height as u64)
                .and_then(|v| v.checked_mul(4)).ok_or(BootInfoError::Framebuffer)?;
            if needed > self.framebuffer_size { return Err(BootInfoError::Framebuffer); }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootInfoError { Magic, Version, Size, Flags, MemoryMap, Framebuffer }

#[cfg(test)]
mod tests {
    use super::*;
    fn valid() -> BootInfo {
        BootInfo { magic: HANDOFF_MAGIC, version: HANDOFF_VERSION, size: BootInfo::ABI_SIZE as u32,
            flags: 0, memory_map: 0x1000, memory_map_size: 80, memory_descriptor_size: 40,
            memory_descriptor_version: 1, framebuffer_base: 0, framebuffer_size: 0,
            framebuffer_width: 0, framebuffer_height: 0, framebuffer_stride: 0, framebuffer_format: 0 }
    }
    #[test] fn accepts_valid_minimal_handoff() { assert_eq!(valid().validate(), Ok(())); }
    #[test] fn rejects_version_size_and_map_invariants() {
        let mut x=valid(); x.version+=1; assert_eq!(x.validate(),Err(BootInfoError::Version));
        let mut x=valid(); x.size-=1; assert_eq!(x.validate(),Err(BootInfoError::Size));
        let mut x=valid(); x.memory_map_size=81; assert_eq!(x.validate(),Err(BootInfoError::MemoryMap));
    }
    #[test] fn rejects_malformed_framebuffer() {
        let mut x=valid(); x.flags=FLAG_FRAMEBUFFER_VALID; x.framebuffer_base=0x1000;
        x.framebuffer_size=4; x.framebuffer_width=10; x.framebuffer_height=1; x.framebuffer_stride=10;
        assert_eq!(x.validate(),Err(BootInfoError::Framebuffer));
    }
}
