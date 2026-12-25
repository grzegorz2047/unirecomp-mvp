//! Little-endian ELF64 binary parser (PT_LOAD segments, OS/ABI, machine, entry point).

use crate::CoreError;

pub const EM_ARM: u16 = 40;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

pub const ELFOSABI_SYSV: u8 = 0;
pub const ELFOSABI_FREEBSD: u8 = 9;

#[derive(Debug, Clone)]
pub struct ElfSegment {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
}

#[derive(Debug, Clone)]
pub struct Elf64Info {
    pub os_abi: u8,
    pub e_type: u16,
    pub machine: u16,
    pub entry_addr: u64,
    pub segments: Vec<ElfSegment>,
    pub section_names: Vec<String>,
}

impl Elf64Info {
    pub fn looks_like_elf64(data: &[u8]) -> bool {
        data.len() >= 64 && &data[0..4] == b"\x7fELF" && data[4] == 2 && data[5] == 1
    }

    pub fn os_abi_name(&self) -> &'static str {
        match self.os_abi {
            ELFOSABI_SYSV => "UNIX - System V (Linux)",
            ELFOSABI_FREEBSD => "FreeBSD / Orbis",
            3 => "GNU/Linux",
            _ => "Other",
        }
    }

    pub fn machine_name(&self) -> &'static str {
        match self.machine {
            EM_X86_64 => "x86-64",
            EM_AARCH64 => "AArch64",
            EM_ARM => "ARM",
            _ => "Unknown",
        }
    }

    pub fn parse(data: &[u8]) -> Result<Self, CoreError> {
        if !Self::looks_like_elf64(data) {
            return Err(CoreError::InvalidFormat("expected 64-bit little-endian ELF".into()));
        }
        let os_abi = data[7];
        let e_type = read_u16_le(data, 16)?;
        let machine = read_u16_le(data, 18)?;
        let entry_addr = read_u64_le(data, 24)?;
        let e_phoff = read_u64_le(data, 32)? as usize;
        let e_shoff = read_u64_le(data, 40)? as usize;
        let e_phentsize = read_u16_le(data, 54)? as usize;
        let e_phnum = read_u16_le(data, 56)? as usize;
        let e_shentsize = read_u16_le(data, 58)? as usize;
        let e_shnum = read_u16_le(data, 60)? as usize;
        let e_shstrndx = read_u16_le(data, 62)? as usize;

        let mut segments = Vec::with_capacity(e_phnum);
        for i in 0..e_phnum {
            let off = e_phoff + i * e_phentsize;
            if off + 56 > data.len() {
                return Err(CoreError::InvalidFormat("truncated ELF64 program header".into()));
            }
            segments.push(ElfSegment {
                p_type: read_u32_le(data, off)?,
                p_flags: read_u32_le(data, off + 4)?,
                p_offset: read_u64_le(data, off + 8)?,
                p_vaddr: read_u64_le(data, off + 16)?,
                p_filesz: read_u64_le(data, off + 32)?,
                p_memsz: read_u64_le(data, off + 40)?,
            });
        }

        let mut section_names = Vec::new();
        if e_shoff > 0 && e_shnum > 0 && e_shstrndx < e_shnum {
            let str_hdr = e_shoff + e_shstrndx * e_shentsize;
            if str_hdr + 64 <= data.len() {
                let sh_off = read_u64_le(data, str_hdr + 24)? as usize;
                let sh_size = read_u64_le(data, str_hdr + 32)? as usize;
                if let Some(shstr) = data.get(sh_off..sh_off.saturating_add(sh_size)) {
                    for i in 0..e_shnum {
                        let off = e_shoff + i * e_shentsize;
                        if off + 64 > data.len() {
                            break;
                        }
                        let name_off = read_u32_le(data, off)? as usize;
                        if name_off < shstr.len() {
                            let rest = &shstr[name_off..];
                            let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                            let name = String::from_utf8_lossy(&rest[..nul]).to_string();
                            if !name.is_empty() {
                                section_names.push(name);
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            os_abi,
            e_type,
            machine,
            entry_addr,
            segments,
            section_names,
        })
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, CoreError> {
    let s = data
        .get(off..off + 2)
        .ok_or_else(|| CoreError::InvalidFormat("unexpected EOF reading u16_le".into()))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, CoreError> {
    let s = data
        .get(off..off + 4)
        .ok_or_else(|| CoreError::InvalidFormat("unexpected EOF reading u32_le".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Result<u64, CoreError> {
    let s = data
        .get(off..off + 8)
        .ok_or_else(|| CoreError::InvalidFormat("unexpected EOF reading u64_le".into()))?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}
