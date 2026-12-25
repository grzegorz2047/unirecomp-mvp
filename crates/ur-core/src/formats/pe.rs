//! Windows PE/COFF (MZ/PE) detector for inspecting PC executables.

use crate::CoreError;

#[derive(Debug, Clone)]
pub struct PeInfo {
    pub machine: u16,
    pub is_pe32_plus: bool,
    pub entry_rva: u32,
    pub image_base: u64,
    pub sections: Vec<String>,
}

impl PeInfo {
    pub fn looks_like_pe(data: &[u8]) -> bool {
        if data.len() < 0x40 || &data[0..2] != b"MZ" {
            return false;
        }
        let pe_off = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
        data.get(pe_off..pe_off + 4) == Some(b"PE\0\0")
    }

    pub fn machine_name(&self) -> &'static str {
        match self.machine {
            0x8664 => "x86-64 (AMD64)",
            0x014C => "x86 (i386)",
            0xAA64 => "ARM64",
            _ => "Unknown",
        }
    }

    pub fn parse(data: &[u8]) -> Result<Self, CoreError> {
        if !Self::looks_like_pe(data) {
            return Err(CoreError::InvalidFormat("not a valid MZ/PE executable".into()));
        }
        let pe_off = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
        let coff = pe_off + 4;
        if coff + 20 > data.len() {
            return Err(CoreError::InvalidFormat("truncated PE COFF header".into()));
        }
        let machine = u16::from_le_bytes([data[coff], data[coff + 1]]);
        let num_sections = u16::from_le_bytes([data[coff + 2], data[coff + 3]]) as usize;
        let opt_size = u16::from_le_bytes([data[coff + 16], data[coff + 17]]) as usize;

        let opt = coff + 20;
        if opt + opt_size > data.len() || opt_size < 28 {
            return Err(CoreError::InvalidFormat("truncated PE optional header".into()));
        }
        let opt_magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
        let is_pe32_plus = opt_magic == 0x20B;
        let entry_rva = u32::from_le_bytes([
            data[opt + 16],
            data[opt + 17],
            data[opt + 18],
            data[opt + 19],
        ]);
        let image_base = if is_pe32_plus && opt_size >= 32 {
            u64::from_le_bytes([
                data[opt + 24],
                data[opt + 25],
                data[opt + 26],
                data[opt + 27],
                data[opt + 28],
                data[opt + 29],
                data[opt + 30],
                data[opt + 31],
            ])
        } else if opt_size >= 32 {
            u32::from_le_bytes([
                data[opt + 28],
                data[opt + 29],
                data[opt + 30],
                data[opt + 31],
            ]) as u64
        } else {
            0
        };

        let sec_start = opt + opt_size;
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let off = sec_start + i * 40;
            if off + 40 > data.len() {
                break;
            }
            let raw = &data[off..off + 8];
            let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            sections.push(String::from_utf8_lossy(&raw[..nul]).to_string());
        }

        Ok(Self {
            machine,
            is_pe32_plus,
            entry_rva,
            image_base,
            sections,
        })
    }
}
