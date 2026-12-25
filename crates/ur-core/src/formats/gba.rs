//! GBA ROM header parser and complement checksum validator.

use crate::CoreError;

#[derive(Debug, Clone)]
pub struct GbaHeader {
    pub entry_branch_target: u32,
    pub title: String,
    pub game_code: String,
    pub maker_code: String,
    pub fixed_byte: u8,
    pub version: u8,
    pub header_checksum: u8,
    pub computed_checksum: u8,
    pub checksum_valid: bool,
    pub rom_size: usize,
}

impl GbaHeader {
    pub fn parse(data: &[u8]) -> Result<Self, CoreError> {
        if data.len() < 0xC0 {
            return Err(CoreError::InvalidFormat(format!(
                "GBA ROM too small ({} bytes; need at least 192 bytes)",
                data.len()
            )));
        }
        let entry_insn = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let entry_branch_target = if (entry_insn & 0xFF00_0000) == 0xEA00_0000 {
            let imm24 = entry_insn & 0x00FF_FFFF;
            let signed = ((imm24 << 8) as i32) >> 6; // sign-extend and * 4
            8i32.wrapping_add(signed) as u32
        } else {
            0
        };

        let title = read_ascii_trimmed(&data[0xA0..0xAC]);
        let game_code = read_ascii_trimmed(&data[0xAC..0xB0]);
        let maker_code = read_ascii_trimmed(&data[0xB0..0xB2]);
        let fixed_byte = data[0xB2];
        let version = data[0xBC];
        let header_checksum = data[0xBD];

        let mut chk: u8 = 0;
        for &b in &data[0xA0..0xBD] {
            chk = chk.wrapping_sub(b);
        }
        let computed_checksum = chk.wrapping_sub(0x19);
        let checksum_valid = header_checksum == computed_checksum;

        Ok(Self {
            entry_branch_target,
            title,
            game_code,
            maker_code,
            fixed_byte,
            version,
            header_checksum,
            computed_checksum,
            checksum_valid,
            rom_size: data.len(),
        })
    }

    pub fn looks_like_gba(data: &[u8]) -> bool {
        if data.len() < 0xC0 {
            return false;
        }
        let entry_insn = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let fixed_ok = data[0xB2] == 0x96;
        let branch_ok = (entry_insn & 0xFF00_0000) == 0xEA00_0000;
        fixed_ok && branch_ok
    }
}

fn read_ascii_trimmed(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    slice[..end]
        .iter()
        .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '?' })
        .collect::<String>()
        .trim()
        .to_string()
}
