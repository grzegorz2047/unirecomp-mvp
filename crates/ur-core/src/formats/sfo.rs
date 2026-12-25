//! Little-endian PlayStation param.sfo (\0PSF) parser.

use crate::CoreError;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfoValue {
    String(String),
    U32(u32),
}

impl SfoValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            SfoValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        match self {
            SfoValue::U32(v) => Some(*v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParamSfo {
    pub version: u32,
    pub entries: BTreeMap<String, SfoValue>,
}

impl ParamSfo {
    pub fn parse(data: &[u8]) -> Result<Self, CoreError> {
        if data.len() < 20 || &data[0..4] != b"\x00PSF" {
            return Err(CoreError::InvalidFormat("invalid param.sfo magic (expected \\0PSF)".into()));
        }
        let version = read_u32_le(data, 4)?;
        let key_table_off = read_u32_le(data, 8)? as usize;
        let data_table_off = read_u32_le(data, 12)? as usize;
        let count = read_u32_le(data, 16)? as usize;

        let mut entries = BTreeMap::new();
        for i in 0..count {
            let off = 20 + i * 16;
            if off + 16 > data.len() {
                return Err(CoreError::InvalidFormat("truncated param.sfo index table".into()));
            }
            let key_off = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
            let fmt = u16::from_le_bytes([data[off + 2], data[off + 3]]);
            let data_len = read_u32_le(data, off + 4)? as usize;
            let data_max_len = read_u32_le(data, off + 8)? as usize;
            let data_off = read_u32_le(data, off + 12)? as usize;

            let k_start = key_table_off + key_off;
            if k_start >= data.len() {
                return Err(CoreError::InvalidFormat("param.sfo key offset out of bounds".into()));
            }
            let k_end = data[k_start..]
                .iter()
                .position(|&b| b == 0)
                .map(|rel| k_start + rel)
                .unwrap_or(data.len());
            let key = String::from_utf8_lossy(&data[k_start..k_end]).to_string();

            let v_start = data_table_off + data_off;
            let v_end = v_start.saturating_add(data_max_len.min(data_len.max(4)));
            if v_start > data.len() || v_end > data.len() {
                return Err(CoreError::InvalidFormat("param.sfo value offset out of bounds".into()));
            }
            let val = match fmt {
                0x0404 if data_max_len >= 4 => {
                    SfoValue::U32(read_u32_le(data, v_start)?)
                }
                _ => {
                    let raw = &data[v_start..v_start + data_len.min(data_max_len)];
                    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    SfoValue::String(String::from_utf8_lossy(&raw[..nul]).to_string())
                }
            };
            entries.insert(key, val);
        }

        Ok(Self { version, entries })
    }
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, CoreError> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| CoreError::InvalidFormat("unexpected EOF reading u32_le".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
