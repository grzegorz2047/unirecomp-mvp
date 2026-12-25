//! Unencrypted PlayStation PKG (\x7fCNT) container parser.
//!
//! Encrypted retail packages are explicitly rejected with `CoreError::EncryptedUnsupported`
//! without attempting decryption or DRM bypass.

use crate::formats::sfo::ParamSfo;
use crate::vfs::Vfs;
use crate::CoreError;

const ENT_NAME_TABLE: u32 = 0x0000_0200;
const FLAG_ENCRYPTED: u32 = 0x8000_0000;

#[derive(Debug, Clone)]
pub struct PkgEntry {
    pub id: u32,
    pub name: String,
    pub flags1: u32,
    pub flags2: u32,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct PkgInfo {
    pub content_id: String,
    pub pkg_type: u32,
    pub content_flags: u32,
    pub entry_count: u32,
    pub entries: Vec<PkgEntry>,
    pub sfo: Option<ParamSfo>,
}

impl PkgInfo {
    pub fn looks_like_pkg(data: &[u8]) -> bool {
        data.len() >= 0x80 && &data[0..4] == b"\x7fCNT"
    }

    pub fn parse_and_mount(data: &[u8], vfs: &mut Vfs) -> Result<Self, CoreError> {
        if !Self::looks_like_pkg(data) {
            return Err(CoreError::InvalidFormat("invalid PKG magic (expected \\x7fCNT)".into()));
        }
        let pkg_type = read_u32_be(data, 0x04)?;
        let entry_count = read_u32_be(data, 0x10)?;
        let table_offset = read_u32_be(data, 0x18)? as usize;
        let content_flags = read_u32_be(data, 0x74)?;
        let cid_slice = &data[0x40..0x64];
        let cid_nul = cid_slice.iter().position(|&b| b == 0).unwrap_or(cid_slice.len());
        let content_id = String::from_utf8_lossy(&cid_slice[..cid_nul]).to_string();

        if (content_flags & FLAG_ENCRYPTED) != 0 {
            return Err(CoreError::EncryptedUnsupported(format!(
                "PKG '{content_id}' has encrypted content_flags=0x{content_flags:08x}; only unencrypted homebrew PKGs are supported"
            )));
        }

        let table_end = table_offset
            .checked_add((entry_count as usize).saturating_mul(32))
            .ok_or_else(|| CoreError::InvalidFormat("PKG entry table overflow".into()))?;
        if table_end > data.len() {
            return Err(CoreError::InvalidFormat(format!(
                "PKG entry table out of bounds ({table_end} > {})",
                data.len()
            )));
        }

        let mut raw_entries = Vec::with_capacity(entry_count as usize);
        let mut name_table: &[u8] = &[];

        for i in 0..entry_count as usize {
            let off = table_offset + i * 32;
            let id = read_u32_be(data, off)?;
            let fn_off = read_u32_be(data, off + 4)?;
            let flags1 = read_u32_be(data, off + 8)?;
            let flags2 = read_u32_be(data, off + 12)?;
            let data_off = read_u32_be(data, off + 16)?;
            let size = read_u32_be(data, off + 20)?;

            if (flags1 & FLAG_ENCRYPTED) != 0 {
                return Err(CoreError::EncryptedUnsupported(format!(
                    "PKG entry 0x{id:08x} is encrypted (flags1=0x{flags1:08x}); refusing encrypted retail payload"
                )));
            }

            let start = data_off as usize;
            let end = start
                .checked_add(size as usize)
                .ok_or_else(|| CoreError::InvalidFormat("PKG entry payload overflow".into()))?;
            if end > data.len() {
                return Err(CoreError::InvalidFormat(format!(
                    "PKG entry 0x{id:08x} exceeds file size ({end} > {})",
                    data.len()
                )));
            }
            if id == ENT_NAME_TABLE {
                name_table = &data[start..end];
            }
            raw_entries.push((id, fn_off, flags1, flags2, data_off, size));
        }

        let mut entries = Vec::with_capacity(raw_entries.len());
        let mut sfo = None;
        for (id, fn_off, flags1, flags2, data_off, size) in raw_entries {
            let name = if id == ENT_NAME_TABLE {
                "__name_table__".to_string()
            } else if (fn_off as usize) < name_table.len() && fn_off != 0 {
                let s = &name_table[fn_off as usize..];
                let nul = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                String::from_utf8_lossy(&s[..nul]).to_string()
            } else {
                format!("entry_{id:08x}.bin")
            };

            let payload = &data[data_off as usize..(data_off as usize + size as usize)];
            if id != ENT_NAME_TABLE {
                vfs.insert(name.clone(), payload.to_vec());
                if name.eq_ignore_ascii_case("param.sfo") || id == 0x0000_1000 {
                    if let Ok(parsed) = ParamSfo::parse(payload) {
                        sfo = Some(parsed);
                    }
                }
            }
            entries.push(PkgEntry { id, name, flags1, flags2, offset: data_off, size });
        }

        Ok(Self {
            content_id,
            pkg_type,
            content_flags,
            entry_count,
            entries,
            sfo,
        })
    }
}

fn read_u32_be(data: &[u8], off: usize) -> Result<u32, CoreError> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| CoreError::InvalidFormat("unexpected EOF reading u32_be".into()))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
