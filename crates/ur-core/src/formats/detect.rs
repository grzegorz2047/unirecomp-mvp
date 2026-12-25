//! Unified target detection and loading for .gba, unencrypted .pkg, .elf, .exe, and directories.

use crate::formats::elf::Elf64Info;
use crate::formats::gba::GbaHeader;
use crate::formats::pe::PeInfo;
use crate::formats::pkg::PkgInfo;
use crate::json::{parse_json, JsonValue};
use crate::sha256::sha256_hex;
use crate::vfs::Vfs;
use crate::CoreError;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    GbaRom,
    PkgContainer,
    Elf64Binary,
    PeExecutable,
    FolderBundle,
}

impl TargetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetKind::GbaRom => "gba-rom",
            TargetKind::PkgContainer => "pkg-unencrypted",
            TargetKind::Elf64Binary => "elf64",
            TargetKind::PeExecutable => "pe-exe",
            TargetKind::FolderBundle => "folder-bundle",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedTarget {
    pub source_path: String,
    pub kind: TargetKind,
    pub primary_sha256: String,
    pub vfs: Vfs,
    pub entrypoint_vfs_path: Option<String>,
    pub abi_hint: Option<String>,
    pub gba: Option<GbaHeader>,
    pub pkg: Option<PkgInfo>,
    pub elf: Option<Elf64Info>,
    pub pe: Option<PeInfo>,
    pub notes: Vec<String>,
}

impl LoadedTarget {
    pub fn entrypoint_bytes(&self) -> Option<&[u8]> {
        self.entrypoint_vfs_path.as_deref().and_then(|p| self.vfs.get(p))
    }

    pub fn to_json(&self) -> JsonValue {
        let vfs_entries = self
            .vfs
            .list()
            .into_iter()
            .map(|(p, sz)| {
                JsonValue::obj(vec![
                    ("path", JsonValue::String(p.to_string())),
                    ("size", JsonValue::Number(sz as f64)),
                ])
            })
            .collect();

        let gba_json = match &self.gba {
            Some(g) => JsonValue::obj(vec![
                ("title", JsonValue::String(g.title.clone())),
                ("game_code", JsonValue::String(g.game_code.clone())),
                ("maker_code", JsonValue::String(g.maker_code.clone())),
                ("fixed_byte", JsonValue::String(format!("0x{:02x}", g.fixed_byte))),
                ("checksum_valid", JsonValue::Bool(g.checksum_valid)),
                ("header_checksum", JsonValue::String(format!("0x{:02x}", g.header_checksum))),
                ("computed_checksum", JsonValue::String(format!("0x{:02x}", g.computed_checksum))),
                ("entry_branch_target", JsonValue::String(format!("0x{:08x}", g.entry_branch_target))),
                ("rom_size", JsonValue::Number(g.rom_size as f64)),
            ]),
            None => JsonValue::Null,
        };

        let pkg_json = match &self.pkg {
            Some(p) => {
                let sfo_obj = match &p.sfo {
                    Some(sfo) => JsonValue::Object(
                        sfo.entries
                            .iter()
                            .map(|(k, v)| {
                                let jv = match v {
                                    crate::formats::sfo::SfoValue::String(s) => JsonValue::String(s.clone()),
                                    crate::formats::sfo::SfoValue::U32(n) => JsonValue::Number(*n as f64),
                                };
                                (k.clone(), jv)
                            })
                            .collect(),
                    ),
                    None => JsonValue::Null,
                };
                JsonValue::obj(vec![
                    ("content_id", JsonValue::String(p.content_id.clone())),
                    ("pkg_type", JsonValue::Number(p.pkg_type as f64)),
                    ("content_flags", JsonValue::String(format!("0x{:08x}", p.content_flags))),
                    ("entry_count", JsonValue::Number(p.entry_count as f64)),
                    ("param_sfo", sfo_obj),
                ])
            }
            None => JsonValue::Null,
        };

        let elf_json = match &self.elf {
            Some(e) => JsonValue::obj(vec![
                ("machine", JsonValue::String(e.machine_name().to_string())),
                ("os_abi", JsonValue::String(e.os_abi_name().to_string())),
                ("entry_addr", JsonValue::String(format!("0x{:x}", e.entry_addr))),
                ("segment_count", JsonValue::Number(e.segments.len() as f64)),
                (
                    "sections",
                    JsonValue::Array(
                        e.section_names.iter().cloned().map(JsonValue::String).collect(),
                    ),
                ),
            ]),
            None => JsonValue::Null,
        };

        let pe_json = match &self.pe {
            Some(p) => JsonValue::obj(vec![
                ("machine", JsonValue::String(p.machine_name().to_string())),
                ("is_pe32_plus", JsonValue::Bool(p.is_pe32_plus)),
                ("entry_rva", JsonValue::String(format!("0x{:x}", p.entry_rva))),
                ("image_base", JsonValue::String(format!("0x{:x}", p.image_base))),
                (
                    "sections",
                    JsonValue::Array(p.sections.iter().cloned().map(JsonValue::String).collect()),
                ),
            ]),
            None => JsonValue::Null,
        };

        JsonValue::obj(vec![
            ("source_path", JsonValue::String(self.source_path.clone())),
            ("kind", JsonValue::String(self.kind.as_str().to_string())),
            ("primary_sha256", JsonValue::String(self.primary_sha256.clone())),
            (
                "entrypoint",
                self.entrypoint_vfs_path
                    .clone()
                    .map(JsonValue::String)
                    .unwrap_or(JsonValue::Null),
            ),
            (
                "abi_hint",
                self.abi_hint
                    .clone()
                    .map(JsonValue::String)
                    .unwrap_or(JsonValue::Null),
            ),
            ("vfs", JsonValue::Array(vfs_entries)),
            ("gba", gba_json),
            ("pkg", pkg_json),
            ("elf", elf_json),
            ("pe", pe_json),
            (
                "notes",
                JsonValue::Array(self.notes.iter().cloned().map(JsonValue::String).collect()),
            ),
        ])
    }
}

pub fn load_target(path: &Path) -> Result<LoadedTarget, CoreError> {
    if path.is_dir() {
        return load_directory(path);
    }
    let data = fs::read(path).map_err(|e| CoreError::Io(format!("{}: {e}", path.display())))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("target.bin")
        .to_string();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    load_bytes(&path.display().to_string(), &name, &ext, data)
}

pub fn load_bytes(
    source_label: &str,
    filename: &str,
    ext: &str,
    data: Vec<u8>,
) -> Result<LoadedTarget, CoreError> {
    let sha = sha256_hex(&data);
    let mut vfs = Vfs::new();
    let mut notes = Vec::new();

    if PkgInfo::looks_like_pkg(&data) || ext == "pkg" {
        let pkg = PkgInfo::parse_and_mount(&data, &mut vfs)?;
        let eboot = vfs.find_by_filename_ci("eboot.bin").map(|(p, b)| (p.to_string(), b.to_vec()));
        let mut elf = None;
        let mut entrypoint = None;
        let mut abi_hint = Some("orbis-freebsd".to_string());
        if let Some((ep, bytes)) = eboot {
            if Elf64Info::looks_like_elf64(&bytes) {
                let parsed = Elf64Info::parse(&bytes)?;
                abi_hint = Some(if parsed.os_abi == 9 {
                    "orbis-freebsd".to_string()
                } else {
                    "linux-sysv".to_string()
                });
                elf = Some(parsed);
            }
            entrypoint = Some(ep);
        } else {
            notes.push("PKG container parsed, but no eboot.bin ELF64 found inside VFS".into());
        }
        return Ok(LoadedTarget {
            source_path: source_label.to_string(),
            kind: TargetKind::PkgContainer,
            primary_sha256: sha,
            vfs,
            entrypoint_vfs_path: entrypoint,
            abi_hint,
            gba: None,
            pkg: Some(pkg),
            elf,
            pe: None,
            notes,
        });
    }

    if Elf64Info::looks_like_elf64(&data) || ext == "elf" {
        let elf = Elf64Info::parse(&data)?;
        let abi_hint = Some(if elf.os_abi == 9 {
            "orbis-freebsd".to_string()
        } else {
            "linux-sysv".to_string()
        });
        vfs.insert(filename, data);
        return Ok(LoadedTarget {
            source_path: source_label.to_string(),
            kind: TargetKind::Elf64Binary,
            primary_sha256: sha,
            vfs,
            entrypoint_vfs_path: Some(filename.to_string()),
            abi_hint,
            gba: None,
            pkg: None,
            elf: Some(elf),
            pe: None,
            notes,
        });
    }

    if PeInfo::looks_like_pe(&data) || ext == "exe" {
        let pe = PeInfo::parse(&data)?;
        notes.push("PE/COFF header inspection supported in MVP; Win32 HLE execution is planned next".into());
        vfs.insert(filename, data);
        return Ok(LoadedTarget {
            source_path: source_label.to_string(),
            kind: TargetKind::PeExecutable,
            primary_sha256: sha,
            vfs,
            entrypoint_vfs_path: Some(filename.to_string()),
            abi_hint: Some("win32-pe".to_string()),
            gba: None,
            pkg: None,
            elf: None,
            pe: Some(pe),
            notes,
        });
    }

    if GbaHeader::looks_like_gba(&data) || ext == "gba" {
        let gba = GbaHeader::parse(&data)?;
        if !gba.checksum_valid {
            notes.push(format!(
                "GBA header checksum mismatch (header=0x{:02x}, computed=0x{:02x})",
                gba.header_checksum, gba.computed_checksum
            ));
        }
        vfs.insert(filename, data);
        return Ok(LoadedTarget {
            source_path: source_label.to_string(),
            kind: TargetKind::GbaRom,
            primary_sha256: sha,
            vfs,
            entrypoint_vfs_path: Some(filename.to_string()),
            abi_hint: Some("gba-arm7tdmi".to_string()),
            gba: Some(gba),
            pkg: None,
            elf: None,
            pe: None,
            notes,
        });
    }

    Err(CoreError::InvalidFormat(format!(
        "unrecognized binary format for '{source_label}'"
    )))
}

fn load_directory(dir: &Path) -> Result<LoadedTarget, CoreError> {
    let mut vfs = Vfs::new();
    collect_dir(dir, dir, &mut vfs)?;
    if vfs.is_empty() {
        return Err(CoreError::InvalidFormat(format!(
            "directory '{}' contains no files",
            dir.display()
        )));
    }

    let mut notes = Vec::new();
    let mut manifest_entry: Option<String> = None;
    let mut abi_hint: Option<String> = None;

    if let Some((_, mbytes)) = vfs.get("manifest.json").map(|b| ("manifest.json", b)) {
        if let Ok(mstr) = std::str::from_utf8(mbytes) {
            if let Ok(JsonValue::Object(entries)) = parse_json(mstr) {
                for (k, v) in entries {
                    if k == "entrypoint" {
                        manifest_entry = v.as_str().map(|s| s.to_string());
                    } else if k == "abi" {
                        abi_hint = v.as_str().map(|s| s.to_string());
                    }
                }
                notes.push("Loaded folder metadata from manifest.json".into());
            }
        }
    }

    let entrypoint = manifest_entry
        .filter(|p| vfs.get(p).is_some())
        .or_else(|| vfs.find_by_filename_ci("eboot.bin").map(|(p, _)| p.to_string()))
        .or_else(|| vfs.find_with_ext_ci("elf").first().map(|(p, _)| p.to_string()))
        .or_else(|| vfs.find_with_ext_ci("gba").first().map(|(p, _)| p.to_string()))
        .or_else(|| vfs.find_with_ext_ci("pkg").first().map(|(p, _)| p.to_string()))
        .or_else(|| vfs.find_with_ext_ci("exe").first().map(|(p, _)| p.to_string()));

    let mut gba = None;
    let mut pkg = None;
    let mut elf = None;
    let mut pe = None;
    let mut primary_sha256 = String::new();

    if let Some(ref ep) = entrypoint {
        if let Some(bytes) = vfs.get(ep).map(|b| b.to_vec()) {
            primary_sha256 = sha256_hex(&bytes);
            if Elf64Info::looks_like_elf64(&bytes) {
                let parsed = Elf64Info::parse(&bytes)?;
                if abi_hint.is_none() {
                    abi_hint = Some(if parsed.os_abi == 9 {
                        "orbis-freebsd".to_string()
                    } else {
                        "linux-sysv".to_string()
                    });
                }
                elf = Some(parsed);
            } else if GbaHeader::looks_like_gba(&bytes) || ep.to_ascii_lowercase().ends_with(".gba") {
                gba = Some(GbaHeader::parse(&bytes)?);
                if abi_hint.is_none() {
                    abi_hint = Some("gba-arm7tdmi".to_string());
                }
            } else if PkgInfo::looks_like_pkg(&bytes) {
                let mut inner_vfs = Vfs::new();
                pkg = Some(PkgInfo::parse_and_mount(&bytes, &mut inner_vfs)?);
                if abi_hint.is_none() {
                    abi_hint = Some("orbis-freebsd".to_string());
                }
            } else if PeInfo::looks_like_pe(&bytes) {
                pe = Some(PeInfo::parse(&bytes)?);
                if abi_hint.is_none() {
                    abi_hint = Some("win32-pe".to_string());
                }
            }
        }
    } else {
        notes.push("No executable entrypoint detected inside folder".into());
    }

    Ok(LoadedTarget {
        source_path: dir.display().to_string(),
        kind: TargetKind::FolderBundle,
        primary_sha256,
        vfs,
        entrypoint_vfs_path: entrypoint,
        abi_hint,
        gba,
        pkg,
        elf,
        pe,
        notes,
    })
}

fn collect_dir(root: &Path, current: &Path, vfs: &mut Vfs) -> Result<(), CoreError> {
    let entries =
        fs::read_dir(current).map_err(|e| CoreError::Io(format!("{}: {e}", current.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| CoreError::Io(e.to_string()))?;
        let p = entry.path();
        if p.is_dir() {
            collect_dir(root, &p, vfs)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| CoreError::Io(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let data = fs::read(&p).map_err(|e| CoreError::Io(format!("{}: {e}", p.display())))?;
            vfs.insert(rel, data);
        }
    }
    Ok(())
}
