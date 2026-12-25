//! Clean-room fixtures embedded inside the binary for instant offline `selftest` and extraction.

use crate::formats::detect::{load_bytes, LoadedTarget, TargetKind};
use crate::formats::elf::Elf64Info;
use crate::json::{parse_json, JsonValue};
use crate::sha256::sha256_hex;
use crate::vfs::Vfs;
use crate::CoreError;
use std::fs;
use std::path::Path;

pub const DEMO_MODE3_GBA: &[u8] = include_bytes!("../../../fixtures/prebuilt/demo_mode3.gba");
pub const DEMO_TRAP_GBA: &[u8] = include_bytes!("../../../fixtures/prebuilt/demo_trap.gba");
pub const DEMO_CRT0_THUMB_GBA: &[u8] =
    include_bytes!("../../../fixtures/prebuilt/demo_crt0_thumb.gba");
pub const DEMO_HOMEBREW_PKG: &[u8] = include_bytes!("../../../fixtures/prebuilt/demo_homebrew.pkg");
pub const DEMO_FOLDER_MANIFEST: &[u8] =
    include_bytes!("../../../fixtures/prebuilt/demo_folder/manifest.json");
pub const DEMO_FOLDER_PAYLOAD_ELF: &[u8] =
    include_bytes!("../../../fixtures/prebuilt/demo_folder/payload.elf");
pub const DEMO_FOLDER_INFO_TXT: &[u8] =
    include_bytes!("../../../fixtures/prebuilt/demo_folder/assets/info.txt");

pub fn load_demo_mode3_gba() -> Result<LoadedTarget, CoreError> {
    load_bytes("embedded://demo_mode3.gba", "demo_mode3.gba", "gba", DEMO_MODE3_GBA.to_vec())
}

pub fn load_demo_trap_gba() -> Result<LoadedTarget, CoreError> {
    load_bytes("embedded://demo_trap.gba", "demo_trap.gba", "gba", DEMO_TRAP_GBA.to_vec())
}

pub fn load_demo_crt0_thumb_gba() -> Result<LoadedTarget, CoreError> {
    load_bytes(
        "embedded://demo_crt0_thumb.gba",
        "demo_crt0_thumb.gba",
        "gba",
        DEMO_CRT0_THUMB_GBA.to_vec(),
    )
}

pub fn load_demo_homebrew_pkg() -> Result<LoadedTarget, CoreError> {
    load_bytes(
        "embedded://demo_homebrew.pkg",
        "demo_homebrew.pkg",
        "pkg",
        DEMO_HOMEBREW_PKG.to_vec(),
    )
}

pub fn load_demo_folder() -> Result<LoadedTarget, CoreError> {
    let mut vfs = Vfs::new();
    vfs.insert("manifest.json", DEMO_FOLDER_MANIFEST.to_vec());
    vfs.insert("payload.elf", DEMO_FOLDER_PAYLOAD_ELF.to_vec());
    vfs.insert("assets/info.txt", DEMO_FOLDER_INFO_TXT.to_vec());

    let mut abi_hint = Some("linux-sysv".to_string());
    if let Ok(text) = std::str::from_utf8(DEMO_FOLDER_MANIFEST) {
        if let Ok(JsonValue::Object(entries)) = parse_json(text) {
            if let Some((_, v)) = entries.into_iter().find(|(k, _)| k == "abi") {
                if let Some(s) = v.as_str() {
                    abi_hint = Some(s.to_string());
                }
            }
        }
    }
    let elf = Elf64Info::parse(DEMO_FOLDER_PAYLOAD_ELF)?;
    Ok(LoadedTarget {
        source_path: "embedded://demo_folder".to_string(),
        kind: TargetKind::FolderBundle,
        primary_sha256: sha256_hex(DEMO_FOLDER_PAYLOAD_ELF),
        vfs,
        entrypoint_vfs_path: Some("payload.elf".to_string()),
        abi_hint,
        gba: None,
        pkg: None,
        elf: Some(elf),
        pe: None,
        notes: vec!["Loaded embedded clean-room folder bundle".to_string()],
    })
}

pub fn extract_all_fixtures(out_dir: &Path) -> Result<Vec<String>, CoreError> {
    let files: &[(&str, &[u8])] = &[
        ("demo_mode3.gba", DEMO_MODE3_GBA),
        ("demo_trap.gba", DEMO_TRAP_GBA),
        ("demo_crt0_thumb.gba", DEMO_CRT0_THUMB_GBA),
        ("demo_homebrew.pkg", DEMO_HOMEBREW_PKG),
        ("demo_folder/manifest.json", DEMO_FOLDER_MANIFEST),
        ("demo_folder/payload.elf", DEMO_FOLDER_PAYLOAD_ELF),
        ("demo_folder/assets/info.txt", DEMO_FOLDER_INFO_TXT),
    ];
    let mut written = Vec::with_capacity(files.len());
    for (rel, bytes) in files {
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| CoreError::Io(e.to_string()))?;
        }
        fs::write(&dest, bytes).map_err(|e| CoreError::Io(format!("{}: {e}", dest.display())))?;
        written.push(dest.display().to_string());
    }
    Ok(written)
}
