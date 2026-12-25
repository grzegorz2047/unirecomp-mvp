pub mod fixtures;
pub mod formats;
pub mod image;
pub mod json;
pub mod sha256;
pub mod vfs;

use std::fmt;

#[derive(Debug, Clone)]
pub enum CoreError {
    Io(String),
    InvalidFormat(String),
    EncryptedUnsupported(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Io(msg) => write!(f, "I/O error: {msg}"),
            CoreError::InvalidFormat(msg) => write!(f, "Invalid format: {msg}"),
            CoreError::EncryptedUnsupported(msg) => write!(f, "Encrypted content unsupported: {msg}"),
        }
    }
}

impl std::error::Error for CoreError {}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::formats::detect::TargetKind;
    use super::formats::pkg::PkgInfo;
    use super::vfs::Vfs;
    use super::CoreError;

    #[test]
    fn embedded_fixtures_parse_cleanly() {
        let gba = load_demo_mode3_gba().expect("mode3 gba should parse");
        assert_eq!(gba.kind, TargetKind::GbaRom);
        assert!(gba.gba.as_ref().unwrap().checksum_valid);
        assert_eq!(gba.gba.as_ref().unwrap().title, "UNIRMODE3");

        let pkg = load_demo_homebrew_pkg().expect("homebrew pkg should parse");
        assert_eq!(pkg.kind, TargetKind::PkgContainer);
        let sfo = pkg.pkg.as_ref().unwrap().sfo.as_ref().unwrap();
        assert_eq!(sfo.entries.get("TITLE_ID").and_then(|v| v.as_str()), Some("UNIR00001"));
        assert!(pkg.elf.is_some());

        let folder = load_demo_folder().expect("folder bundle should parse");
        assert_eq!(folder.kind, TargetKind::FolderBundle);
        assert_eq!(folder.abi_hint.as_deref(), Some("linux-sysv"));
    }

    #[test]
    fn rejects_encrypted_pkg_flag() {
        let mut fake = DEMO_HOMEBREW_PKG.to_vec();
        // Set content_flags encryption bit (big-endian u32 at 0x74)
        fake[0x74] |= 0x80;
        let mut vfs = Vfs::new();
        let err = PkgInfo::parse_and_mount(&fake, &mut vfs).unwrap_err();
        assert!(matches!(err, CoreError::EncryptedUnsupported(_)));
    }
}
