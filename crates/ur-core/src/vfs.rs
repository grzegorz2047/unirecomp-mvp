//! In-memory virtual filesystem (VFS) used to normalize containers and directories.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct Vfs {
    files: BTreeMap<String, Vec<u8>>,
}

impl Vfs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: impl Into<String>, data: Vec<u8>) {
        let norm = normalize_path(&path.into());
        self.files.insert(norm, data);
    }

    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files.get(&normalize_path(path)).map(|v| v.as_slice())
    }

    pub fn list(&self) -> Vec<(&str, usize)> {
        self.files.iter().map(|(k, v)| (k.as_str(), v.len())).collect()
    }

    pub fn find_by_filename_ci(&self, name: &str) -> Option<(&str, &[u8])> {
        let needle = name.to_ascii_lowercase();
        self.files
            .iter()
            .find(|(k, _)| {
                k.rsplit('/')
                    .next()
                    .map(|base| base.to_ascii_lowercase() == needle)
                    .unwrap_or(false)
            })
            .map(|(k, v)| (k.as_str(), v.as_slice()))
    }

    pub fn find_with_ext_ci(&self, ext: &str) -> Vec<(&str, &[u8])> {
        let suffix = format!(".{}", ext.to_ascii_lowercase());
        self.files
            .iter()
            .filter(|(k, _)| k.to_ascii_lowercase().ends_with(&suffix))
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }
}

fn normalize_path(raw: &str) -> String {
    raw.replace('\\', "/").trim_start_matches('/').to_string()
}
