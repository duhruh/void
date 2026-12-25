pub mod age_git;
pub mod gopass_gpg;
pub mod void_native;

use crate::model::secret::{BrokerPolicy, EntryType};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

/// Detected vault backend kind matching RFC 0001 / RFC 0003.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, uniffi::Enum)]
pub enum VaultKind {
    VoidNative,
    AgeGit,
    GopassGpg,
}

#[derive(Debug, Clone, Error)]
pub enum VaultError {
    #[error("Invalid vault format or path: {0}")]
    InvalidFormat(String),
    #[error("Entry not found: {0}")]
    NotFound(String),
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for VaultError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// Summary metadata for a vault entry (safe for search/Autofill index caching).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntrySummary {
    pub id: String,
    pub path: String,
    pub entry_type: EntryType,
    pub tags: Vec<String>,
    pub updated_at: u64,
    pub brokerable: bool,
    pub blob_uuid: Option<String>,
    pub payload_hash: Option<String>,
}

/// Full decrypted vault entry held strictly in volatile memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntry {
    pub id: String,
    pub path: String,
    pub entry_type: EntryType,
    pub tags: Vec<String>,
    pub updated_at: u64,
    pub secret: String,
    pub metadata: BTreeMap<String, String>,
    pub body: String,
    pub totp_uri: Option<String>,
    pub attachment_ref: Option<String>,
    pub blob_uuid: Option<String>,
    pub policy: Option<BrokerPolicy>,
}

/// Auto-detect vault backend kind from marker files at the repository root.
pub fn detect_vault_kind(repo_path: &Path) -> Option<VaultKind> {
    if repo_path.join("vault.json").is_file() {
        return Some(VaultKind::VoidNative);
    }
    if repo_path.join(".age-recipients").is_file() {
        return Some(VaultKind::AgeGit);
    }
    if repo_path.join(".gpg-id").is_file() {
        return Some(VaultKind::GopassGpg);
    }
    None
}

/// Strict UUIDv4 / standard UUID format check matching `docs/void-native-format.md`.
pub fn is_valid_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Reject path traversal, absolute paths, and reserved VCS segments.
pub fn sanitize_logical_path(path: &str) -> Result<String, VaultError> {
    let normalized = path.replace('\\', "/");
    let trimmed = normalized.trim_matches('/');
    if trimmed.is_empty() {
        return Err(VaultError::InvalidFormat("empty entry path".into()));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(VaultError::InvalidFormat(format!("invalid path segment in '{path}'")));
        }
        let lower = seg.to_ascii_lowercase();
        if lower == ".git" || lower == ".jj" || lower == ".age-recipients" || lower == ".gpg-id" {
            return Err(VaultError::InvalidFormat(format!("reserved path segment '{seg}'")));
        }
    }
    Ok(trimmed.to_string())
}

/// Write ciphertext bytes atomically via `<file>.tmp` + rename.
pub fn write_atomic(target: &Path, data: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension(format!(
        "{}.{}.tmp",
        target.extension().and_then(|e| e.to_str()).unwrap_or("age"),
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_uuids_and_paths() {
        assert!(is_valid_uuid("0f3a9c12-4b5e-4c1a-9f8e-1234567890ab"));
        assert!(!is_valid_uuid("../etc/passwd"));
        assert!(!is_valid_uuid("0f3a9c124b5e4c1a9f8e1234567890ab"));

        assert_eq!(sanitize_logical_path("/websites/github.com/david/").unwrap(), "websites/github.com/david");
        assert!(sanitize_logical_path("websites/../secret").is_err());
        assert!(sanitize_logical_path(".git/config").is_err());
    }
}
