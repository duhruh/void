use crate::vault::VaultError;
use std::path::{Path, PathBuf};

pub const GPG_ID_FILE: &str = ".gpg-id";
pub const PUBLIC_KEYS_DIR: &str = ".public-keys";

/// Resolve recipient key IDs from the nearest `.gpg-id` walking upward to `repo_root`.
pub fn resolve_gpg_ids(repo_root: &Path, entry_dir: &Path) -> Result<Vec<String>, VaultError> {
    let mut dir = entry_dir;
    loop {
        let candidate = dir.join(GPG_ID_FILE);
        if candidate.is_file() {
            let content = std::fs::read_to_string(&candidate)?;
            let ids: Vec<String> = content
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(ToString::to_string)
                .collect();
            return Ok(ids);
        }
        if dir == repo_root {
            break;
        }
        match dir.parent() {
            Some(parent) => dir = parent,
            None => break,
        }
    }
    Err(VaultError::NotFound(".gpg-id not found".into()))
}

/// Enumerate all `.gpg` secret entries (logical paths without `.gpg` suffix).
pub fn list_gpg_entries(repo_root: &Path) -> Result<Vec<String>, VaultError> {
    let mut entries = Vec::new();
    collect_files(repo_root, repo_root, ".gpg", &mut entries)?;
    entries.sort();
    Ok(entries)
}

/// Enumerate all `.age` secret entries (logical paths without `.age` suffix).
pub fn list_age_entries(repo_root: &Path) -> Result<Vec<String>, VaultError> {
    let mut entries = Vec::new();
    collect_files(repo_root, repo_root, ".age", &mut entries)?;
    entries.sort();
    Ok(entries)
}

/// Discover armored/binary public keys stored under `<repo>/.public-keys/`.
pub fn list_public_key_files(repo_root: &Path) -> Vec<PathBuf> {
    let dir = repo_root.join(PUBLIC_KEYS_DIR);
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files
}

fn collect_files(
    root: &Path,
    dir: &Path,
    ext: &str,
    out: &mut Vec<String>,
) -> Result<(), VaultError> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".git" || name == ".jj" || name == ".public-keys" {
            continue;
        }
        if path.is_dir() {
            collect_files(root, &path, ext, out)?;
        } else if name.ends_with(ext) {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if let Some(logical) = rel_str.strip_suffix(ext) {
                    out.push(logical.to_string());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_nested_gpg_ids_and_lists_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join(".gpg-id"), "0xROOTKEY\n").unwrap();
        std::fs::create_dir_all(root.join("work/nested")).unwrap();
        std::fs::write(root.join("work/.gpg-id"), "# comment\n0xWORKKEY\n").unwrap();
        std::fs::write(root.join("work/nested/db.gpg"), b"cipher").unwrap();
        std::fs::create_dir_all(root.join("websites/github.com")).unwrap();
        std::fs::write(root.join("websites/github.com/david.gpg"), b"cipher").unwrap();

        let ids = resolve_gpg_ids(root, &root.join("work/nested")).unwrap();
        assert_eq!(ids, vec!["0xWORKKEY"]);

        let entries = list_gpg_entries(root).unwrap();
        assert_eq!(entries, vec!["websites/github.com/david", "work/nested/db"]);
    }
}
