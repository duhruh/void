use crate::model::secret::{compute_entry_payload_hash, BrokerPolicy, EntryType};
use crate::vault::{is_valid_uuid, VaultError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const VOID_NATIVE_FORMAT: &str = "void-native";
pub const VOID_NATIVE_VERSION: u32 = 1;
pub const VAULT_HEADER_FILE: &str = "vault.json";
pub const INDEX_FILE: &str = "index.age";

/// Opaque commit messages matching `docs/void-native-format.md`.
pub mod commit_messages {
    pub const INIT: &str = "void: init vault";
    pub const ENTRY: &str = "void: update entry";
    pub const REMOVE: &str = "void: remove entry";
    pub const BINARY: &str = "void: update binary";
    pub const SYNC: &str = "void: sync index";
    pub const POLICY: &str = "void: update policy";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRecipientHeader {
    pub id: String,
    pub kind: String,
    pub is_post_quantum: bool,
    pub is_hardware_backed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoidNativeHeader {
    pub format: String,
    pub version: u32,
    pub crypto_suite: String,
    pub recipients: Vec<VaultRecipientHeader>,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoidNativeIndexEntry {
    pub uuid: String,
    pub path: String,
    #[serde(rename = "type")]
    pub entry_type: EntryType,
    pub tags: Vec<String>,
    pub updated_at: u64,
    pub brokerable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<BrokerPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_unavailable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoidNativeTombstone {
    pub uuid: String,
    pub deleted_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoidNativeIndex {
    pub version: u32,
    pub updated_at: u64,
    pub entries: BTreeMap<String, VoidNativeIndexEntry>,
    pub tombstones: BTreeMap<String, VoidNativeTombstone>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoidNativeEntryPayload {
    pub version: u32,
    pub uuid: String,
    pub path: String,
    #[serde(rename = "type")]
    pub entry_type: EntryType,
    pub tags: Vec<String>,
    pub updated_at: u64,
    pub secret: String,
    pub metadata: BTreeMap<String, String>,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<BrokerPolicy>,
}

impl VoidNativeEntryPayload {
    pub fn payload_hash(&self) -> String {
        compute_entry_payload_hash(
            &self.secret,
            &self.metadata,
            &self.body,
            self.totp_uri.as_deref(),
            self.attachment_ref.as_deref(),
            self.blob_uuid.as_deref(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexMergeConflict {
    pub kind: String,
    pub original_uuid: String,
    pub conflict_uuid: Option<String>,
    pub path: String,
    pub kept_side: String,
    pub conflict_copy_path: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeResult {
    pub merged: VoidNativeIndex,
    pub conflicts: Vec<IndexMergeConflict>,
}

pub fn create_empty_index(now_ms: u64) -> VoidNativeIndex {
    VoidNativeIndex {
        version: VOID_NATIVE_VERSION,
        updated_at: now_ms,
        entries: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    }
}

pub fn validate_index(index: &VoidNativeIndex) -> Result<(), VaultError> {
    if index.version != VOID_NATIVE_VERSION {
        return Err(VaultError::InvalidFormat(format!(
            "unsupported void-native index version {}",
            index.version
        )));
    }
    for (k, entry) in &index.entries {
        if !is_valid_uuid(k) || entry.uuid != *k {
            return Err(VaultError::InvalidFormat(format!("invalid entry UUID '{k}'")));
        }
        if let Some(blob) = &entry.blob_uuid {
            if !is_valid_uuid(blob) {
                return Err(VaultError::InvalidFormat(format!("invalid blobUuid '{blob}'")));
            }
        }
    }
    for (k, tomb) in &index.tombstones {
        if !is_valid_uuid(k) || tomb.uuid != *k {
            return Err(VaultError::InvalidFormat(format!("invalid tombstone UUID '{k}'")));
        }
    }
    Ok(())
}

fn entries_content_equal(a: &VoidNativeIndexEntry, b: &VoidNativeIndexEntry) -> bool {
    let ta: BTreeSet<&str> = a.tags.iter().map(String::as_str).collect();
    let tb: BTreeSet<&str> = b.tags.iter().map(String::as_str).collect();
    a.uuid == b.uuid
        && a.path == b.path
        && a.entry_type == b.entry_type
        && ta == tb
        && a.brokerable == b.brokerable
        && a.blob_uuid == b.blob_uuid
        && a.payload_hash == b.payload_hash
        && a.policy == b.policy
        && a.conflict_of == b.conflict_of
        && a.conflict_reason == b.conflict_reason
}

fn deterministic_winner_is_local(local: &VoidNativeIndexEntry, remote: &VoidNativeIndexEntry) -> bool {
    let key_l = (
        local.updated_at,
        local.device_id.as_deref().unwrap_or(""),
        local.payload_hash.as_deref().unwrap_or(""),
        local.path.as_str(),
    );
    let key_r = (
        remote.updated_at,
        remote.device_id.as_deref().unwrap_or(""),
        remote.payload_hash.as_deref().unwrap_or(""),
        remote.path.as_str(),
    );
    key_l >= key_r
}

/// Deterministic three-way merge matching `docs/void-native-format.md` semantics:
/// 1. Disjoint additions preserved.
/// 2. Uncontested deletes retain tombstone and remove entry.
/// 3. Edit vs. delete preserves the edited entry and emits `edit_vs_delete`.
/// 4. Concurrent divergent edits keep deterministic winner at original UUID and store loser
///    as a conflict copy (` (conflict)`, `conflictOf`, `conflictReason: "concurrent_edit"`).
pub fn merge_indices(
    base: Option<&VoidNativeIndex>,
    local: &VoidNativeIndex,
    remote: &VoidNativeIndex,
    now_ms: u64,
) -> MergeResult {
    let mut merged = create_empty_index(now_ms.max(local.updated_at).max(remote.updated_at));
    let mut conflicts = Vec::new();

    let mut all_uuids: BTreeSet<&String> = BTreeSet::new();
    if let Some(b) = base {
        all_uuids.extend(b.entries.keys());
        all_uuids.extend(b.tombstones.keys());
    }
    all_uuids.extend(local.entries.keys());
    all_uuids.extend(local.tombstones.keys());
    all_uuids.extend(remote.entries.keys());
    all_uuids.extend(remote.tombstones.keys());

    for uuid in all_uuids {
        let b_entry = base.and_then(|b| b.entries.get(uuid));
        let l_entry = local.entries.get(uuid);
        let r_entry = remote.entries.get(uuid);
        let l_tomb = local.tombstones.get(uuid);
        let r_tomb = remote.tombstones.get(uuid);

        match (l_entry, r_entry, l_tomb, r_tomb) {
            // Both have the entry
            (Some(le), Some(re), _, _) => {
                if entries_content_equal(le, re) {
                    let chosen = if le.updated_at >= re.updated_at { le } else { re };
                    merged.entries.insert(uuid.clone(), chosen.clone());
                } else {
                    let l_changed = b_entry.map(|be| !entries_content_equal(be, le)).unwrap_or(true);
                    let r_changed = b_entry.map(|be| !entries_content_equal(be, re)).unwrap_or(true);
                    if l_changed && !r_changed {
                        merged.entries.insert(uuid.clone(), le.clone());
                    } else if !l_changed && r_changed {
                        merged.entries.insert(uuid.clone(), re.clone());
                    } else {
                        let local_wins = deterministic_winner_is_local(le, re);
                        let (winner, loser, kept_side) = if local_wins {
                            (le, re, "local")
                        } else {
                            (re, le, "remote")
                        };
                        merged.entries.insert(uuid.clone(), winner.clone());
                        let conflict_uuid = uuid::Uuid::new_v4().to_string();
                        let conflict_path = format!("{} (conflict)", loser.path);
                        let mut conflict_copy = loser.clone();
                        conflict_copy.uuid = conflict_uuid.clone();
                        conflict_copy.path = conflict_path.clone();
                        conflict_copy.conflict_of = Some(uuid.clone());
                        conflict_copy.conflict_reason = Some("concurrent_edit".into());
                        // Never silently duplicate winner secret; flag unavailable until retrieved.
                        conflict_copy.payload_unavailable = Some(true);
                        // Do NOT auto-activate remote policy escalations on conflict copies.
                        conflict_copy.brokerable = false;
                        conflict_copy.policy = None;
                        merged.entries.insert(conflict_uuid.clone(), conflict_copy);
                        conflicts.push(IndexMergeConflict {
                            kind: "concurrent_edit".into(),
                            original_uuid: uuid.clone(),
                            conflict_uuid: Some(conflict_uuid),
                            path: winner.path.clone(),
                            kept_side: kept_side.into(),
                            conflict_copy_path: Some(conflict_path),
                            reason: "Both local and remote modified this entry".into(),
                        });
                    }
                }
            }
            // Local has entry, remote tombstoned
            (Some(le), None, _, Some(rt)) => {
                let l_changed = b_entry.map(|be| !entries_content_equal(be, le)).unwrap_or(true);
                if l_changed && b_entry.is_some() {
                    merged.entries.insert(uuid.clone(), le.clone());
                    conflicts.push(IndexMergeConflict {
                        kind: "edit_vs_delete".into(),
                        original_uuid: uuid.clone(),
                        conflict_uuid: None,
                        path: le.path.clone(),
                        kept_side: "local".into(),
                        conflict_copy_path: None,
                        reason: "Edited locally and deleted remotely; preserved local entry".into(),
                    });
                } else {
                    merged.tombstones.insert(uuid.clone(), rt.clone());
                }
            }
            // Remote has entry, local tombstoned
            (None, Some(re), Some(lt), _) => {
                let r_changed = b_entry.map(|be| !entries_content_equal(be, re)).unwrap_or(true);
                if r_changed && b_entry.is_some() {
                    merged.entries.insert(uuid.clone(), re.clone());
                    conflicts.push(IndexMergeConflict {
                        kind: "edit_vs_delete".into(),
                        original_uuid: uuid.clone(),
                        conflict_uuid: None,
                        path: re.path.clone(),
                        kept_side: "remote".into(),
                        conflict_copy_path: None,
                        reason: "Deleted locally and edited remotely; preserved remote entry".into(),
                    });
                } else {
                    merged.tombstones.insert(uuid.clone(), lt.clone());
                }
            }
            // Disjoint addition
            (Some(le), None, _, None) => {
                merged.entries.insert(uuid.clone(), le.clone());
            }
            (None, Some(re), None, _) => {
                merged.entries.insert(uuid.clone(), re.clone());
            }
            // Both tombstoned
            (None, None, Some(lt), Some(rt)) => {
                let win = if (lt.deleted_at, lt.device_id.as_deref().unwrap_or(""))
                    >= (rt.deleted_at, rt.device_id.as_deref().unwrap_or(""))
                {
                    lt
                } else {
                    rt
                };
                merged.tombstones.insert(uuid.clone(), win.clone());
            }
            (None, None, Some(lt), None) => {
                merged.tombstones.insert(uuid.clone(), lt.clone());
            }
            (None, None, None, Some(rt)) => {
                merged.tombstones.insert(uuid.clone(), rt.clone());
            }
            (None, None, None, None) => {}
        }
    }

    MergeResult { merged, conflicts }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(uuid: &str, path: &str, updated_at: u64, hash: &str, device: &str) -> VoidNativeIndexEntry {
        VoidNativeIndexEntry {
            uuid: uuid.into(),
            path: path.into(),
            entry_type: EntryType::Login,
            tags: vec![],
            updated_at,
            brokerable: false,
            policy: None,
            blob_uuid: None,
            payload_hash: Some(hash.into()),
            payload_unavailable: None,
            conflict_of: None,
            conflict_reason: None,
            device_id: Some(device.into()),
        }
    }

    #[test]
    fn three_way_merge_handles_concurrent_edit_and_edit_vs_delete() {
        let u1 = "0f3a9c12-4b5e-4c1a-9f8e-123456789001";
        let u2 = "0f3a9c12-4b5e-4c1a-9f8e-123456789002";
        let mut base = create_empty_index(10);
        base.entries.insert(u1.into(), entry(u1, "websites/a.com/u", 10, "h0", "d1"));
        base.entries.insert(u2.into(), entry(u2, "websites/b.com/u", 10, "h0", "d1"));

        let mut local = create_empty_index(20);
        local.entries.insert(u1.into(), entry(u1, "websites/a.com/u", 20, "hL", "phone"));
        local.entries.insert(u2.into(), entry(u2, "websites/b.com/u", 25, "hEdit", "phone"));

        let mut remote = create_empty_index(22);
        remote.entries.insert(u1.into(), entry(u1, "websites/a.com/u", 22, "hR", "desktop"));
        remote.tombstones.insert(
            u2.into(),
            VoidNativeTombstone {
                uuid: u2.into(),
                deleted_at: 21,
                device_id: Some("desktop".into()),
            },
        );

        let res = merge_indices(Some(&base), &local, &remote, 30);
        assert_eq!(res.conflicts.len(), 2);
        // Winner for u1 is remote (updated_at 22 > 20)
        assert_eq!(res.merged.entries[u1].payload_hash.as_deref(), Some("hR"));
        // Conflict copy created for loser
        assert!(res.merged.entries.values().any(|e| e.conflict_of.as_deref() == Some(u1) && e.path.ends_with(" (conflict)")));
        // Edit vs delete preserved u2
        assert!(res.merged.entries.contains_key(u2));
        assert!(!res.merged.tombstones.contains_key(u2));
    }
}
