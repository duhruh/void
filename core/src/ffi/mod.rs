use crate::crypto::{
    decrypt_openpgp_message_with_card, decrypt_with_hardware, decrypt_with_software_identities,
    encrypt_openpgp_message, encrypt_to_age_recipients, encrypt_to_piv_p256,
    extract_tagpq_mlkem_pubkey as core_extract_tagpq_mlkem_pubkey, generate_pq_keypair,
    generate_x25519_keypair, inspect_age_header, inspect_openpgp_public_keys,
    openpgp_card_decipher, piv_p256_tag, probe_openpgp_card, Fido2IdentitySpec, HardwareTransport,
    PivIdentitySpec,
};
use crate::model::{
    build_quick_create_secret, generate_passphrase, generate_password, generate_pin,
    generate_totp_at, parse_gopass_secret, parse_quick_access_command, parse_totp_uri,
    serialize_gopass_secret, EntryType, ParsedSecret, QuickAccessCommand, QuickCreateType,
    TotpAlgorithm,
};
use crate::vault::age_git::{decode_age_payload, read_age_recipients, DecodedAgePayload};
use crate::vault::gopass_gpg::{list_age_entries, list_gpg_entries, resolve_gpg_ids};
use crate::vault::void_native::{
    create_empty_index, merge_indices, validate_index, VoidNativeEntryPayload, VoidNativeHeader,
    VoidNativeIndex, VoidNativeIndexEntry, VoidNativeTombstone, INDEX_FILE, VAULT_HEADER_FILE,
};
use crate::vault::{detect_vault_kind, sanitize_logical_path, write_atomic, VaultKind};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Clone, Error, uniffi::Error)]
pub enum VoidCoreError {
    #[error("{detail}")]
    Crypto { detail: String },
    #[error("{detail}")]
    Vault { detail: String },
    #[error("{detail}")]
    InvalidInput { detail: String },
    #[error("{detail}")]
    Io { detail: String },
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiKeypair {
    pub public_key: String,
    pub secret_key: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSecret {
    pub password: String,
    pub metadata: HashMap<String, String>,
    pub raw_body: String,
    pub totp_uri: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultEntrySummary {
    pub id: String,
    pub path: String,
    pub entry_type: String,
    pub tags: Vec<String>,
    pub updated_at: u64,
    pub brokerable: bool,
    pub blob_uuid: Option<String>,
    pub payload_unavailable: bool,
    pub conflict_of: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultEntry {
    pub id: String,
    pub path: String,
    pub entry_type: String,
    pub tags: Vec<String>,
    pub updated_at: u64,
    pub secret: String,
    pub metadata: HashMap<String, String>,
    pub body: String,
    pub totp_uri: Option<String>,
    pub blob_uuid: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiHeaderInfo {
    pub stanza_types: Vec<String>,
    pub needs_piv: bool,
    pub needs_fido2: bool,
    pub needs_pq: bool,
    pub needs_x25519: bool,
    pub needs_ssh: bool,
    pub needs_scrypt: bool,
    pub piv_tags: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPivIdentity {
    pub serial: u32,
    pub slot: u8,
    pub recipient_tag_b64: String,
    pub recipient_public_key_sec1: Vec<u8>,
    pub mlkem768_public_key: Option<Vec<u8>>,
    pub allow_last_pin_attempt: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiFido2Identity {
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub allow_last_pin_attempt: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiOpenPgpCardInfo {
    pub pw1_retries: u8,
    pub public_key_url: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiOpenPgpPublicKeyInfo {
    pub primary_fingerprint_hex: String,
    pub user_id: Option<String>,
    pub encryption_subkey_fingerprints: Vec<String>,
    pub armored_keys: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiQuickCreateResult {
    pub path: String,
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiQuickAccessCommand {
    pub kind: String,
    pub domain: String,
    pub url: String,
    pub username: String,
    pub path: String,
    pub label: String,
    pub description: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMergeConflict {
    pub kind: String,
    pub original_uuid: String,
    pub conflict_uuid: Option<String>,
    pub path: String,
    pub kept_side: String,
    pub conflict_copy_path: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVoidNativeMergeResult {
    pub merged_index_json: String,
    pub conflicts: Vec<FfiMergeConflict>,
}

#[uniffi::export]
pub fn void_core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[uniffi::export]
pub fn detect_vault(repo_path: String) -> Option<VaultKind> {
    detect_vault_kind(&PathBuf::from(repo_path))
}

#[uniffi::export]
pub fn list_vault_entries(repo_path: String, kind: VaultKind) -> Result<Vec<String>, VoidCoreError> {
    let root = PathBuf::from(repo_path);
    match kind {
        VaultKind::GopassGpg => list_gpg_entries(&root).map_err(|e| VoidCoreError::Vault { detail: e.to_string() }),
        VaultKind::AgeGit => list_age_entries(&root).map_err(|e| VoidCoreError::Vault { detail: e.to_string() }),
        VaultKind::VoidNative => Ok(Vec::new()), // VoidNative requires decrypting index.age
    }
}

#[uniffi::export]
pub fn read_vault_recipients(repo_path: String, kind: VaultKind, entry_rel_path: Option<String>) -> Result<Vec<String>, VoidCoreError> {
    let root = PathBuf::from(repo_path);
    let entry_dir = entry_rel_path
        .as_deref()
        .and_then(|p| root.join(p).parent().map(PathBuf::from));
    match kind {
        VaultKind::AgeGit => read_age_recipients(&root, entry_dir.as_deref())
            .map_err(|e| VoidCoreError::Vault { detail: e.to_string() }),
        VaultKind::GopassGpg => resolve_gpg_ids(&root, entry_dir.as_deref().unwrap_or(&root))
            .map_err(|e| VoidCoreError::Vault { detail: e.to_string() }),
        VaultKind::VoidNative => {
            let hdr_path = root.join(VAULT_HEADER_FILE);
            let raw = std::fs::read_to_string(&hdr_path)
                .map_err(|e| VoidCoreError::Io { detail: e.to_string() })?;
            let hdr: VoidNativeHeader = serde_json::from_str(&raw)
                .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;
            Ok(hdr.recipients.into_iter().map(|r| r.id).collect())
        }
    }
}

#[uniffi::export]
pub fn generate_age_pq_keypair() -> FfiKeypair {
    let (public_key, secret_key) = generate_pq_keypair();
    FfiKeypair { public_key, secret_key }
}

#[uniffi::export]
pub fn generate_age_x25519_keypair() -> FfiKeypair {
    let (public_key, secret_key) = generate_x25519_keypair();
    FfiKeypair { public_key, secret_key }
}

#[uniffi::export]
pub fn compute_piv_recipient_tag(pubkey_sec1: Vec<u8>) -> Result<String, VoidCoreError> {
    piv_p256_tag(&pubkey_sec1).map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })
}

#[uniffi::export]
pub fn extract_tagpq_mlkem_pubkey(recipient: String) -> Option<Vec<u8>> {
    core_extract_tagpq_mlkem_pubkey(&recipient)
}

#[uniffi::export]
pub fn inspect_age_ciphertext(ciphertext: Vec<u8>) -> Result<FfiHeaderInfo, VoidCoreError> {
    let info = inspect_age_header(&ciphertext)
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })?;
    Ok(FfiHeaderInfo {
        stanza_types: info.stanza_types,
        needs_piv: info.needs_piv,
        needs_fido2: info.needs_fido2,
        needs_pq: info.needs_pq,
        needs_x25519: info.needs_x25519,
        needs_ssh: info.needs_ssh,
        needs_scrypt: info.needs_scrypt,
        piv_tags: info.piv_tags,
    })
}

#[uniffi::export]
pub fn encrypt_age_software(plaintext: Vec<u8>, recipients: Vec<String>) -> Result<Vec<u8>, VoidCoreError> {
    encrypt_to_age_recipients(&plaintext, &recipients)
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })
}

#[uniffi::export]
pub fn encrypt_age_piv(plaintext: Vec<u8>, recipient_pubkey_sec1: Vec<u8>) -> Result<Vec<u8>, VoidCoreError> {
    encrypt_to_piv_p256(&plaintext, &recipient_pubkey_sec1)
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })
}

#[uniffi::export]
pub fn decrypt_age_software(
    ciphertext: Vec<u8>,
    identities: Vec<String>,
    passphrase: Option<String>,
) -> Result<Vec<u8>, VoidCoreError> {
    decrypt_with_software_identities(&ciphertext, &identities, passphrase.as_deref())
        .map(|z| z.to_vec())
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })
}

#[uniffi::export]
pub fn decrypt_age_hardware(
    ciphertext: Vec<u8>,
    piv_identities: Vec<FfiPivIdentity>,
    piv_pin: Option<Vec<u8>>,
    fido2_identities: Vec<FfiFido2Identity>,
    fido2_pin: Option<Vec<u8>>,
    transport: Box<dyn HardwareTransport>,
) -> Result<Vec<u8>, VoidCoreError> {
    let piv_specs: Vec<PivIdentitySpec> = piv_identities
        .into_iter()
        .map(|p| PivIdentitySpec {
            serial: p.serial,
            slot: p.slot,
            recipient_tag_b64: p.recipient_tag_b64,
            recipient_public_key_sec1: p.recipient_public_key_sec1,
            mlkem768_public_key: p.mlkem768_public_key,
            allow_last_pin_attempt: p.allow_last_pin_attempt,
        })
        .collect();
    let fido_specs: Vec<Fido2IdentitySpec> = fido2_identities
        .into_iter()
        .map(|f| Fido2IdentitySpec {
            rp_id: f.rp_id,
            credential_id: f.credential_id,
            allow_last_pin_attempt: f.allow_last_pin_attempt,
        })
        .collect();

    decrypt_with_hardware(
        &ciphertext,
        &piv_specs,
        piv_pin.as_deref(),
        &fido_specs,
        fido2_pin.as_deref(),
        transport.as_ref(),
    )
    .map(|z| z.to_vec())
    .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })
}

#[uniffi::export]
pub fn openpgp_probe(transport: Box<dyn HardwareTransport>) -> Result<FfiOpenPgpCardInfo, VoidCoreError> {
    let info = probe_openpgp_card(transport.as_ref())
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })?;
    Ok(FfiOpenPgpCardInfo {
        pw1_retries: info.pw1_retries,
        public_key_url: info.public_key_url,
    })
}

#[uniffi::export]
pub fn openpgp_decipher(
    transport: Box<dyn HardwareTransport>,
    pin: Vec<u8>,
    cryptogram: Vec<u8>,
    allow_last_attempt: bool,
) -> Result<Vec<u8>, VoidCoreError> {
    openpgp_card_decipher(transport.as_ref(), &pin, &cryptogram, allow_last_attempt)
        .map(|z| z.to_vec())
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })
}

#[uniffi::export]
pub fn openpgp_inspect_public_key(raw: Vec<u8>) -> Result<FfiOpenPgpPublicKeyInfo, VoidCoreError> {
    let info = inspect_openpgp_public_keys(&raw)
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })?;
    Ok(FfiOpenPgpPublicKeyInfo {
        primary_fingerprint_hex: info.primary_fingerprint_hex,
        user_id: info.user_id,
        encryption_subkey_fingerprints: info.encryption_subkey_fingerprints,
        armored_keys: info.armored_keys,
    })
}

#[uniffi::export]
pub fn openpgp_encrypt_to_public_keys(
    plaintext: Vec<u8>,
    armored_public_keys: Vec<String>,
) -> Result<Vec<u8>, VoidCoreError> {
    encrypt_openpgp_message(&plaintext, &armored_public_keys)
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })
}

#[uniffi::export]
pub fn openpgp_decrypt_message_with_card(
    ciphertext: Vec<u8>,
    armored_public_keys: Vec<String>,
    transport: Box<dyn HardwareTransport>,
    pin: Vec<u8>,
    allow_last_attempt: bool,
) -> Result<Vec<u8>, VoidCoreError> {
    decrypt_openpgp_message_with_card(
        &ciphertext,
        &armored_public_keys,
        transport.as_ref(),
        &pin,
        allow_last_attempt,
    )
    .map(|z| z.to_vec())
    .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })
}

#[uniffi::export]
pub fn parse_secret_text(raw: String) -> FfiSecret {
    let p = parse_gopass_secret(&raw);
    FfiSecret {
        password: p.password,
        metadata: p.metadata.into_iter().collect(),
        raw_body: p.raw_body,
        totp_uri: p.totp_uri,
    }
}

#[uniffi::export]
pub fn serialize_secret_text(secret: FfiSecret) -> String {
    serialize_gopass_secret(&ParsedSecret {
        password: secret.password,
        metadata: secret.metadata.into_iter().collect::<BTreeMap<_, _>>(),
        raw_body: secret.raw_body,
        totp_uri: secret.totp_uri,
    })
}

#[uniffi::export]
pub fn decode_age_entry(plaintext: String) -> FfiVaultEntry {
    match decode_age_payload(&plaintext) {
        DecodedAgePayload::VoidJson(e) => FfiVaultEntry {
            id: String::new(),
            path: String::new(),
            entry_type: e.entry_type.as_str().to_string(),
            tags: e.tags,
            updated_at: e.updated_at,
            secret: e.secret,
            metadata: e.metadata.into_iter().collect(),
            body: e.body,
            totp_uri: e.totp_uri,
            blob_uuid: None,
        },
        DecodedAgePayload::GopassText(p) => FfiVaultEntry {
            id: String::new(),
            path: String::new(),
            entry_type: "login".into(),
            tags: Vec::new(),
            updated_at: 0,
            secret: p.password,
            metadata: p.metadata.into_iter().collect(),
            body: p.raw_body,
            totp_uri: p.totp_uri,
            blob_uuid: None,
        },
    }
}

#[uniffi::export]
pub fn parse_void_native_index(index_json: String) -> Result<Vec<FfiVaultEntrySummary>, VoidCoreError> {
    let index: VoidNativeIndex = serde_json::from_str(&index_json)
        .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;
    validate_index(&index).map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;
    let mut out: Vec<FfiVaultEntrySummary> = index
        .entries
        .into_values()
        .map(|e| FfiVaultEntrySummary {
            id: e.uuid,
            path: e.path,
            entry_type: e.entry_type.as_str().to_string(),
            tags: e.tags,
            updated_at: e.updated_at,
            brokerable: e.brokerable,
            blob_uuid: e.blob_uuid,
            payload_unavailable: e.payload_unavailable.unwrap_or(false),
            conflict_of: e.conflict_of,
        })
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

#[uniffi::export]
pub fn merge_void_native_index_json(
    base_json: Option<String>,
    local_json: String,
    remote_json: String,
    now_ms: u64,
) -> Result<FfiVoidNativeMergeResult, VoidCoreError> {
    let base: Option<VoidNativeIndex> = match base_json {
        Some(s) if !s.trim().is_empty() => Some(
            serde_json::from_str(&s).map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?,
        ),
        _ => None,
    };
    let local: VoidNativeIndex = serde_json::from_str(&local_json)
        .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;
    let remote: VoidNativeIndex = serde_json::from_str(&remote_json)
        .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;

    let result = merge_indices(base.as_ref(), &local, &remote, now_ms);
    let merged_index_json = serde_json::to_string(&result.merged)
        .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;
    let conflicts = result
        .conflicts
        .into_iter()
        .map(|c| FfiMergeConflict {
            kind: c.kind,
            original_uuid: c.original_uuid,
            conflict_uuid: c.conflict_uuid,
            path: c.path,
            kept_side: c.kept_side,
            conflict_copy_path: c.conflict_copy_path,
            reason: c.reason,
        })
        .collect();

    Ok(FfiVoidNativeMergeResult {
        merged_index_json,
        conflicts,
    })
}

#[uniffi::export]
pub fn upsert_void_native_entry_software(
    repo_path: String,
    index_json: Option<String>,
    entry: FfiVaultEntry,
    recipients: Vec<String>,
    device_id: String,
    now_ms: u64,
) -> Result<String, VoidCoreError> {
    let root = PathBuf::from(repo_path);
    let safe_path = sanitize_logical_path(&entry.path)
        .map_err(|e| VoidCoreError::InvalidInput { detail: e.to_string() })?;
    let uuid = if entry.id.trim().is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        entry.id
    };

    let mut index: VoidNativeIndex = match index_json {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(&s)
            .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?,
        _ => create_empty_index(now_ms),
    };

    let payload = VoidNativeEntryPayload {
        version: 1,
        uuid: uuid.clone(),
        path: safe_path.clone(),
        entry_type: EntryType::from_str_lossy(&entry.entry_type),
        tags: entry.tags.clone(),
        updated_at: now_ms,
        secret: entry.secret,
        metadata: entry.metadata.into_iter().collect::<BTreeMap<_, _>>(),
        body: entry.body,
        totp_uri: entry.totp_uri,
        attachment_ref: None,
        blob_uuid: entry.blob_uuid.clone(),
        policy: None,
    };
    let hash = payload.payload_hash();
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;
    let entry_ct = encrypt_to_age_recipients(&payload_bytes, &recipients)
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })?;
    write_atomic(&root.join("entries").join(format!("{uuid}.age")), &entry_ct)
        .map_err(|e| VoidCoreError::Io { detail: e.to_string() })?;

    index.entries.insert(
        uuid.clone(),
        VoidNativeIndexEntry {
            uuid: uuid.clone(),
            path: safe_path,
            entry_type: payload.entry_type,
            tags: entry.tags,
            updated_at: now_ms,
            brokerable: false,
            policy: None,
            blob_uuid: entry.blob_uuid,
            payload_hash: Some(hash),
            payload_unavailable: None,
            conflict_of: None,
            conflict_reason: None,
            device_id: Some(device_id),
        },
    );
    index.tombstones.remove(&uuid);
    index.updated_at = now_ms;

    let updated_json = serde_json::to_string(&index)
        .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;
    let index_ct = encrypt_to_age_recipients(updated_json.as_bytes(), &recipients)
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })?;
    write_atomic(&root.join(INDEX_FILE), &index_ct)
        .map_err(|e| VoidCoreError::Io { detail: e.to_string() })?;
    Ok(updated_json)
}

#[uniffi::export]
pub fn delete_void_native_entry_software(
    repo_path: String,
    index_json: String,
    uuid: String,
    recipients: Vec<String>,
    device_id: String,
    now_ms: u64,
) -> Result<String, VoidCoreError> {
    let root = PathBuf::from(repo_path);
    let mut index: VoidNativeIndex = serde_json::from_str(&index_json)
        .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;
    index.entries.remove(&uuid);
    index.tombstones.insert(
        uuid.clone(),
        VoidNativeTombstone {
            uuid: uuid.clone(),
            deleted_at: now_ms,
            device_id: Some(device_id),
        },
    );
    index.updated_at = now_ms;

    let entry_file = root.join("entries").join(format!("{uuid}.age"));
    if entry_file.exists() {
        let _ = std::fs::remove_file(&entry_file);
    }

    let updated_json = serde_json::to_string(&index)
        .map_err(|e| VoidCoreError::Vault { detail: e.to_string() })?;
    let index_ct = encrypt_to_age_recipients(updated_json.as_bytes(), &recipients)
        .map_err(|e| VoidCoreError::Crypto { detail: e.to_string() })?;
    write_atomic(&root.join(INDEX_FILE), &index_ct)
        .map_err(|e| VoidCoreError::Io { detail: e.to_string() })?;
    Ok(updated_json)
}

#[uniffi::export]
pub fn compute_totp(uri_or_secret: String, unix_seconds: u64) -> Result<FfiTotpCode, VoidCoreError> {
    let params = parse_totp_uri(&uri_or_secret)
        .map_err(|e| VoidCoreError::InvalidInput { detail: e })?;
    let code = generate_totp_at(&params, unix_seconds);
    let _ = match params.algorithm {
        TotpAlgorithm::Sha1 | TotpAlgorithm::Sha256 | TotpAlgorithm::Sha512 => 0,
    };
    Ok(FfiTotpCode {
        code: code.code,
        remaining_seconds: code.remaining_seconds,
        period: code.period,
        issuer: params.issuer,
        account: params.account,
    })
}

#[uniffi::export]
pub fn pwgen_password(
    length: u32,
    use_lower: bool,
    use_upper: bool,
    use_digits: bool,
    use_symbols: bool,
    avoid_ambiguous: bool,
) -> String {
    generate_password(
        length as usize,
        use_lower,
        use_upper,
        use_digits,
        use_symbols,
        avoid_ambiguous,
    )
}

#[uniffi::export]
pub fn pwgen_passphrase(
    word_count: u32,
    separator: String,
    capitalize: bool,
    include_number: bool,
) -> String {
    generate_passphrase(word_count as usize, &separator, capitalize, include_number)
}

#[uniffi::export]
pub fn pwgen_pin(length: u32) -> String {
    generate_pin(length as usize)
}

#[uniffi::export]
pub fn build_quick_create(
    kind: String,
    store: Option<String>,
    domain: String,
    username: String,
    generic_path: Option<String>,
) -> FfiQuickCreateResult {
    let qkind = match kind.trim().to_ascii_lowercase().as_str() {
        "pin" => QuickCreateType::Pin,
        "generic" => QuickCreateType::Generic,
        _ => QuickCreateType::Website,
    };
    let built = build_quick_create_secret(
        qkind,
        store.as_deref(),
        &domain,
        &username,
        generic_path.as_deref(),
    );
    FfiQuickCreateResult {
        path: built.path,
        metadata: built.metadata.into_iter().collect(),
    }
}

#[uniffi::export]
pub fn parse_quick_command(query: String) -> Option<FfiQuickAccessCommand> {
    match parse_quick_access_command(&query)? {
        QuickAccessCommand::OpenQuickCreate {
            domain,
            username,
            label,
            description,
        } => Some(FfiQuickAccessCommand {
            kind: "open-quick-create".into(),
            domain,
            url: String::new(),
            username,
            path: String::new(),
            label,
            description,
        }),
        QuickAccessCommand::InstantCreate {
            domain,
            url,
            username,
            path,
            label,
            description,
        } => Some(FfiQuickAccessCommand {
            kind: "instant-create".into(),
            domain,
            url,
            username,
            path,
            label,
            description,
        }),
    }
}
