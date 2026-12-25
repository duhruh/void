use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Typed vault entry kinds matching Void Desktop (`docs/void-native-format.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    Login,
    Note,
    Binary,
    ApiCredential,
    Key,
}

impl Default for EntryType {
    fn default() -> Self {
        Self::Login
    }
}

impl EntryType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Note => "note",
            Self::Binary => "binary",
            Self::ApiCredential => "api_credential",
            Self::Key => "key",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "note" => Self::Note,
            "binary" => Self::Binary,
            "api_credential" | "api-credential" => Self::ApiCredential,
            "key" => Self::Key,
            _ => Self::Login,
        }
    }
}

/// Broker policy schema matching Void Desktop `BrokerPolicy` (default-deny).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerPolicy {
    pub brokerable: bool,
    pub allow_raw_read: bool,
    pub allowed_hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inject_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_template: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_param: Option<String>,
    pub require_touch: bool,
    pub max_lease_seconds: u64,
}

impl Default for BrokerPolicy {
    fn default() -> Self {
        Self {
            brokerable: false,
            allow_raw_read: false,
            allowed_hosts: Vec::new(),
            inject_mode: None,
            header_template: None,
            query_param: None,
            require_touch: true,
            max_lease_seconds: 0,
        }
    }
}

/// Parsed plaintext secret content (compatible with gopass text format).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ParsedSecret {
    pub password: String,
    pub metadata: BTreeMap<String, String>,
    pub raw_body: String,
    pub totp_uri: Option<String>,
}

/// Parse a raw gopass plaintext secret (line 1 = password, `key: value` metadata, remaining notes).
pub fn parse_gopass_secret(raw: &str) -> ParsedSecret {
    let mut lines = raw.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let password = lines.next().unwrap_or("").to_string();
    let mut metadata = BTreeMap::new();
    let mut remaining = Vec::new();
    let mut totp_uri: Option<String> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.to_ascii_lowercase().starts_with("otpauth://") {
            if totp_uri.is_none() {
                totp_uri = Some(line.trim().to_string());
            }
            continue;
        }
        if let Some(colon) = line.find(':') {
            if colon > 0 && colon < line.len() - 1 {
                let key = line[..colon].trim();
                let value = line[colon + 1..].trim();
                let valid_key = !key.is_empty()
                    && key
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
                if valid_key {
                    if key.eq_ignore_ascii_case("totp")
                        && value.to_ascii_lowercase().starts_with("otpauth://")
                    {
                        totp_uri = Some(value.to_string());
                    }
                    metadata.insert(key.to_string(), value.to_string());
                    continue;
                }
            }
        }
        remaining.push(line.to_string());
    }

    ParsedSecret {
        password,
        metadata,
        raw_body: remaining.join("\n"),
        totp_uri,
    }
}

/// Serialize a secret back to gopass plaintext format.
pub fn serialize_gopass_secret(secret: &ParsedSecret) -> String {
    let mut out = secret.password.clone();
    for (k, v) in &secret.metadata {
        let key = k.trim();
        if !key.is_empty() {
            out.push('\n');
            out.push_str(key);
            out.push_str(": ");
            out.push_str(v);
        }
    }
    if let Some(uri) = &secret.totp_uri {
        let trimmed = uri.trim();
        if !trimmed.is_empty()
            && !secret
                .metadata
                .values()
                .any(|v| v.trim().eq_ignore_ascii_case(trimmed))
        {
            out.push('\n');
            out.push_str(trimmed);
        }
    }
    let body = secret.raw_body.trim();
    if !body.is_empty() {
        out.push('\n');
        out.push_str(body);
    }
    out
}

/// Deterministic SHA-256 hex digest matching Void Desktop's `computeEntryPayloadHash`.
/// Canonical JSON key order: attachmentRef, blobUuid, body, metadata (sorted keys), secret, [totpUri].
pub fn compute_entry_payload_hash(
    secret: &str,
    metadata: &BTreeMap<String, String>,
    body: &str,
    totp_uri: Option<&str>,
    attachment_ref: Option<&str>,
    blob_uuid: Option<&str>,
) -> String {
    let mut canonical: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    canonical.insert(
        "attachmentRef",
        attachment_ref
            .map(|s| serde_json::Value::String(s.to_string()))
            .unwrap_or(serde_json::Value::Null),
    );
    canonical.insert(
        "blobUuid",
        blob_uuid
            .map(|s| serde_json::Value::String(s.to_string()))
            .unwrap_or(serde_json::Value::Null),
    );
    canonical.insert("body", serde_json::Value::String(body.to_string()));

    let mut meta_map = serde_json::Map::new();
    for (k, v) in metadata {
        meta_map.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    canonical.insert("metadata", serde_json::Value::Object(meta_map));
    canonical.insert("secret", serde_json::Value::String(secret.to_string()));

    if let Some(uri) = totp_uri {
        if !uri.is_empty() {
            canonical.insert("totpUri", serde_json::Value::String(uri.to_string()));
        }
    }

    let json = serde_json::to_string(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(json.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_serialize_gopass_roundtrip() {
        let raw = "s3cr3t!\nusername: david\nurl: https://github.com\notpauth://totp/GitHub:david?secret=JBSWY3DPEHPK3PXP\nRecovery note line 1\nLine 2";
        let parsed = parse_gopass_secret(raw);
        assert_eq!(parsed.password, "s3cr3t!");
        assert_eq!(parsed.metadata.get("username").map(String::as_str), Some("david"));
        assert_eq!(parsed.metadata.get("url").map(String::as_str), Some("https://github.com"));
        assert_eq!(
            parsed.totp_uri.as_deref(),
            Some("otpauth://totp/GitHub:david?secret=JBSWY3DPEHPK3PXP")
        );
        assert_eq!(parsed.raw_body, "Recovery note line 1\nLine 2");

        let serialized = serialize_gopass_secret(&parsed);
        let reparsed = parse_gopass_secret(&serialized);
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn payload_hash_is_deterministic_and_sorted() {
        let mut m1 = BTreeMap::new();
        m1.insert("b".into(), "2".into());
        m1.insert("a".into(), "1".into());
        let mut m2 = BTreeMap::new();
        m2.insert("a".into(), "1".into());
        m2.insert("b".into(), "2".into());

        let h1 = compute_entry_payload_hash("pw", &m1, "body", None, None, None);
        let h2 = compute_entry_payload_hash("pw", &m2, "body", None, None, None);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        let h3 = compute_entry_payload_hash("pw", &m2, "body", Some("otpauth://totp/x?secret=AA"), None, None);
        assert_ne!(h1, h3);
    }
}
