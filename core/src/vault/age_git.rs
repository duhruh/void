use crate::model::secret::{parse_gopass_secret, serialize_gopass_secret, BrokerPolicy, EntryType, ParsedSecret};
use crate::vault::VaultError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const AGE_RECIPIENTS_FILE: &str = ".age-recipients";

/// JSON payload written by Void Desktop's `AgeGitBackend` inside `*.age` files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerializedAgeEntry {
    pub version: u32,
    #[serde(rename = "type")]
    pub entry_type: EntryType,
    pub secret: String,
    pub metadata: BTreeMap<String, String>,
    pub body: String,
    pub tags: Vec<String>,
    pub updated_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<BrokerPolicy>,
}

/// Unified decoded entry from either Void Desktop's JSON `.age` format OR `gopass --crypto age` plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedAgePayload {
    VoidJson(SerializedAgeEntry),
    GopassText(ParsedSecret),
}

/// Auto-detect whether a decrypted `.age` payload is Void Desktop JSON or `gopass` plain text.
pub fn decode_age_payload(plaintext: &str) -> DecodedAgePayload {
    let trimmed = plaintext.trim_start();
    if trimmed.starts_with('{') {
        if let Ok(parsed) = serde_json::from_str::<SerializedAgeEntry>(trimmed) {
            return DecodedAgePayload::VoidJson(parsed);
        }
    }
    DecodedAgePayload::GopassText(parse_gopass_secret(plaintext))
}

/// Parse non-comment recipient lines from `.age-recipients` (walking upward if nested).
pub fn read_age_recipients(repo_root: &Path, entry_dir: Option<&Path>) -> Result<Vec<String>, VaultError> {
    let mut dir = entry_dir.unwrap_or(repo_root);
    loop {
        let candidate = dir.join(AGE_RECIPIENTS_FILE);
        if candidate.is_file() {
            let content = std::fs::read_to_string(&candidate)?;
            let recipients: Vec<String> = content
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(ToString::to_string)
                .collect();
            return Ok(recipients);
        }
        if dir == repo_root {
            break;
        }
        match dir.parent() {
            Some(parent) => dir = parent,
            None => break,
        }
    }
    Err(VaultError::NotFound(".age-recipients not found".into()))
}

pub fn encode_gopass_age_payload(secret: &ParsedSecret) -> String {
    serialize_gopass_secret(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_both_void_json_and_gopass_text_age_payloads() {
        let json = r#"{"version":1,"type":"login","secret":"pw123","metadata":{"username":"d"},"body":"note","tags":["web"],"updatedAt":100}"#;
        match decode_age_payload(json) {
            DecodedAgePayload::VoidJson(e) => {
                assert_eq!(e.secret, "pw123");
                assert_eq!(e.metadata.get("username").map(String::as_str), Some("d"));
            }
            _ => panic!("expected VoidJson"),
        }

        let text = "pw456\nusername: david\nurl: https://example.com\nnotes";
        match decode_age_payload(text) {
            DecodedAgePayload::GopassText(p) => {
                assert_eq!(p.password, "pw456");
                assert_eq!(p.raw_body, "notes");
            }
            _ => panic!("expected GopassText"),
        }
    }
}
