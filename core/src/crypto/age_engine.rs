use crate::crypto::hardware::{enforce_pin_lockout_guard, CardApplet, HardwareError, HardwareTransport};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey as P256PublicKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const AGE_HEADER_VERSION: &str = "age-encryption.org/v1";
pub const AGE_FILE_KEY_SIZE: usize = 16;
pub const AGE_STREAM_CHUNK_SIZE: usize = 65_536;
pub const AGE_STREAM_TAG_SIZE: usize = 16;
pub const AGE_STREAM_NONCE_SIZE: usize = 16;

const PIV_P256_STANZA_TYPE: &str = "piv-p256";
const PIV_P256_TAG_V2_STANZA_TYPE: &str = "p256tagv2";
const FIDO2_HMAC_STANZA_TYPE: &str = "fido2-hmac";
const PIV_LABEL: &[u8] = b"piv-p256";
const FIDO2_LABEL: &[u8] = b"age-plugin-fido2-hmac";
const WRAP_NONCE: [u8; 12] = [0u8; 12];

#[derive(Debug, Clone, Error)]
pub enum AgeError {
    #[error("Malformed age ciphertext: {0}")]
    Malformed(String),
    #[error("Unsupported recipient or stanza: {0}")]
    Unsupported(String),
    #[error("No matching identity could decrypt this ciphertext")]
    NoMatchingIdentity,
    #[error("Hardware error: {0}")]
    Hardware(#[from] HardwareError),
    #[error("Cryptographic error: {0}")]
    Crypto(String),
}

/// Parsed single age recipient stanza.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeStanza {
    pub stanza_type: String,
    pub args: Vec<String>,
    pub body: Vec<u8>,
}

/// Parsed age v1 file envelope (stanzas + header bytes for MAC + MAC + payload).
#[derive(Debug, Clone)]
pub struct ParsedAgeEnvelope {
    pub stanzas: Vec<AgeStanza>,
    pub header_for_mac: Vec<u8>,
    pub mac: [u8; 32],
    pub payload: Vec<u8>,
}

/// Detected crypto requirements from an age ciphertext header (no secrets decrypted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeHeaderInspection {
    pub stanza_types: Vec<String>,
    pub needs_piv: bool,
    pub needs_fido2: bool,
    pub needs_pq: bool,
    pub needs_x25519: bool,
    pub needs_ssh: bool,
    pub needs_scrypt: bool,
    pub piv_tags: Vec<String>,
}

/// Metadata for an `age-plugin-yubikey` PIV identity bound to a retired slot `0x82..=0x95`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PivIdentitySpec {
    pub serial: u32,
    pub slot: u8,
    pub recipient_tag_b64: String,
    pub recipient_public_key_sec1: Vec<u8>,
    pub allow_last_pin_attempt: bool,
}

/// Metadata for an `age-plugin-fido2-hmac` identity bound to a FIDO2 credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fido2IdentitySpec {
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub allow_last_pin_attempt: bool,
}

/// Parse a standard `age-encryption.org/v1` binary file into header stanzas, MAC, and STREAM payload.
pub fn parse_age_envelope(ciphertext: &[u8]) -> Result<ParsedAgeEnvelope, AgeError> {
    let header_prefix = format!("{AGE_HEADER_VERSION}\n");
    if !ciphertext.starts_with(header_prefix.as_bytes()) {
        return Err(AgeError::Malformed("missing age-encryption.org/v1 header".into()));
    }

    let mut pos = header_prefix.len();
    let mut stanzas = Vec::new();

    loop {
        let line_end = ciphertext[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .ok_or_else(|| AgeError::Malformed("unterminated header line".into()))?;
        let line_bytes = &ciphertext[pos..pos + line_end];
        let line = std::str::from_utf8(line_bytes)
            .map_err(|_| AgeError::Malformed("non-UTF-8 header line".into()))?;

        if let Some(mac_rest) = line.strip_prefix("---") {
            let header_for_mac = ciphertext[..pos + 3].to_vec();
            let mac_b64 = mac_rest
                .strip_prefix(' ')
                .ok_or_else(|| AgeError::Malformed("missing space before header MAC".into()))?;
            let mac_bytes = STANDARD_NO_PAD
                .decode(mac_b64)
                .map_err(|e| AgeError::Malformed(format!("invalid header MAC base64: {e}")))?;
            if mac_bytes.len() != 32 {
                return Err(AgeError::Malformed("header MAC must be 32 bytes".into()));
            }
            let mut mac = [0u8; 32];
            mac.copy_from_slice(&mac_bytes);
            let payload = ciphertext[pos + line_end + 1..].to_vec();
            return Ok(ParsedAgeEnvelope {
                stanzas,
                header_for_mac,
                mac,
                payload,
            });
        }

        if let Some(rest) = line.strip_prefix("-> ") {
            let parts: Vec<&str> = rest.split(' ').collect();
            if parts.is_empty() || parts[0].is_empty() {
                return Err(AgeError::Malformed("empty stanza type".into()));
            }
            let stanza_type = parts[0].to_string();
            let args = parts[1..].iter().map(|s| s.to_string()).collect();
            pos += line_end + 1;

            let mut body_b64 = String::new();
            loop {
                let bl_end = ciphertext[pos..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .ok_or_else(|| AgeError::Malformed("unterminated stanza body".into()))?;
                let bl = std::str::from_utf8(&ciphertext[pos..pos + bl_end])
                    .map_err(|_| AgeError::Malformed("non-UTF-8 stanza body".into()))?;
                pos += bl_end + 1;
                if bl.len() > 64 {
                    return Err(AgeError::Malformed("stanza body line exceeds 64 chars".into()));
                }
                body_b64.push_str(bl);
                if bl.len() < 64 {
                    break;
                }
            }
            let body = STANDARD_NO_PAD
                .decode(&body_b64)
                .map_err(|e| AgeError::Malformed(format!("invalid stanza body base64: {e}")))?;
            stanzas.push(AgeStanza {
                stanza_type,
                args,
                body,
            });
        } else {
            return Err(AgeError::Malformed(format!("unexpected header line: {line}")));
        }
    }
}

/// Inspect an age file header to tell the Void NFC Gatekeeper which applet to request.
pub fn inspect_age_header(ciphertext: &[u8]) -> Result<AgeHeaderInspection, AgeError> {
    let env = parse_age_envelope(ciphertext)?;
    let mut stanza_types = Vec::new();
    let mut needs_piv = false;
    let mut needs_fido2 = false;
    let mut needs_pq = false;
    let mut needs_x25519 = false;
    let mut needs_ssh = false;
    let mut needs_scrypt = false;
    let mut piv_tags = Vec::new();

    for s in &env.stanzas {
        if !stanza_types.contains(&s.stanza_type) {
            stanza_types.push(s.stanza_type.clone());
        }
        match s.stanza_type.as_str() {
            PIV_P256_STANZA_TYPE | PIV_P256_TAG_V2_STANZA_TYPE => {
                needs_piv = true;
                if let Some(tag) = s.args.first() {
                    piv_tags.push(tag.clone());
                }
            }
            FIDO2_HMAC_STANZA_TYPE => needs_fido2 = true,
            "mlkem768x25519" => needs_pq = true,
            "X25519" => needs_x25519 = true,
            "ssh-rsa" | "ssh-ed25519" => needs_ssh = true,
            "scrypt" => needs_scrypt = true,
            _ => {}
        }
    }

    Ok(AgeHeaderInspection {
        stanza_types,
        needs_piv,
        needs_fido2,
        needs_pq,
        needs_x25519,
        needs_ssh,
        needs_scrypt,
        piv_tags,
    })
}

/// Encode a recipient stanza back into canonical age v1 header format.
pub fn encode_age_header(stanzas: &[AgeStanza], file_key: &[u8; AGE_FILE_KEY_SIZE]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(AGE_HEADER_VERSION.as_bytes());
    out.push(b'\n');

    for stanza in stanzas {
        out.extend_from_slice(b"-> ");
        out.extend_from_slice(stanza.stanza_type.as_bytes());
        for arg in &stanza.args {
            out.push(b' ');
            out.extend_from_slice(arg.as_bytes());
        }
        out.push(b'\n');

        let b64 = STANDARD_NO_PAD.encode(&stanza.body);
        if b64.is_empty() {
            out.push(b'\n');
        } else {
            let mut offset = 0;
            while offset < b64.len() {
                let end = (offset + 64).min(b64.len());
                out.extend_from_slice(&b64.as_bytes()[offset..end]);
                out.push(b'\n');
                if end - offset < 64 {
                    break;
                }
                offset = end;
            }
            if b64.len() % 64 == 0 {
                out.push(b'\n');
            }
        }
    }

    out.extend_from_slice(b"---");
    let mac = compute_header_mac(&out, file_key);
    out.push(b' ');
    out.extend_from_slice(STANDARD_NO_PAD.encode(mac).as_bytes());
    out.push(b'\n');
    out
}

fn compute_header_mac(header_for_mac: &[u8], file_key: &[u8; AGE_FILE_KEY_SIZE]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, file_key);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"header", mac_key.as_mut())
        .expect("HKDF expand header");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(mac_key.as_ref()).expect("HMAC key");
    mac.update(header_for_mac);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn verify_header_mac(
    header_for_mac: &[u8],
    expected_mac: &[u8; 32],
    file_key: &[u8; AGE_FILE_KEY_SIZE],
) -> bool {
    let hk = Hkdf::<Sha256>::new(None, file_key);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    if hk.expand(b"header", mac_key.as_mut()).is_err() {
        return false;
    }
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(mac_key.as_ref()).expect("HMAC key");
    mac.update(header_for_mac);
    mac.verify_slice(expected_mac).is_ok()
}

fn derive_stream_key(file_key: &[u8; AGE_FILE_KEY_SIZE], nonce: &[u8; AGE_STREAM_NONCE_SIZE]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(nonce), file_key);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"payload", key.as_mut())
        .expect("HKDF expand payload");
    key
}

fn make_chunk_nonce(counter: u64, is_final: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = if is_final { 1 } else { 0 };
    *Nonce::from_slice(&n)
}

/// Encrypt payload using age v1 STREAM (ChaCha20-Poly1305, 64 KiB chunks).
pub fn encrypt_age_stream(
    file_key: &[u8; AGE_FILE_KEY_SIZE],
    plaintext: &[u8],
) -> Result<Vec<u8>, AgeError> {
    let mut stream_nonce = [0u8; AGE_STREAM_NONCE_SIZE];
    OsRng.fill_bytes(&mut stream_nonce);
    let payload_key = derive_stream_key(file_key, &stream_nonce);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(payload_key.as_ref()));

    let mut out = Vec::with_capacity(AGE_STREAM_NONCE_SIZE + plaintext.len() + 64);
    out.extend_from_slice(&stream_nonce);

    if plaintext.is_empty() {
        let ct = cipher
            .encrypt(&make_chunk_nonce(0, true), b"".as_ref())
            .map_err(|e| AgeError::Crypto(e.to_string()))?;
        out.extend_from_slice(&ct);
        return Ok(out);
    }

    let chunks: Vec<&[u8]> = plaintext.chunks(AGE_STREAM_CHUNK_SIZE).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = idx + 1 == chunks.len();
        let ct = cipher
            .encrypt(&make_chunk_nonce(idx as u64, is_final), *chunk)
            .map_err(|e| AgeError::Crypto(e.to_string()))?;
        out.extend_from_slice(&ct);
    }
    Ok(out)
}

/// Decrypt payload using age v1 STREAM strictly in RAM.
pub fn decrypt_age_stream(
    file_key: &[u8; AGE_FILE_KEY_SIZE],
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AgeError> {
    if payload.len() < AGE_STREAM_NONCE_SIZE + AGE_STREAM_TAG_SIZE {
        return Err(AgeError::Malformed("STREAM payload too short".into()));
    }
    let mut stream_nonce = [0u8; AGE_STREAM_NONCE_SIZE];
    stream_nonce.copy_from_slice(&payload[..AGE_STREAM_NONCE_SIZE]);
    let rest = &payload[AGE_STREAM_NONCE_SIZE..];

    let payload_key = derive_stream_key(file_key, &stream_nonce);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(payload_key.as_ref()));

    let max_ct_chunk = AGE_STREAM_CHUNK_SIZE + AGE_STREAM_TAG_SIZE;
    let chunks: Vec<&[u8]> = rest.chunks(max_ct_chunk).collect();
    let mut out = Zeroizing::new(Vec::with_capacity(rest.len()));

    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = idx + 1 == chunks.len();
        let mut pt = cipher
            .decrypt(&make_chunk_nonce(idx as u64, is_final), *chunk)
            .map_err(|_| AgeError::Crypto("STREAM chunk authentication failed".into()))?;
        out.extend_from_slice(&pt);
        pt.zeroize();
    }
    Ok(out)
}

/// Compute the 4-byte `piv-p256` recipient tag (`base64_nopad(SHA256(compressed_pubkey)[0..4])`).
pub fn piv_p256_tag(compressed_or_sec1_pubkey: &[u8]) -> Result<String, AgeError> {
    let ep = EncodedPoint::from_bytes(compressed_or_sec1_pubkey)
        .map_err(|e| AgeError::Malformed(format!("invalid P-256 public key: {e}")))?;
    let pk = P256PublicKey::from_encoded_point(&ep)
        .into_option()
        .ok_or_else(|| AgeError::Malformed("invalid P-256 curve point".into()))?;
    let compressed = pk.to_encoded_point(true);
    let hash = Sha256::digest(compressed.as_bytes());
    Ok(STANDARD_NO_PAD.encode(&hash[..4]))
}

/// Wrap an age file key into a `piv-p256` stanza using pure local P-256 ECDH (zero YubiKey tap!).
pub fn wrap_piv_p256_stanza(
    file_key: &[u8; AGE_FILE_KEY_SIZE],
    recipient_pubkey_sec1: &[u8],
) -> Result<AgeStanza, AgeError> {
    let recipient_ep = EncodedPoint::from_bytes(recipient_pubkey_sec1)
        .map_err(|e| AgeError::Malformed(format!("invalid PIV P-256 public key: {e}")))?;
    let recipient_pk = P256PublicKey::from_encoded_point(&recipient_ep)
        .into_option()
        .ok_or_else(|| AgeError::Malformed("invalid PIV P-256 point".into()))?;

    let compressed_recipient = recipient_pk.to_encoded_point(true);
    let tag = STANDARD_NO_PAD.encode(&Sha256::digest(compressed_recipient.as_bytes())[..4]);

    let eph_secret = EphemeralSecret::random(&mut OsRng);
    let eph_pk = eph_secret.public_key();
    let eph_compressed = eph_pk.to_encoded_point(true);
    let shared = eph_secret.diffie_hellman(&recipient_pk);

    let mut salt = Vec::with_capacity(eph_compressed.as_bytes().len() + compressed_recipient.as_bytes().len());
    salt.extend_from_slice(eph_compressed.as_bytes());
    salt.extend_from_slice(compressed_recipient.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.raw_secret_bytes().as_slice());
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand(PIV_LABEL, wrap_key.as_mut())
        .map_err(|e| AgeError::Crypto(e.to_string()))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(wrap_key.as_ref()));
    let body = cipher
        .encrypt(
            Nonce::from_slice(&WRAP_NONCE),
            Payload {
                msg: file_key.as_ref(),
                aad: &[],
            },
        )
        .map_err(|e| AgeError::Crypto(e.to_string()))?;

    Ok(AgeStanza {
        stanza_type: PIV_P256_STANZA_TYPE.to_string(),
        args: vec![tag, STANDARD_NO_PAD.encode(eph_compressed.as_bytes())],
        body,
    })
}

/// Unwrap a `piv-p256` or `p256tagv2` stanza by delegating P-256 ECDH to the YubiKey PIV applet.
pub fn unwrap_piv_p256_stanza_with_hardware(
    stanza: &AgeStanza,
    spec: &PivIdentitySpec,
    pin: &[u8],
    transport: &dyn HardwareTransport,
) -> Result<[u8; AGE_FILE_KEY_SIZE], AgeError> {
    if stanza.stanza_type != PIV_P256_STANZA_TYPE
        && stanza.stanza_type != PIV_P256_TAG_V2_STANZA_TYPE
    {
        return Err(AgeError::NoMatchingIdentity);
    }
    if stanza.args.len() != 2 {
        return Err(AgeError::Malformed("piv-p256 stanza requires 2 args".into()));
    }
    if stanza.args[0] != spec.recipient_tag_b64 {
        return Err(AgeError::NoMatchingIdentity);
    }

    // Enforce PIN lockout guard BEFORE calling calculateSecret!
    enforce_pin_lockout_guard(transport, CardApplet::Piv, spec.allow_last_pin_attempt)?;

    let eph_bytes = STANDARD_NO_PAD
        .decode(&stanza.args[1])
        .map_err(|e| AgeError::Malformed(format!("invalid ephemeral P-256 share: {e}")))?;
    let eph_ep = EncodedPoint::from_bytes(&eph_bytes)
        .map_err(|e| AgeError::Malformed(format!("invalid ephemeral EC point: {e}")))?;
    let eph_pk = P256PublicKey::from_encoded_point(&eph_ep)
        .into_option()
        .ok_or_else(|| AgeError::Malformed("ephemeral point not on P-256".into()))?;
    let eph_compressed = eph_pk.to_encoded_point(true);
    let eph_uncompressed = eph_pk.to_encoded_point(false);

    let recipient_ep = EncodedPoint::from_bytes(&spec.recipient_public_key_sec1)
        .map_err(|e| AgeError::Malformed(format!("invalid stored PIV public key: {e}")))?;
    let recipient_pk = P256PublicKey::from_encoded_point(&recipient_ep)
        .into_option()
        .ok_or_else(|| AgeError::Malformed("stored PIV point not on P-256".into()))?;
    let recipient_compressed = recipient_pk.to_encoded_point(true);

    let shared_x = Zeroizing::new(transport.piv_calculate_secret(
        spec.slot,
        pin.to_vec(),
        eph_uncompressed.as_bytes().to_vec(),
    )?);

    let mut salt = Vec::with_capacity(
        eph_compressed.as_bytes().len() + recipient_compressed.as_bytes().len(),
    );
    salt.extend_from_slice(eph_compressed.as_bytes());
    salt.extend_from_slice(recipient_compressed.as_bytes());

    let info: &[u8] = if stanza.stanza_type == PIV_P256_TAG_V2_STANZA_TYPE {
        b"p256tagv2"
    } else {
        PIV_LABEL
    };

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_x.as_slice());
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand(info, wrap_key.as_mut())
        .map_err(|e| AgeError::Crypto(e.to_string()))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(wrap_key.as_ref()));
    let fk_bytes = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&WRAP_NONCE), stanza.body.as_slice())
            .map_err(|_| AgeError::Crypto("piv-p256 file key unwrap failed".into()))?,
    );
    if fk_bytes.len() != AGE_FILE_KEY_SIZE {
        return Err(AgeError::Malformed("unwrapped file key must be 16 bytes".into()));
    }
    let mut fk = [0u8; AGE_FILE_KEY_SIZE];
    fk.copy_from_slice(&fk_bytes);
    Ok(fk)
}

/// Derive a 32-byte symmetric wrapping key from a CTAP2 `hmac-secret` output and immediately zeroize it.
fn derive_fido2_wrap_key(hmac_secret: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), hmac_secret);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(FIDO2_LABEL, key.as_mut())
        .expect("HKDF expand fido2-hmac");
    key
}

/// Wrap an age file key into a `fido2-hmac` stanza using a pre-derived 32-byte `hmac-secret` output.
pub fn wrap_fido2_hmac_stanza(
    file_key: &[u8; AGE_FILE_KEY_SIZE],
    salt: &[u8; 32],
    hmac_secret: &[u8],
    credential_id: &[u8],
) -> Result<AgeStanza, AgeError> {
    let wrap_key = derive_fido2_wrap_key(hmac_secret, salt);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(wrap_key.as_ref()));
    let body = cipher
        .encrypt(Nonce::from_slice(&WRAP_NONCE), file_key.as_slice())
        .map_err(|e| AgeError::Crypto(e.to_string()))?;

    Ok(AgeStanza {
        stanza_type: FIDO2_HMAC_STANZA_TYPE.to_string(),
        args: vec![
            STANDARD_NO_PAD.encode(salt),
            STANDARD_NO_PAD.encode(credential_id),
        ],
        body,
    })
}

/// Unwrap a `fido2-hmac` stanza by invoking CTAP2 `hmac-secret` on the YubiKey and zeroizing
/// the derived key material immediately after unwrapping.
pub fn unwrap_fido2_hmac_stanza_with_hardware(
    stanza: &AgeStanza,
    spec: &Fido2IdentitySpec,
    pin: Option<&[u8]>,
    transport: &dyn HardwareTransport,
) -> Result<[u8; AGE_FILE_KEY_SIZE], AgeError> {
    if stanza.stanza_type != FIDO2_HMAC_STANZA_TYPE {
        return Err(AgeError::NoMatchingIdentity);
    }
    if stanza.args.len() < 2 {
        return Err(AgeError::Malformed("fido2-hmac stanza requires salt and credential args".into()));
    }

    let salt = STANDARD_NO_PAD
        .decode(&stanza.args[0])
        .map_err(|e| AgeError::Malformed(format!("invalid fido2 salt: {e}")))?;
    let cred_id = STANDARD_NO_PAD
        .decode(&stanza.args[1])
        .map_err(|e| AgeError::Malformed(format!("invalid fido2 credential id: {e}")))?;

    if !spec.credential_id.is_empty() && cred_id != spec.credential_id {
        return Err(AgeError::NoMatchingIdentity);
    }

    if pin.is_some() {
        enforce_pin_lockout_guard(transport, CardApplet::Fido2, spec.allow_last_pin_attempt)?;
    }

    // Derived symmetric secret is wrapped in Zeroizing so it is wiped from RAM immediately on drop!
    let hmac_out = Zeroizing::new(transport.fido2_hmac_secret(
        spec.rp_id.clone(),
        cred_id,
        salt.clone(),
        pin.map(|p| p.to_vec()),
    )?);

    let wrap_key = derive_fido2_wrap_key(&hmac_out, &salt);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(wrap_key.as_ref()));
    let fk_bytes = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&WRAP_NONCE), stanza.body.as_slice())
            .map_err(|_| AgeError::Crypto("fido2-hmac file key unwrap failed".into()))?,
    );
    if fk_bytes.len() != AGE_FILE_KEY_SIZE {
        return Err(AgeError::Malformed("unwrapped file key must be 16 bytes".into()));
    }
    let mut fk = [0u8; AGE_FILE_KEY_SIZE];
    fk.copy_from_slice(&fk_bytes);
    Ok(fk)
}

/// Encrypt bytes to a list of software recipients (`age1...`, `age1pq1...`, `ssh-ed25519`, `ssh-rsa`).
#[allow(deprecated)]
pub fn encrypt_to_age_recipients(
    plaintext: &[u8],
    recipient_lines: &[String],
) -> Result<Vec<u8>, AgeError> {
    let mut recipients: Vec<Box<dyn age::Recipient + Send>> = Vec::new();
    for raw in recipient_lines {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Ok(r) = trimmed.parse::<age::x25519::Recipient>() {
            recipients.push(Box::new(r));
        } else if let Ok(r) = trimmed.parse::<age::ssh::Recipient>() {
            recipients.push(Box::new(r));
        } else if let Ok(r) = trimmed.parse::<age::pq::Recipient>() {
            recipients.push(Box::new(r));
        } else {
            return Err(AgeError::Unsupported(format!(
                "unsupported recipient format: {}",
                &trimmed[..trimmed.len().min(32)]
            )));
        }
    }

    if recipients.is_empty() {
        return Err(AgeError::Malformed("no valid age recipients provided".into()));
    }

    let encryptor = age::Encryptor::with_recipients(
        recipients.iter().map(|r| r.as_ref() as &dyn age::Recipient),
    )
    .map_err(|e| AgeError::Crypto(e.to_string()))?;

    let mut out = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut out)
        .map_err(|e| AgeError::Crypto(e.to_string()))?;
    writer
        .write_all(plaintext)
        .map_err(|e| AgeError::Crypto(e.to_string()))?;
    writer
        .finish()
        .map_err(|e| AgeError::Crypto(e.to_string()))?;
    Ok(out)
}

/// Encrypt bytes using a `piv-p256` recipient directly in RAM (zero YubiKey tap!).
pub fn encrypt_to_piv_p256(
    plaintext: &[u8],
    recipient_pubkey_sec1: &[u8],
) -> Result<Vec<u8>, AgeError> {
    let mut file_key = Zeroizing::new([0u8; AGE_FILE_KEY_SIZE]);
    OsRng.fill_bytes(file_key.as_mut());

    let stanza = wrap_piv_p256_stanza(&file_key, recipient_pubkey_sec1)?;
    let header = encode_age_header(&[stanza], &file_key);
    let payload = encrypt_age_stream(&file_key, plaintext)?;
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decrypt bytes using software identities (`AGE-SECRET-KEY-1...`, `AGE-SECRET-KEY-PQ-1...`,
/// optional scrypt passphrase).
pub fn decrypt_with_software_identities(
    ciphertext: &[u8],
    identity_lines: &[String],
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, AgeError> {
    let decryptor = age::Decryptor::new(ciphertext)
        .map_err(|e| AgeError::Malformed(e.to_string()))?;

    if decryptor.is_scrypt() {
        let pw = passphrase
            .ok_or_else(|| AgeError::Unsupported("scrypt passphrase required".into()))?;
        let identity = age::scrypt::Identity::new(age::secrecy::SecretString::from(pw.to_string()));
        let mut reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(|e| AgeError::Crypto(e.to_string()))?;
        let mut out = Zeroizing::new(Vec::new());
        reader
            .read_to_end(&mut out)
            .map_err(|e| AgeError::Crypto(e.to_string()))?;
        return Ok(out);
    }

    let mut identities: Vec<Box<dyn age::Identity>> = Vec::new();
    for raw in identity_lines {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Ok(id) = trimmed.parse::<age::x25519::Identity>() {
            identities.push(Box::new(id));
        } else if let Ok(id) = trimmed.parse::<age::pq::Identity>() {
            identities.push(Box::new(id));
        }
    }

    if identities.is_empty() {
        return Err(AgeError::NoMatchingIdentity);
    }

    let mut reader = decryptor
        .decrypt(identities.iter().map(|i| i.as_ref() as &dyn age::Identity))
        .map_err(|e| AgeError::Crypto(e.to_string()))?;
    let mut out = Zeroizing::new(Vec::new());
    reader
        .read_to_end(&mut out)
        .map_err(|e| AgeError::Crypto(e.to_string()))?;
    Ok(out)
}

/// Decrypt an age ciphertext containing `piv-p256` / `p256tagv2` or `fido2-hmac` stanzas
/// via the Android YubiKey `HardwareTransport`.
pub fn decrypt_with_hardware(
    ciphertext: &[u8],
    piv_specs: &[PivIdentitySpec],
    piv_pin: Option<&[u8]>,
    fido2_specs: &[Fido2IdentitySpec],
    fido2_pin: Option<&[u8]>,
    transport: &dyn HardwareTransport,
) -> Result<Zeroizing<Vec<u8>>, AgeError> {
    let envelope = parse_age_envelope(ciphertext)?;
    let mut recovered_fk: Option<Zeroizing<[u8; AGE_FILE_KEY_SIZE]>> = None;

    for stanza in &envelope.stanzas {
        if (stanza.stanza_type == PIV_P256_STANZA_TYPE
            || stanza.stanza_type == PIV_P256_TAG_V2_STANZA_TYPE)
            && !piv_specs.is_empty()
        {
            let pin = piv_pin.ok_or(HardwareError::PinRequired {
                applet: CardApplet::Piv,
            })?;
            for spec in piv_specs {
                match unwrap_piv_p256_stanza_with_hardware(stanza, spec, pin, transport) {
                    Ok(fk) => {
                        recovered_fk = Some(Zeroizing::new(fk));
                        break;
                    }
                    Err(AgeError::NoMatchingIdentity) => continue,
                    Err(e) => return Err(e),
                }
            }
        } else if stanza.stanza_type == FIDO2_HMAC_STANZA_TYPE && !fido2_specs.is_empty() {
            for spec in fido2_specs {
                match unwrap_fido2_hmac_stanza_with_hardware(stanza, spec, fido2_pin, transport) {
                    Ok(fk) => {
                        recovered_fk = Some(Zeroizing::new(fk));
                        break;
                    }
                    Err(AgeError::NoMatchingIdentity) => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        if recovered_fk.is_some() {
            break;
        }
    }

    let fk = recovered_fk.ok_or(AgeError::NoMatchingIdentity)?;
    if !verify_header_mac(&envelope.header_for_mac, &envelope.mac, &fk) {
        return Err(AgeError::Crypto("age header MAC verification failed".into()));
    }
    decrypt_age_stream(&fk, &envelope.payload)
}

/// Generate a fresh hybrid post-quantum (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`) keypair.
pub fn generate_pq_keypair() -> (String, String) {
    use age::secrecy::ExposeSecret;
    let id = age::pq::Identity::generate();
    let pub_key = id.to_public().to_string();
    let secret_key = id.to_string().expose_secret().to_string();
    (pub_key, secret_key)
}

/// Generate a fresh classic X25519 (`age1...` / `AGE-SECRET-KEY-1...`) keypair.
#[allow(deprecated)]
pub fn generate_x25519_keypair() -> (String, String) {
    use age::secrecy::ExposeSecret;
    let id = age::x25519::Identity::generate();
    let pub_key = id.to_public().to_string();
    let secret_key = id.to_string().expose_secret().to_string();
    (pub_key, secret_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdh::diffie_hellman;
    use p256::SecretKey as P256SecretKey;

    struct TestYubiKey {
        piv_sk: P256SecretKey,
        piv_attempts: u8,
        fido_hmac_key: [u8; 32],
    }

    impl HardwareTransport for TestYubiKey {
        fn get_pin_attempts(&self, _applet: CardApplet) -> Result<u8, HardwareError> {
            Ok(self.piv_attempts)
        }

        fn piv_calculate_secret(
            &self,
            _slot: u8,
            pin: Vec<u8>,
            peer_public_key_sec1: Vec<u8>,
        ) -> Result<Vec<u8>, HardwareError> {
            if pin != b"123456" {
                return Err(HardwareError::WrongPin {
                    applet: CardApplet::Piv,
                    remaining: 2,
                });
            }
            let ep = EncodedPoint::from_bytes(&peer_public_key_sec1).unwrap();
            let peer_pk = P256PublicKey::from_encoded_point(&ep).unwrap();
            let shared = diffie_hellman(self.piv_sk.to_nonzero_scalar(), peer_pk.as_affine());
            Ok(shared.raw_secret_bytes().to_vec())
        }

        fn fido2_hmac_secret(
            &self,
            _rp_id: String,
            _cred: Vec<u8>,
            salt: Vec<u8>,
            _pin: Option<Vec<u8>>,
        ) -> Result<Vec<u8>, HardwareError> {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.fido_hmac_key).unwrap();
            mac.update(&salt);
            Ok(mac.finalize().into_bytes().to_vec())
        }

        fn openpgp_transceive(&self, _apdu: Vec<u8>) -> Result<Vec<u8>, HardwareError> {
            Ok(vec![0x90, 0x00])
        }
    }

    #[test]
    fn hybrid_pq_age1pq1_roundtrip() {
        let (pub_key, sec_key) = generate_pq_keypair();
        assert!(pub_key.starts_with("age1pq1"));
        assert!(sec_key.starts_with("AGE-SECRET-KEY-PQ-1"));

        let ct = encrypt_to_age_recipients(b"quantum-safe-secret", &[pub_key]).unwrap();
        let info = inspect_age_header(&ct).unwrap();
        assert!(info.needs_pq);

        let pt = decrypt_with_software_identities(&ct, &[sec_key], None).unwrap();
        assert_eq!(pt.as_slice(), b"quantum-safe-secret");
    }

    #[test]
    fn classic_x25519_age1_roundtrip() {
        let (pub_key, sec_key) = generate_x25519_keypair();
        assert!(pub_key.starts_with("age1"));
        let ct = encrypt_to_age_recipients(b"classic-secret", &[pub_key]).unwrap();
        let pt = decrypt_with_software_identities(&ct, &[sec_key], None).unwrap();
        assert_eq!(pt.as_slice(), b"classic-secret");
    }

    #[test]
    fn piv_p256_hardware_roundtrip_and_lockout_guard() {
        let sk = P256SecretKey::random(&mut OsRng);
        let pk_sec1 = sk.public_key().to_encoded_point(false).as_bytes().to_vec();
        let tag = piv_p256_tag(&pk_sec1).unwrap();

        let ct = encrypt_to_piv_p256(b"yubikey-piv-secret", &pk_sec1).unwrap();
        let info = inspect_age_header(&ct).unwrap();
        assert!(info.needs_piv);
        assert_eq!(info.piv_tags, vec![tag.clone()]);

        let spec = PivIdentitySpec {
            serial: 12345678,
            slot: 0x82,
            recipient_tag_b64: tag,
            recipient_public_key_sec1: pk_sec1,
            allow_last_pin_attempt: false,
        };

        let yk = TestYubiKey {
            piv_sk: sk.clone(),
            piv_attempts: 3,
            fido_hmac_key: [7u8; 32],
        };
        let pt = decrypt_with_hardware(&ct, &[spec.clone()], Some(b"123456"), &[], None, &yk).unwrap();
        assert_eq!(pt.as_slice(), b"yubikey-piv-secret");

        let locked = TestYubiKey {
            piv_sk: sk,
            piv_attempts: 1,
            fido_hmac_key: [7u8; 32],
        };
        let err = decrypt_with_hardware(&ct, &[spec], Some(b"123456"), &[], None, &locked).unwrap_err();
        assert!(matches!(
            err,
            AgeError::Hardware(HardwareError::PinLockoutImminent {
                applet: CardApplet::Piv,
                remaining: 1
            })
        ));
    }

    #[test]
    fn fido2_hmac_hardware_roundtrip() {
        let hmac_key = [42u8; 32];
        let salt = [9u8; 32];
        let cred_id = b"void-cred-01".to_vec();

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&hmac_key).unwrap();
        mac.update(&salt);
        let hmac_out = mac.finalize().into_bytes().to_vec();

        let mut fk = [0u8; AGE_FILE_KEY_SIZE];
        OsRng.fill_bytes(&mut fk);
        let stanza = wrap_fido2_hmac_stanza(&fk, &salt, &hmac_out, &cred_id).unwrap();
        let header = encode_age_header(&[stanza], &fk);
        let payload = encrypt_age_stream(&fk, b"fido2-protected-password").unwrap();
        let mut ct = header;
        ct.extend_from_slice(&payload);

        let info = inspect_age_header(&ct).unwrap();
        assert!(info.needs_fido2);

        let spec = Fido2IdentitySpec {
            rp_id: "age-plugin-fido2-hmac".into(),
            credential_id: cred_id,
            allow_last_pin_attempt: false,
        };
        let yk = TestYubiKey {
            piv_sk: P256SecretKey::random(&mut OsRng),
            piv_attempts: 3,
            fido_hmac_key: hmac_key,
        };
        let pt = decrypt_with_hardware(&ct, &[], None, &[spec], Some(b"123456"), &yk).unwrap();
        assert_eq!(pt.as_slice(), b"fido2-protected-password");
    }
}
