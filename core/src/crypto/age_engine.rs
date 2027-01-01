use crate::crypto::hardware::{enforce_pin_lockout_guard, CardApplet, HardwareError, HardwareTransport};
use aes_gcm::{
    aead::{Aead as AesAead, KeyInit as AesKeyInit, Payload as AesPayload},
    Aes256Gcm,
};
use age_core::{
    primitives::{bech32_decode, hpke_open},
    secrecy::ExposeSecret,
};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use hpke::{Deserializable as HpkeDeserializable, Serializable as HpkeSerializable};
use ml_kem::{
    kem::{Decapsulate, FromSeed, KeyExport},
    MlKem768,
};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey as P256PublicKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use sha3::{
    digest::{FixedOutput as Sha3FixedOutput, Update as Sha3Update},
    Sha3_256,
};
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::sync::{Arc, RwLock};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const AGE_HEADER_VERSION: &str = "age-encryption.org/v1";
pub const AGE_FILE_KEY_SIZE: usize = 16;
pub const AGE_STREAM_CHUNK_SIZE: usize = 65_536;
pub const AGE_STREAM_TAG_SIZE: usize = 16;
pub const AGE_STREAM_NONCE_SIZE: usize = 16;

const PIV_P256_STANZA_TYPE: &str = "piv-p256";
const P256TAG_STANZA_TYPE: &str = "p256tag";
const P256TAG_SALT: &str = "age-encryption.org/p256tag";
const P256TAGV2_STANZA_TYPE: &str = "p256tagv2";
const P256TAGV2_SALT: &str = "age-encryption.org/p256tagv2";
const MLKEM768P256TAG_STANZA_TYPE: &str = "mlkem768p256tag";
const MLKEM768P256TAG_SALT: &str = "age-encryption.org/mlkem768p256tag";
const MLKEM768P256TAGV2_STANZA_TYPE: &str = "mlkem768p256tagv2";
const MLKEM768P256TAGV2_SALT: &str = "age-encryption.org/mlkem768p256tagv2";
const FIDO2_HMAC_STANZA_TYPE: &str = "fido2-hmac";
const PIV_LABEL: &[u8] = b"piv-p256";
const FIDO2_LABEL: &[u8] = b"age-plugin-fido2-hmac";
const WRAP_NONCE: [u8; 12] = [0u8; 12];

const P256TAG_ENC_LEN: usize = 65;
const MLKEM768_CT_LEN: usize = 1088;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768P256TAG_ENC_LEN: usize = MLKEM768_CT_LEN + P256TAG_ENC_LEN; // 1153
const MLKEM768P256TAG_EK_LEN: usize = MLKEM768_EK_LEN + P256TAG_ENC_LEN; // 1249
const MLKEM768P256_HYBRID_LABEL: &[u8] = b"MLKEM768-P256";

const PIV_DATA_MAGIC: &[u8] = b"c2sp.org/piv-data";
const PIV_HYBRID_ENTRY: &[u8] = b"c2sp.org/piv-hybrid";
const PIV_IRIS_OBJECT_ID: u32 = 0x5fc121;
const PIV_DATA_OBJECT_PREFIX: u32 = 0x5fa100;

// Canonical DER SubjectPublicKeyInfo prefix for uncompressed secp256r1 (followed by 65-byte point).
const P256_SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
// OneAsymmetricKey v1 (INTEGER 0), id-alg-ml-kem-768 with absent parameters,
// privateKey OCTET STRING containing IMPLICIT [0] 64-byte seed choice (followed by 64-byte seed).
const MLKEM768_PRIVATE_KEY_PREFIX: &[u8] = &[
    0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x04, 0x02, 0x04, 0x42, 0x80, 0x40,
];

const TAGPQ_HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("age1tagpq");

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
    pub mlkem768_public_key: Option<Vec<u8>>,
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
            PIV_P256_STANZA_TYPE | P256TAG_STANZA_TYPE | P256TAGV2_STANZA_TYPE => {
                needs_piv = true;
                if let Some(tag) = s.args.first() {
                    piv_tags.push(tag.clone());
                }
            }
            MLKEM768P256TAG_STANZA_TYPE | MLKEM768P256TAGV2_STANZA_TYPE => {
                needs_piv = true;
                needs_pq = true;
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

/// Extracts the 1184-byte ML-KEM-768 encapsulation key from an `age1tagpq1...` recipient string.
pub fn extract_tagpq_mlkem_pubkey(recipient: &str) -> Option<Vec<u8>> {
    let trimmed = recipient.trim();
    bech32_decode(
        trimmed,
        |_| (),
        |hrp| (hrp.as_str() == TAGPQ_HRP.as_str()).then_some(()).ok_or(()),
        |_, bytes| {
            let decoded: Vec<u8> = bytes.collect();
            if decoded.len() == MLKEM768P256TAG_EK_LEN {
                Ok(decoded[..MLKEM768_EK_LEN].to_vec())
            } else {
                Err(())
            }
        },
    )
    .ok()
}

fn tagged_stanza_tag(ikm: &[u8], salt: &str) -> [u8; 4] {
    let (tag, _) = Hkdf::<Sha256>::extract(Some(salt.as_bytes()), ikm);
    tag[..4].try_into().expect("4-byte tag")
}

fn p256_compressed_and_uncompressed(sec1: &[u8]) -> Result<(Vec<u8>, Vec<u8>), AgeError> {
    let ep = EncodedPoint::from_bytes(sec1)
        .map_err(|e| AgeError::Malformed(format!("invalid stored PIV public key: {e}")))?;
    let pk = P256PublicKey::from_encoded_point(&ep)
        .into_option()
        .ok_or_else(|| AgeError::Malformed("stored PIV point not on P-256".into()))?;
    Ok((
        pk.to_encoded_point(true).as_bytes().to_vec(),
        pk.to_encoded_point(false).as_bytes().to_vec(),
    ))
}

struct PrecomputedDecapKey<K: hpke::Kem> {
    shared_secret: Arc<RwLock<Option<Zeroizing<[u8; 32]>>>>,
    _kem: PhantomData<K>,
}

impl<K: hpke::Kem> Clone for PrecomputedDecapKey<K> {
    fn clone(&self) -> Self {
        Self {
            shared_secret: Arc::clone(&self.shared_secret),
            _kem: PhantomData,
        }
    }
}

impl<K: hpke::Kem> PrecomputedDecapKey<K> {
    fn new(secret: [u8; 32]) -> Self {
        Self {
            shared_secret: Arc::new(RwLock::new(Some(Zeroizing::new(secret)))),
            _kem: PhantomData,
        }
    }

    fn take_secret(&self) -> Result<Zeroizing<[u8; 32]>, hpke::HpkeError> {
        self.shared_secret
            .write()
            .map_err(|_| hpke::HpkeError::DecapError)?
            .take()
            .ok_or(hpke::HpkeError::DecapError)
    }
}

impl<K: hpke::Kem> subtle::ConstantTimeEq for PrecomputedDecapKey<K> {
    fn ct_eq(&self, _other: &Self) -> subtle::Choice {
        subtle::Choice::from(0)
    }
}

impl<K: hpke::Kem> HpkeSerializable for PrecomputedDecapKey<K> {
    type OutputSize = <K::PrivateKey as HpkeSerializable>::OutputSize;
    fn write_exact(&self, _: &mut [u8]) {
        unreachable!("Never called")
    }
}

impl<K: hpke::Kem> HpkeDeserializable for PrecomputedDecapKey<K> {
    fn from_bytes(_: &[u8]) -> Result<Self, hpke::HpkeError> {
        unreachable!("Never called")
    }
}

struct HardwareDhP256Kem;

impl hpke::Kem for HardwareDhP256Kem {
    type PublicKey = <hpke::kem::DhP256HkdfSha256 as hpke::Kem>::PublicKey;
    type PrivateKey = PrecomputedDecapKey<hpke::kem::DhP256HkdfSha256>;
    type EncappedKey = <hpke::kem::DhP256HkdfSha256 as hpke::Kem>::EncappedKey;
    type NSecret = <hpke::kem::DhP256HkdfSha256 as hpke::Kem>::NSecret;
    const KEM_ID: u16 = <hpke::kem::DhP256HkdfSha256 as hpke::Kem>::KEM_ID;

    fn sk_to_pk(_: &Self::PrivateKey) -> Self::PublicKey {
        unreachable!("Never called")
    }

    fn derive_keypair(_: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        unreachable!("Never called")
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        _encapped_key: &Self::EncappedKey,
    ) -> Result<hpke::kem::SharedSecret<Self>, hpke::HpkeError> {
        assert!(pk_sender_id.is_none());
        let ss = sk_recip.take_secret()?;
        Ok(hpke::kem::SharedSecret((*ss).into()))
    }

    fn encap_with_rng(
        _: &Self::PublicKey,
        _: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        _: &mut impl hpke::rand_core::CryptoRng,
    ) -> Result<(hpke::kem::SharedSecret<Self>, Self::EncappedKey), hpke::HpkeError> {
        unreachable!("Never called")
    }
}

struct HardwareMlKem768P256Kem;

impl hpke::Kem for HardwareMlKem768P256Kem {
    type PublicKey = <hpke::kem::MlKem768P256 as hpke::Kem>::PublicKey;
    type PrivateKey = PrecomputedDecapKey<hpke::kem::MlKem768P256>;
    type EncappedKey = <hpke::kem::MlKem768P256 as hpke::Kem>::EncappedKey;
    type NSecret = <hpke::kem::MlKem768P256 as hpke::Kem>::NSecret;
    const KEM_ID: u16 = <hpke::kem::MlKem768P256 as hpke::Kem>::KEM_ID;

    fn sk_to_pk(_: &Self::PrivateKey) -> Self::PublicKey {
        unreachable!("Never called")
    }

    fn derive_keypair(_: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        unreachable!("Never called")
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        _encapped_key: &Self::EncappedKey,
    ) -> Result<hpke::kem::SharedSecret<Self>, hpke::HpkeError> {
        assert!(pk_sender_id.is_none());
        let ss = sk_recip.take_secret()?;
        Ok(hpke::kem::SharedSecret((*ss).into()))
    }

    fn encap_with_rng(
        _: &Self::PublicKey,
        _: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        _: &mut impl hpke::rand_core::CryptoRng,
    ) -> Result<(hpke::kem::SharedSecret<Self>, Self::EncappedKey), hpke::HpkeError> {
        unreachable!("Never called")
    }
}

fn split_bytes(bytes: &[u8], len: usize) -> Result<(&[u8], &[u8]), AgeError> {
    if bytes.len() < len {
        return Err(AgeError::Malformed("unexpected end of PIV data object".into()));
    }
    Ok(bytes.split_at(len))
}

fn parse_ber_tlv_value(bytes: &[u8]) -> Result<(&[u8], &[u8]), AgeError> {
    let (first, rest) = split_bytes(bytes, 1)?;
    let (len, rest) = match first[0] {
        n @ 0..=127 => (n as usize, rest),
        0x81 => {
            let (b, r) = split_bytes(rest, 1)?;
            (b[0] as usize, r)
        }
        0x82 => {
            let (b, r) = split_bytes(rest, 2)?;
            (u16::from_be_bytes([b[0], b[1]]) as usize, r)
        }
        _ => return Err(AgeError::Malformed("unsupported BER TLV length encoding".into())),
    };
    split_bytes(rest, len)
}

fn parse_iris_sealing_key(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, AgeError> {
    let (tag, rest) = split_bytes(bytes, 1)?;
    if tag != [0xe1] {
        return Err(AgeError::Malformed("Iris object missing 0xE1 wrapper tag".into()));
    }
    let (fields, trailing) = parse_ber_tlv_value(rest)?;
    if !trailing.is_empty() {
        return Err(AgeError::Malformed("Iris object contains trailing bytes".into()));
    }
    let mut key: Option<Zeroizing<[u8; 32]>> = None;
    let mut remaining = fields;
    while !remaining.is_empty() {
        let (field_tag, mut after_tag) = split_bytes(remaining, 1)?;
        if field_tag[0] & 0x1f == 0x1f {
            loop {
                let (next, r) = split_bytes(after_tag, 1)?;
                after_tag = r;
                if next[0] & 0x80 == 0 {
                    break;
                }
            }
        }
        let (value, r) = parse_ber_tlv_value(after_tag)?;
        if field_tag == [0xc1] {
            if key.is_some() {
                return Err(AgeError::Malformed("duplicate 0xC1 sealing key in Iris object".into()));
            }
            let arr: [u8; 32] = value
                .try_into()
                .map_err(|_| AgeError::Malformed("Iris 0xC1 sealing key must be 32 bytes".into()))?;
            key = Some(Zeroizing::new(arr));
        }
        remaining = r;
    }
    key.ok_or_else(|| AgeError::Crypto("PIV Iris sealing key (0x5fc121) missing 0xC1 entry".into()))
}

fn read_piv_hybrid_mlkem_seed(
    slot: u8,
    recipient_uncompressed_sec1: &[u8],
    transport: &dyn HardwareTransport,
) -> Result<Zeroizing<[u8; 64]>, AgeError> {
    let slot_obj_id = PIV_DATA_OBJECT_PREFIX | (slot as u32);
    let slot_bytes = transport
        .piv_get_object(slot_obj_id)?
        .ok_or_else(|| AgeError::Crypto(format!("PIV hybrid data object 0x{slot_obj_id:06x} not found on YubiKey")))?;

    if !slot_bytes.starts_with(PIV_DATA_MAGIC) {
        return Err(AgeError::Crypto("PIV slot data object is missing c2sp.org/piv-data header".into()));
    }
    let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + recipient_uncompressed_sec1.len());
    spki.extend_from_slice(P256_SPKI_PREFIX);
    spki.extend_from_slice(recipient_uncompressed_sec1);
    let binding: [u8; 32] = Sha256::digest(&spki).into();

    let (stored_binding, mut rest) = split_bytes(&slot_bytes[PIV_DATA_MAGIC.len()..], 32)?;
    if stored_binding != binding {
        return Err(AgeError::Crypto("PIV hybrid data object does not match this slot's P-256 key".into()));
    }

    let mut found: Option<(u8, Zeroizing<Vec<u8>>)> = None;
    while !rest.is_empty() {
        let (name_len_b, r) = split_bytes(rest, 1)?;
        let (name, r) = split_bytes(r, name_len_b[0] as usize)?;
        if name.is_empty() || !name.iter().all(|b| (0x21..=0x7e).contains(b)) {
            return Err(AgeError::Malformed("invalid piv-data entry name".into()));
        }
        let (hdr, r) = split_bytes(r, 3)?;
        let kind = hdr[0];
        let val_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        let (val, r) = split_bytes(r, val_len)?;
        if name == PIV_HYBRID_ENTRY {
            found = Some((kind, Zeroizing::new(val.to_vec())));
        }
        rest = r;
    }

    let (kind, value) = found.ok_or_else(|| {
        AgeError::Crypto("PIV slot data object is missing c2sp.org/piv-hybrid entry".into())
    })?;

    let private_der: Zeroizing<Vec<u8>> = match kind {
        0 => value,
        1 => {
            let iris_bytes = transport
                .piv_get_object(PIV_IRIS_OBJECT_ID)?
                .ok_or_else(|| AgeError::Crypto("PIV Iris sealing object (0x5fc121) not found on YubiKey".into()))?;
            let sealing_key = parse_iris_sealing_key(&iris_bytes)?;
            let (nonce_bytes, ct) = split_bytes(&value, 12)?;
            let mut aad = Vec::with_capacity(3 + 32 + PIV_HYBRID_ENTRY.len());
            aad.extend_from_slice(&slot_obj_id.to_be_bytes()[1..4]);
            aad.extend_from_slice(&binding);
            aad.extend_from_slice(PIV_HYBRID_ENTRY);
            let cipher = Aes256Gcm::new((&*sealing_key).into());
            let nonce_arr: &[u8; 12] = nonce_bytes
                .try_into()
                .map_err(|_| AgeError::Malformed("invalid AES-GCM nonce length".into()))?;
            let pt = cipher
                .decrypt(
                    nonce_arr.into(),
                    AesPayload { msg: ct, aad: &aad },
                )
                .map_err(|_| AgeError::Crypto("failed to unseal ML-KEM-768 hybrid key from PIV data object".into()))?;
            Zeroizing::new(pt)
        }
        _ => return Err(AgeError::Unsupported("unsupported c2sp.org/piv-hybrid entry encoding".into())),
    };

    let seed_slice = private_der
        .strip_prefix(MLKEM768_PRIVATE_KEY_PREFIX)
        .ok_or_else(|| AgeError::Crypto("unexpected ML-KEM-768 OneAsymmetricKey prefix in piv-hybrid".into()))?;
    let seed: [u8; 64] = seed_slice
        .try_into()
        .map_err(|_| AgeError::Crypto("ML-KEM-768 private seed must be 64 bytes".into()))?;
    Ok(Zeroizing::new(seed))
}

/// Unwrap a legacy `piv-p256` stanza by delegating P-256 ECDH to the YubiKey PIV applet.
pub fn unwrap_piv_p256_stanza_with_hardware(
    stanza: &AgeStanza,
    spec: &PivIdentitySpec,
    pin: &[u8],
    transport: &dyn HardwareTransport,
) -> Result<[u8; AGE_FILE_KEY_SIZE], AgeError> {
    if stanza.stanza_type != PIV_P256_STANZA_TYPE {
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

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_x.as_slice());
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand(PIV_LABEL, wrap_key.as_mut())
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

/// Unwrap a `p256tag` (v1) or `p256tagv2` (v2) stanza using RFC 9180 HPKE backed by YubiKey PIV ECDH.
pub fn unwrap_p256tag_stanza_with_hardware(
    stanza: &AgeStanza,
    spec: &PivIdentitySpec,
    pin: &[u8],
    transport: &dyn HardwareTransport,
) -> Result<[u8; AGE_FILE_KEY_SIZE], AgeError> {
    let (is_v2, salt) = match stanza.stanza_type.as_str() {
        P256TAG_STANZA_TYPE => (false, P256TAG_SALT),
        P256TAGV2_STANZA_TYPE => (true, P256TAGV2_SALT),
        _ => return Err(AgeError::NoMatchingIdentity),
    };
    if stanza.args.len() != 2 || stanza.body.len() != 32 {
        return Err(AgeError::Malformed("invalid p256tag stanza structure".into()));
    }
    let tag_bytes = STANDARD_NO_PAD
        .decode(&stanza.args[0])
        .map_err(|e| AgeError::Malformed(format!("invalid p256tag tag base64: {e}")))?;
    if tag_bytes.len() != 4 {
        return Err(AgeError::Malformed("p256tag tag must be 4 bytes".into()));
    }
    let enc = STANDARD_NO_PAD
        .decode(&stanza.args[1])
        .map_err(|e| AgeError::Malformed(format!("invalid p256tag enc base64: {e}")))?;
    if enc.len() != P256TAG_ENC_LEN {
        return Err(AgeError::Malformed("p256tag enc must be 65 bytes".into()));
    }

    let (recip_compressed, recip_uncompressed) =
        p256_compressed_and_uncompressed(&spec.recipient_public_key_sec1)?;
    let recip_digest = Sha256::digest(&recip_compressed);
    let mut ikm = Vec::with_capacity(enc.len() + if is_v2 { 32 } else { 4 });
    ikm.extend_from_slice(&enc);
    if is_v2 {
        ikm.extend_from_slice(&recip_digest);
    } else {
        ikm.extend_from_slice(&recip_digest[..4]);
    }
    let expected_tag = tagged_stanza_tag(&ikm, salt);
    if tag_bytes.as_slice() != expected_tag {
        return Err(AgeError::NoMatchingIdentity);
    }

    enforce_pin_lockout_guard(transport, CardApplet::Piv, spec.allow_last_pin_attempt)?;

    let dh = Zeroizing::new(transport.piv_calculate_secret(
        spec.slot,
        pin.to_vec(),
        enc.clone(),
    )?);

    let suite_id = b"KEM\x00\x10";
    let mut kem_context = Vec::with_capacity(enc.len() + recip_uncompressed.len());
    kem_context.extend_from_slice(&enc);
    kem_context.extend_from_slice(&recip_uncompressed);

    let mut ss = Zeroizing::new([0u8; 32]);
    <hpke::kdf::HkdfSha256 as hpke::kdf::Kdf>::extract_and_expand(
        dh.as_slice(),
        suite_id,
        &kem_context,
        ss.as_mut(),
    )
    .map_err(|_| AgeError::Crypto("HPKE DHKEM(P-256) key derivation failed".into()))?;

    let encapped = <hpke::kem::DhP256HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(&enc)
        .map_err(|_| AgeError::Malformed("invalid HPKE P-256 encapsulated key".into()))?;
    let sk = PrecomputedDecapKey::<hpke::kem::DhP256HkdfSha256>::new(*ss);
    let pt = hpke_open::<HardwareDhP256Kem>(&encapped, &sk, salt.as_bytes(), &stanza.body)
        .map_err(|_| AgeError::Crypto("p256tag file key unwrap failed".into()))?;
    let pt_bytes = pt.expose_secret();
    if pt_bytes.len() != AGE_FILE_KEY_SIZE {
        return Err(AgeError::Malformed("unwrapped file key must be 16 bytes".into()));
    }
    let mut fk = [0u8; AGE_FILE_KEY_SIZE];
    fk.copy_from_slice(pt_bytes);
    Ok(fk)
}

/// Unwrap an `mlkem768p256tag` (v1) or `mlkem768p256tagv2` (v2) hybrid PQ stanza using YubiKey PIV
/// ECDH plus the C2SP `piv-data`/`piv-hybrid` ML-KEM-768 private seed.
pub fn unwrap_mlkem768p256tag_stanza_with_hardware(
    stanza: &AgeStanza,
    spec: &PivIdentitySpec,
    pin: &[u8],
    transport: &dyn HardwareTransport,
) -> Result<[u8; AGE_FILE_KEY_SIZE], AgeError> {
    let (is_v2, salt) = match stanza.stanza_type.as_str() {
        MLKEM768P256TAG_STANZA_TYPE => (false, MLKEM768P256TAG_SALT),
        MLKEM768P256TAGV2_STANZA_TYPE => (true, MLKEM768P256TAGV2_SALT),
        _ => return Err(AgeError::NoMatchingIdentity),
    };
    if stanza.args.len() != 2 || stanza.body.len() != 32 {
        return Err(AgeError::Malformed("invalid mlkem768p256tag stanza structure".into()));
    }
    let tag_bytes = STANDARD_NO_PAD
        .decode(&stanza.args[0])
        .map_err(|e| AgeError::Malformed(format!("invalid mlkem768p256tag tag base64: {e}")))?;
    if tag_bytes.len() != 4 {
        return Err(AgeError::Malformed("mlkem768p256tag tag must be 4 bytes".into()));
    }
    let enc = STANDARD_NO_PAD
        .decode(&stanza.args[1])
        .map_err(|e| AgeError::Malformed(format!("invalid mlkem768p256tag enc base64: {e}")))?;
    if enc.len() != MLKEM768P256TAG_ENC_LEN {
        return Err(AgeError::Malformed("mlkem768p256tag enc must be 1153 bytes".into()));
    }
    let (ct_pq, ct_t) = enc.split_at(MLKEM768_CT_LEN);

    let (_recip_compressed, ek_t) =
        p256_compressed_and_uncompressed(&spec.recipient_public_key_sec1)?;

    let mut ikm = Vec::with_capacity(enc.len() + if is_v2 { 32 } else { 4 });
    ikm.extend_from_slice(&enc);
    if is_v2 {
        let ek_pq = match spec.mlkem768_public_key.as_deref() {
            Some(bytes) if bytes.len() == MLKEM768_EK_LEN => bytes,
            _ => return Err(AgeError::NoMatchingIdentity),
        };
        let mut ek_hybrid = Vec::with_capacity(MLKEM768P256TAG_EK_LEN);
        ek_hybrid.extend_from_slice(ek_pq);
        ek_hybrid.extend_from_slice(&ek_t);
        ikm.extend_from_slice(&Sha256::digest(&ek_hybrid));
    } else {
        ikm.extend_from_slice(&Sha256::digest(&ek_t)[..4]);
    }
    let expected_tag = tagged_stanza_tag(&ikm, salt);
    if tag_bytes.as_slice() != expected_tag {
        return Err(AgeError::NoMatchingIdentity);
    }

    enforce_pin_lockout_guard(transport, CardApplet::Piv, spec.allow_last_pin_attempt)?;

    // Step A: Run PIV ECDH FIRST so PIN verification (including PIN-always) satisfies
    // reading the PIN-protected Iris sealing key (0x5fc121) afterward.
    let ss_t = Zeroizing::new(transport.piv_calculate_secret(
        spec.slot,
        pin.to_vec(),
        ct_t.to_vec(),
    )?);

    // Step B: Read & unseal the ML-KEM-768 private seed from C2SP piv-data (0x5fa100 | slot).
    let seed = read_piv_hybrid_mlkem_seed(spec.slot, &ek_t, transport)?;
    let (dk_pq, ek_pq_derived) = MlKem768::from_seed((&*seed).into());
    if let Some(expected_ek) = spec.mlkem768_public_key.as_deref() {
        if ek_pq_derived.to_bytes().as_slice() != expected_ek {
            return Err(AgeError::Crypto("ML-KEM-768 seed on YubiKey does not match certificate public key".into()));
        }
    }
    let ct_pq_arr: &[u8; MLKEM768_CT_LEN] = ct_pq
        .try_into()
        .map_err(|_| AgeError::Malformed("invalid ML-KEM-768 ciphertext length".into()))?;
    let ss_pq = Zeroizing::new(dk_pq.decapsulate(ct_pq_arr.into()));

    // Step C: Combine hybrid shared secret and HPKE-open the file key.
    let mut hasher = Sha3_256::default();
    Sha3Update::update(&mut hasher, ss_pq.as_slice());
    Sha3Update::update(&mut hasher, ss_t.as_slice());
    Sha3Update::update(&mut hasher, ct_t);
    Sha3Update::update(&mut hasher, &ek_t);
    Sha3Update::update(&mut hasher, MLKEM768P256_HYBRID_LABEL);
    let ss: [u8; 32] = Sha3FixedOutput::finalize_fixed(hasher).into();

    let encapped = <hpke::kem::MlKem768P256 as hpke::Kem>::EncappedKey::from_bytes(&enc)
        .map_err(|_| AgeError::Malformed("invalid HPKE MLKEM768-P256 encapsulated key".into()))?;
    let sk = PrecomputedDecapKey::<hpke::kem::MlKem768P256>::new(ss);
    let pt = hpke_open::<HardwareMlKem768P256Kem>(&encapped, &sk, salt.as_bytes(), &stanza.body)
        .map_err(|_| AgeError::Crypto("mlkem768p256tag file key unwrap failed".into()))?;
    let pt_bytes = pt.expose_secret();
    if pt_bytes.len() != AGE_FILE_KEY_SIZE {
        return Err(AgeError::Malformed("unwrapped file key must be 16 bytes".into()));
    }
    let mut fk = [0u8; AGE_FILE_KEY_SIZE];
    fk.copy_from_slice(pt_bytes);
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
        } else if let Ok(r) = trimmed.parse::<age::tagpq::Recipient>() {
            recipients.push(Box::new(r));
        } else if let Ok(r) = trimmed.parse::<age::tag::Recipient>() {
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

/// Decrypt an age ciphertext containing `piv-p256`, `p256tag`/`p256tagv2`,
/// `mlkem768p256tag`/`mlkem768p256tagv2`, or `fido2-hmac` stanzas via the Android YubiKey
/// `HardwareTransport`.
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
        let is_piv_p256 = stanza.stanza_type == PIV_P256_STANZA_TYPE;
        let is_p256tag = matches!(
            stanza.stanza_type.as_str(),
            P256TAG_STANZA_TYPE | P256TAGV2_STANZA_TYPE
        );
        let is_mlkem_p256tag = matches!(
            stanza.stanza_type.as_str(),
            MLKEM768P256TAG_STANZA_TYPE | MLKEM768P256TAGV2_STANZA_TYPE
        );
        if (is_piv_p256 || is_p256tag || is_mlkem_p256tag) && !piv_specs.is_empty() {
            let pin = piv_pin.ok_or(HardwareError::PinRequired {
                applet: CardApplet::Piv,
            })?;
            for spec in piv_specs {
                let res = if is_piv_p256 {
                    unwrap_piv_p256_stanza_with_hardware(stanza, spec, pin, transport)
                } else if is_p256tag {
                    unwrap_p256tag_stanza_with_hardware(stanza, spec, pin, transport)
                } else {
                    unwrap_mlkem768p256tag_stanza_with_hardware(stanza, spec, pin, transport)
                };
                match res {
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

    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct TestYubiKey {
        piv_sk: P256SecretKey,
        piv_attempts: u8,
        fido_hmac_key: [u8; 32],
        objects: HashMap<u32, Vec<u8>>,
        require_ecdh_before_iris: bool,
        ecdh_done: AtomicBool,
    }

    impl TestYubiKey {
        fn new(piv_sk: P256SecretKey, piv_attempts: u8, fido_hmac_key: [u8; 32]) -> Self {
            Self {
                piv_sk,
                piv_attempts,
                fido_hmac_key,
                objects: HashMap::new(),
                require_ecdh_before_iris: false,
                ecdh_done: AtomicBool::new(false),
            }
        }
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
            self.ecdh_done.store(true, Ordering::SeqCst);
            Ok(shared.raw_secret_bytes().to_vec())
        }

        fn piv_get_object(&self, object_id: u32) -> Result<Option<Vec<u8>>, HardwareError> {
            if object_id == PIV_IRIS_OBJECT_ID
                && self.require_ecdh_before_iris
                && !self.ecdh_done.load(Ordering::SeqCst)
            {
                return Err(HardwareError::Transport {
                    detail: "Iris object read before PIV ECDH".into(),
                });
            }
            Ok(self.objects.get(&object_id).cloned())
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
            mlkem768_public_key: None,
            allow_last_pin_attempt: false,
        };

        let yk = TestYubiKey::new(sk.clone(), 3, [7u8; 32]);
        let pt = decrypt_with_hardware(&ct, &[spec.clone()], Some(b"123456"), &[], None, &yk).unwrap();
        assert_eq!(pt.as_slice(), b"yubikey-piv-secret");

        let locked = TestYubiKey::new(sk, 1, [7u8; 32]);
        let err = decrypt_with_hardware(&ct, &[spec], Some(b"123456"), &[], None, &locked).unwrap_err();
        assert!(matches!(
            err,
            AgeError::Hardware(HardwareError::PinLockoutImminent {
                applet: CardApplet::Piv,
                remaining: 1
            })
        ));
    }

    fn build_piv_data_object(slot: u8, ek_t: &[u8], seed: &[u8; 64], sealing_key: Option<&[u8; 32]>) -> Vec<u8> {
        let obj_id = PIV_DATA_OBJECT_PREFIX | (slot as u32);
        let mut spki = Vec::from(P256_SPKI_PREFIX);
        spki.extend_from_slice(ek_t);
        let binding: [u8; 32] = Sha256::digest(&spki).into();

        let mut priv_der = Vec::from(MLKEM768_PRIVATE_KEY_PREFIX);
        priv_der.extend_from_slice(seed);

        let (kind, value) = if let Some(key) = sealing_key {
            let nonce = [0x42u8; 12];
            let mut aad = Vec::new();
            aad.extend_from_slice(&obj_id.to_be_bytes()[1..4]);
            aad.extend_from_slice(&binding);
            aad.extend_from_slice(PIV_HYBRID_ENTRY);
            let ct = Aes256Gcm::new(key.into())
                .encrypt(
                    (&nonce).into(),
                    AesPayload {
                        msg: &priv_der,
                        aad: &aad,
                    },
                )
                .unwrap();
            let mut val = Vec::from(nonce);
            val.extend_from_slice(&ct);
            (1u8, val)
        } else {
            (0u8, priv_der)
        };

        let mut out = Vec::from(PIV_DATA_MAGIC);
        out.extend_from_slice(&binding);
        out.push(PIV_HYBRID_ENTRY.len() as u8);
        out.extend_from_slice(PIV_HYBRID_ENTRY);
        out.push(kind);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(&value);
        out
    }

    fn build_iris_object(sealing_key: &[u8; 32]) -> Vec<u8> {
        // Include an unrelated high-tag-number field before 0xC1 to verify BER skipping.
        let mut fields = vec![0xdf, 0x20, 0x02, 0xde, 0xad, 0xc1, 32];
        fields.extend_from_slice(sealing_key);
        let mut out = vec![0xe1, fields.len() as u8];
        out.extend_from_slice(&fields);
        out
    }

    #[test]
    fn p256tag_v2_and_v1_hardware_roundtrip() {
        let sk = P256SecretKey::random(&mut OsRng);
        let pk_compressed = sk.public_key().to_encoded_point(true).as_bytes().to_vec();
        let pk_uncompressed = sk.public_key().to_encoded_point(false).as_bytes().to_vec();
        let tag = piv_p256_tag(&pk_uncompressed).unwrap();
        let recipient = age_core::primitives::bech32_encode(
            bech32::Hrp::parse_unchecked("age1tag"),
            &pk_compressed,
        );

        let ct_v2 = encrypt_to_age_recipients(b"p256tag-v2-secret", &[recipient]).unwrap();
        let info = inspect_age_header(&ct_v2).unwrap();
        assert!(info.needs_piv);
        assert!(info.stanza_types.contains(&"p256tagv2".to_string()));

        let spec = PivIdentitySpec {
            serial: 12345678,
            slot: 0x82,
            recipient_tag_b64: tag,
            recipient_public_key_sec1: pk_uncompressed.clone(),
            mlkem768_public_key: None,
            allow_last_pin_attempt: false,
        };
        let yk = TestYubiKey::new(sk.clone(), 3, [0u8; 32]);
        let pt_v2 = decrypt_with_hardware(&ct_v2, &[spec.clone()], Some(b"123456"), &[], None, &yk).unwrap();
        assert_eq!(pt_v2.as_slice(), b"p256tag-v2-secret");

        // Build a v1 p256tag stanza manually with HPKE SealBase and truncated 4-byte SHA256(compressed).
        let mut fk = [0u8; AGE_FILE_KEY_SIZE];
        OsRng.fill_bytes(&mut fk);
        let pk_hpke = <hpke::kem::DhP256HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&pk_uncompressed).unwrap();
        let (enc, body) = age_core::primitives::hpke_seal::<hpke::kem::DhP256HkdfSha256, _>(
            &pk_hpke,
            P256TAG_SALT.as_bytes(),
            &fk,
            &mut rand::rand_core::UnwrapErr(rand::rngs::SysRng),
        );
        let enc_bytes = enc.to_bytes();
        let mut ikm = enc_bytes.to_vec();
        ikm.extend_from_slice(&Sha256::digest(&pk_compressed)[..4]);
        let stanza_tag = tagged_stanza_tag(&ikm, P256TAG_SALT);
        let stanza = AgeStanza {
            stanza_type: P256TAG_STANZA_TYPE.to_string(),
            args: vec![STANDARD_NO_PAD.encode(stanza_tag), STANDARD_NO_PAD.encode(&enc_bytes)],
            body,
        };
        let mut ct_v1 = encode_age_header(&[stanza], &fk);
        ct_v1.extend_from_slice(&encrypt_age_stream(&fk, b"p256tag-v1-secret").unwrap());
        let pt_v1 = decrypt_with_hardware(&ct_v1, &[spec], Some(b"123456"), &[], None, &yk).unwrap();
        assert_eq!(pt_v1.as_slice(), b"p256tag-v1-secret");
    }

    #[test]
    fn mlkem768p256tag_v2_and_v1_hardware_roundtrip_sealed_and_unsealed() {
        let sk = P256SecretKey::random(&mut OsRng);
        let ek_t = sk.public_key().to_encoded_point(false).as_bytes().to_vec();
        let mut pq_seed = [0x17u8; 64];
        OsRng.fill_bytes(&mut pq_seed);
        let (_, ek_pq) = MlKem768::from_seed((&pq_seed).into());
        let ek_pq_bytes = ek_pq.to_bytes().to_vec();

        let mut hybrid_ek = ek_pq_bytes.clone();
        hybrid_ek.extend_from_slice(&ek_t);
        let recipient = age_core::primitives::bech32_encode(TAGPQ_HRP, &hybrid_ek);
        assert_eq!(
            extract_tagpq_mlkem_pubkey(&recipient).as_deref(),
            Some(ek_pq_bytes.as_slice())
        );

        let ct_v2 = encrypt_to_age_recipients(b"pq-yubikey-v2-secret", &[recipient]).unwrap();
        let info = inspect_age_header(&ct_v2).unwrap();
        assert!(info.needs_piv);
        assert!(info.needs_pq);
        assert!(info.stanza_types.contains(&"mlkem768p256tagv2".to_string()));

        let spec = PivIdentitySpec {
            serial: 12345678,
            slot: 0x82,
            recipient_tag_b64: piv_p256_tag(&ek_t).unwrap(),
            recipient_public_key_sec1: ek_t.clone(),
            mlkem768_public_key: Some(ek_pq_bytes.clone()),
            allow_last_pin_attempt: false,
        };

        // 1. Sealed (kind = 1) with Iris sealing key 0x5fc121, enforcing ECDH-before-Iris order.
        let sealing_key = [0x99u8; 32];
        let mut yk_sealed = TestYubiKey::new(sk.clone(), 3, [0u8; 32]);
        yk_sealed.require_ecdh_before_iris = true;
        yk_sealed.objects.insert(
            PIV_DATA_OBJECT_PREFIX | 0x82,
            build_piv_data_object(0x82, &ek_t, &pq_seed, Some(&sealing_key)),
        );
        yk_sealed.objects.insert(PIV_IRIS_OBJECT_ID, build_iris_object(&sealing_key));
        let pt_sealed =
            decrypt_with_hardware(&ct_v2, &[spec.clone()], Some(b"123456"), &[], None, &yk_sealed)
                .unwrap();
        assert_eq!(pt_sealed.as_slice(), b"pq-yubikey-v2-secret");

        // 2. Unsealed (kind = 0) with v1 mlkem768p256tag stanza.
        let mut fk = [0u8; AGE_FILE_KEY_SIZE];
        OsRng.fill_bytes(&mut fk);
        let pk_hpke =
            <hpke::kem::MlKem768P256 as hpke::Kem>::PublicKey::from_bytes(&hybrid_ek).unwrap();
        let (enc, body) = age_core::primitives::hpke_seal::<hpke::kem::MlKem768P256, _>(
            &pk_hpke,
            MLKEM768P256TAG_SALT.as_bytes(),
            &fk,
            &mut rand::rand_core::UnwrapErr(rand::rngs::SysRng),
        );
        let enc_bytes = enc.to_bytes();
        let mut ikm = enc_bytes.to_vec();
        ikm.extend_from_slice(&Sha256::digest(&ek_t)[..4]);
        let stanza_tag = tagged_stanza_tag(&ikm, MLKEM768P256TAG_SALT);
        let stanza = AgeStanza {
            stanza_type: MLKEM768P256TAG_STANZA_TYPE.to_string(),
            args: vec![STANDARD_NO_PAD.encode(stanza_tag), STANDARD_NO_PAD.encode(&enc_bytes)],
            body,
        };
        let mut ct_v1 = encode_age_header(&[stanza], &fk);
        ct_v1.extend_from_slice(&encrypt_age_stream(&fk, b"pq-yubikey-v1-secret").unwrap());

        let mut yk_unsealed = TestYubiKey::new(sk, 3, [0u8; 32]);
        yk_unsealed.objects.insert(
            PIV_DATA_OBJECT_PREFIX | 0x82,
            build_piv_data_object(0x82, &ek_t, &pq_seed, None),
        );
        let pt_v1 =
            decrypt_with_hardware(&ct_v1, &[spec], Some(b"123456"), &[], None, &yk_unsealed)
                .unwrap();
        assert_eq!(pt_v1.as_slice(), b"pq-yubikey-v1-secret");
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
        let yk = TestYubiKey::new(P256SecretKey::random(&mut OsRng), 3, hmac_key);
        let pt = decrypt_with_hardware(&ct, &[], None, &[spec], Some(b"123456"), &yk).unwrap();
        assert_eq!(pt.as_slice(), b"fido2-protected-password");
    }
}
