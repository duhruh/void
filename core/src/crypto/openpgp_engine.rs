use crate::crypto::hardware::{enforce_pin_lockout_guard, CardApplet, HardwareError, HardwareTransport};
use pgp::composed::{
    ArmorOptions, Deserializable, Esk, Message, MessageBuilder, PlainSessionKey, PublicOrSecret,
    RawSessionKey, SignedPublicKey,
};
use pgp::crypto::checksum;
use pgp::crypto::ecdh;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::ser::Serialize;
use pgp::types::{
    CompressionAlgorithm, EcdhPublicParamsCurve, KeyDetails, PkeskBytes, PublicParams,
};
use std::io::Cursor;
use thiserror::Error;
use zeroize::Zeroizing;

/// ISO 7816-4 AID for the OpenPGP smartcard application.
pub const OPENPGP_AID: [u8; 6] = [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];

#[derive(Debug, Clone, Error)]
pub enum OpenPgpError {
    #[error("Malformed OpenPGP message: {0}")]
    Malformed(String),
    #[error("OpenPGP smartcard error (SW={sw1:02X}{sw2:02X}): {message}")]
    CardStatus { sw1: u8, sw2: u8, message: String },
    #[error("Hardware transport error: {0}")]
    Hardware(#[from] HardwareError),
    #[error("OpenPGP crypto error: {0}")]
    Crypto(String),
}

/// Summary of the OpenPGP applet read from `0x6E` / `0xC4` / `0x5F50`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPgpCardSummary {
    pub dec_fingerprint_hex: Option<String>,
    pub pw1_retries: u8,
    pub public_key_url: Option<String>,
}

/// Parsed summary of one or more OpenPGP public keys (armored or binary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPgpPublicKeySummary {
    pub primary_fingerprint_hex: String,
    pub user_id: Option<String>,
    pub encryption_subkey_fingerprints: Vec<String>,
    pub armored_keys: Vec<String>,
}

/// Build an ISO 7816-4 `SELECT` APDU for the OpenPGP applet (`D2 76 00 01 24 01`).
pub fn build_select_openpgp_apdu() -> Vec<u8> {
    let mut apdu = Vec::with_capacity(5 + OPENPGP_AID.len());
    apdu.extend_from_slice(&[0x00, 0xA4, 0x04, 0x00, OPENPGP_AID.len() as u8]);
    apdu.extend_from_slice(&OPENPGP_AID);
    apdu
}

/// Build `GET DATA` APDU for a 1- or 2-byte tag (e.g., `0x006E`, `0x00C4`, `0x5F50`).
pub fn build_get_data_apdu(tag: u16) -> Vec<u8> {
    vec![0x00, 0xCA, (tag >> 8) as u8, (tag & 0xFF) as u8, 0x00]
}

/// Build `VERIFY PW1` APDU (`P2 = 0x82` for decryption operations).
pub fn build_verify_pw1_decrypt_apdu(pin: &[u8]) -> Vec<u8> {
    let mut apdu = Vec::with_capacity(5 + pin.len());
    apdu.extend_from_slice(&[0x00, 0x20, 0x00, 0x82, pin.len() as u8]);
    apdu.extend_from_slice(pin);
    apdu
}

/// Build `PSO: DECIPHER` APDU using short or extended length encoding.
pub fn build_pso_decipher_apdu(cryptogram: &[u8]) -> Vec<u8> {
    let mut apdu = Vec::with_capacity(7 + cryptogram.len());
    apdu.extend_from_slice(&[0x00, 0x2A, 0x80, 0x86]);
    if cryptogram.len() <= 255 {
        apdu.push(cryptogram.len() as u8);
        apdu.extend_from_slice(cryptogram);
        apdu.push(0x00);
    } else {
        apdu.push(0x00);
        apdu.push(((cryptogram.len() >> 8) & 0xFF) as u8);
        apdu.push((cryptogram.len() & 0xFF) as u8);
        apdu.extend_from_slice(cryptogram);
        apdu.extend_from_slice(&[0x00, 0x00]);
    }
    apdu
}

/// Split an ISO 7816-4 response into `(data, sw1, sw2)`.
pub fn split_apdu_response(resp: &[u8]) -> Result<(&[u8], u8, u8), OpenPgpError> {
    if resp.len() < 2 {
        return Err(OpenPgpError::Malformed("APDU response shorter than 2 bytes".into()));
    }
    let len = resp.len();
    Ok((&resp[..len - 2], resp[len - 2], resp[len - 1]))
}

/// Transceive an APDU and follow `0x61 XX` (`GET RESPONSE`) chaining automatically.
pub fn transceive_chained(
    transport: &dyn HardwareTransport,
    apdu: &[u8],
) -> Result<Vec<u8>, OpenPgpError> {
    let mut resp = transport.openpgp_transceive(apdu.to_vec())?;
    let mut out = Vec::new();
    loop {
        let (data, sw1, sw2) = split_apdu_response(&resp)?;
        out.extend_from_slice(data);
        if sw1 == 0x90 && sw2 == 0x00 {
            return Ok(out);
        } else if sw1 == 0x61 {
            let get_resp = vec![0x00, 0xC0, 0x00, 0x00, sw2];
            resp = transport.openpgp_transceive(get_resp)?;
        } else if sw1 == 0x63 && (sw2 & 0xF0) == 0xC0 {
            let remaining = sw2 & 0x0F;
            return Err(OpenPgpError::Hardware(HardwareError::WrongPin {
                applet: CardApplet::OpenPgp,
                remaining,
            }));
        } else {
            return Err(OpenPgpError::CardStatus {
                sw1,
                sw2,
                message: "unexpected OpenPGP card status".into(),
            });
        }
    }
}

/// Parse `PW1` retry counter from DO `0xC4` (byte index 4 per OpenPGP Card spec v3.4).
pub fn parse_pw1_retries_from_c4(c4_bytes: &[u8]) -> Result<u8, OpenPgpError> {
    if c4_bytes.len() < 5 {
        return Err(OpenPgpError::Malformed("DO 0xC4 shorter than 5 bytes".into()));
    }
    Ok(c4_bytes[4])
}

/// Read OpenPGP card status (`SELECT`, `0xC4` retry counter, optional `0x5F50` URL).
pub fn probe_openpgp_card(transport: &dyn HardwareTransport) -> Result<OpenPgpCardSummary, OpenPgpError> {
    let _ = transceive_chained(transport, &build_select_openpgp_apdu())?;
    let c4 = transceive_chained(transport, &build_get_data_apdu(0x00C4))?;
    let pw1_retries = parse_pw1_retries_from_c4(&c4)?;

    let url = transceive_chained(transport, &build_get_data_apdu(0x5F50))
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(OpenPgpCardSummary {
        dec_fingerprint_hex: None,
        pw1_retries,
        public_key_url: url,
    })
}

/// Perform a lockout-guarded `PSO: DECIPHER` on the YubiKey OpenPGP applet.
/// `cryptogram` must be formatted per OpenPGP Card v3.4:
/// - RSA: `0x00 || raw_rsa_ciphertext`
/// - ECDH (`cv25519` / NIST): `0xA6 <len> 0x7F 0x49 <len> 0x86 <len> <ephemeral_point>`
pub fn openpgp_card_decipher(
    transport: &dyn HardwareTransport,
    pin: &[u8],
    cryptogram: &[u8],
    allow_last_attempt: bool,
) -> Result<Zeroizing<Vec<u8>>, OpenPgpError> {
    let _ = transceive_chained(transport, &build_select_openpgp_apdu())?;
    enforce_pin_lockout_guard(transport, CardApplet::OpenPgp, allow_last_attempt)?;

    let mut verify_apdu = Zeroizing::new(build_verify_pw1_decrypt_apdu(pin));
    let _ = transceive_chained(transport, &verify_apdu)?;
    verify_apdu.clear();

    let decipher_apdu = build_pso_decipher_apdu(cryptogram);
    let plain = Zeroizing::new(transceive_chained(transport, &decipher_apdu)?);
    Ok(plain)
}

/// Parse one or more OpenPGP public keys from ASCII-armored text (including multi-key bundles
/// like `https://github.com/<user>.gpg`) or raw binary OpenPGP certificate bytes.
pub fn parse_public_keys(raw: &[u8]) -> Result<Vec<SignedPublicKey>, OpenPgpError> {
    let trimmed_text = std::str::from_utf8(raw).ok();
    if let Some(text) = trimmed_text {
        const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
        const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";
        if text.contains(BEGIN) {
            let mut keys = Vec::new();
            let mut rest = text;
            while let Some(start) = rest.find(BEGIN) {
                let after_start = &rest[start..];
                let Some(end_rel) = after_start.find(END) else {
                    break;
                };
                let block = &after_start[..end_rel + END.len()];
                let (key, _) = SignedPublicKey::from_armor_single(Cursor::new(block.as_bytes()))
                    .map_err(|e| OpenPgpError::Malformed(format!("Invalid armored public key: {e}")))?;
                keys.push(key);
                rest = &after_start[end_rel + END.len()..];
            }
            if !keys.is_empty() {
                return Ok(keys);
            }
            return Err(OpenPgpError::Malformed("No valid armored PGP public key blocks found".into()));
        }
    }

    let iter = PublicOrSecret::from_bytes_many(Cursor::new(raw))
        .map_err(|e| OpenPgpError::Malformed(format!("Invalid binary OpenPGP public key: {e}")))?;
    let mut keys = Vec::new();
    for item in iter {
        match item {
            Ok(PublicOrSecret::Public(k)) => keys.push(k),
            Ok(PublicOrSecret::Secret(_)) => {
                return Err(OpenPgpError::Malformed("Expected a public PGP key, received a private key".into()));
            }
            Err(e) => return Err(OpenPgpError::Malformed(format!("Failed parsing OpenPGP key: {e}"))),
        }
    }
    if keys.is_empty() {
        return Err(OpenPgpError::Malformed("No OpenPGP public keys found".into()));
    }
    Ok(keys)
}

/// Inspect one or more OpenPGP public keys and return fingerprints, User ID, and normalized armor.
pub fn inspect_openpgp_public_keys(raw: &[u8]) -> Result<OpenPgpPublicKeySummary, OpenPgpError> {
    let keys = parse_public_keys(raw)?;
    let primary = &keys[0];
    let primary_fingerprint_hex = hex_upper(primary.primary_key.fingerprint().as_bytes());
    let user_id = primary
        .details
        .users
        .first()
        .map(|u| String::from_utf8_lossy(u.id.id()).to_string());

    let mut encryption_subkey_fingerprints = Vec::new();
    let mut armored_keys = Vec::new();

    for key in &keys {
        for sub in &key.public_subkeys {
            if subkey_can_encrypt(sub) {
                let fp = hex_upper(sub.key.fingerprint().as_bytes());
                if !encryption_subkey_fingerprints.contains(&fp) {
                    encryption_subkey_fingerprints.push(fp);
                }
            }
        }
        if primary_can_encrypt(key) {
            let fp = hex_upper(key.primary_key.fingerprint().as_bytes());
            if !encryption_subkey_fingerprints.contains(&fp) {
                encryption_subkey_fingerprints.push(fp);
            }
        }
        let armored = key
            .to_armored_string(ArmorOptions::default())
            .map_err(|e| OpenPgpError::Crypto(format!("Failed to armor OpenPGP key: {e}")))?;
        armored_keys.push(armored);
    }

    Ok(OpenPgpPublicKeySummary {
        primary_fingerprint_hex,
        user_id,
        encryption_subkey_fingerprints,
        armored_keys,
    })
}

/// Encrypt `plaintext` to all encryption-capable keys/subkeys in `armored_public_keys`,
/// producing a standard binary `.gpg` SEIPD v1 (AES-256) message compatible with `gpg`/`gopass`.
pub fn encrypt_openpgp_message(
    plaintext: &[u8],
    armored_public_keys: &[String],
) -> Result<Vec<u8>, OpenPgpError> {
    let mut parsed_keys = Vec::new();
    for armored in armored_public_keys {
        parsed_keys.extend(parse_public_keys(armored.as_bytes())?);
    }
    if parsed_keys.is_empty() {
        return Err(OpenPgpError::Crypto("No public GPG keys provided for encryption".into()));
    }

    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    builder.compression(CompressionAlgorithm::ZIP);

    let mut recipient_count = 0usize;
    for key in &parsed_keys {
        let mut added_subkey = false;
        for sub in &key.public_subkeys {
            if subkey_can_encrypt(sub) {
                builder
                    .encrypt_to_key(&mut rng, &sub.key)
                    .map_err(|e| OpenPgpError::Crypto(format!("Encrypt to subkey failed: {e}")))?;
                recipient_count += 1;
                added_subkey = true;
            }
        }
        if !added_subkey && primary_can_encrypt(key) {
            builder
                .encrypt_to_key(&mut rng, &key.primary_key)
                .map_err(|e| OpenPgpError::Crypto(format!("Encrypt to primary key failed: {e}")))?;
            recipient_count += 1;
        }
    }
    if recipient_count == 0 {
        return Err(OpenPgpError::Crypto("No encryption-capable GPG key or subkey found".into()));
    }

    builder
        .to_vec(&mut rng)
        .map_err(|e| OpenPgpError::Crypto(format!("Failed to serialize OpenPGP message: {e}")))
}

/// Decrypt a binary or armored `.gpg` OpenPGP message by unwrapping the PKESK session key
/// on a YubiKey OpenPGP smartcard (`PSO: DECIPHER`, guarded by our PIN lockout policy).
pub fn decrypt_openpgp_message_with_card(
    ciphertext: &[u8],
    armored_public_keys: &[String],
    transport: &dyn HardwareTransport,
    pin: &[u8],
    allow_last_attempt: bool,
) -> Result<Zeroizing<Vec<u8>>, OpenPgpError> {
    let mut parsed_keys = Vec::new();
    for armored in armored_public_keys {
        parsed_keys.extend(parse_public_keys(armored.as_bytes())?);
    }

    let msg = parse_openpgp_message(ciphertext)?;
    let Message::Encrypted { esk, .. } = &msg else {
        return Err(OpenPgpError::Malformed("OpenPGP message is not encrypted".into()));
    };

    let mut plain_session_key: Option<PlainSessionKey> = None;
    let mut last_err: Option<OpenPgpError> = None;

    'outer: for entry in esk {
        let Esk::PublicKeyEncryptedSessionKey(pkesk) = entry else {
            continue;
        };
        let values = match pkesk.values() {
            Ok(v) => v,
            Err(e) => {
                last_err = Some(OpenPgpError::Malformed(e.to_string()));
                continue;
            }
        };

        for key in &parsed_keys {
            let mut candidates: Vec<&dyn KeyDetails> = Vec::new();
            for sub in &key.public_subkeys {
                if subkey_can_encrypt(sub) {
                    candidates.push(&sub.key);
                }
            }
            if primary_can_encrypt(key) {
                candidates.push(&key.primary_key);
            }

            for cand in candidates {
                let matched = match pkesk {
                    pgp::packet::PublicKeyEncryptedSessionKey::V3 { id, .. } => {
                        id.is_wildcard() || id == &cand.legacy_key_id()
                    }
                    pgp::packet::PublicKeyEncryptedSessionKey::V6 { fingerprint, .. } => {
                        fingerprint.as_ref().map(|f| f == &cand.fingerprint()).unwrap_or(true)
                    }
                    _ => false,
                };
                if !matched {
                    continue;
                }

                match (values, cand.public_params()) {
                    (PkeskBytes::Rsa { mpi }, PublicParams::RSA(rsa_params)) => {
                        let mod_len = rsa_modulus_len(rsa_params)?;
                        let raw_mpi = mpi.as_ref();
                        let mut cryptogram = Vec::with_capacity(1 + mod_len);
                        cryptogram.push(0x00);
                        if raw_mpi.len() < mod_len {
                            cryptogram.resize(1 + mod_len - raw_mpi.len(), 0x00);
                        }
                        cryptogram.extend_from_slice(raw_mpi);

                        match openpgp_card_decipher(transport, pin, &cryptogram, allow_last_attempt) {
                            Ok(card_out) => match decode_rsa_session_key(&card_out) {
                                Ok(sk) => {
                                    plain_session_key = Some(sk);
                                    break 'outer;
                                }
                                Err(e) => last_err = Some(e),
                            },
                            Err(e) => {
                                // Abort immediately on hardware PIN lockout/wrong PIN errors
                                if matches!(e, OpenPgpError::Hardware(_)) {
                                    return Err(e);
                                }
                                last_err = Some(e);
                            }
                        }
                    }
                    (
                        PkeskBytes::Ecdh {
                            public_point,
                            encrypted_session_key,
                        },
                        PublicParams::ECDH(ecdh_params),
                    ) => {
                        let eph_bytes: &[u8] = match &ecdh_params.curve_params {
                            EcdhPublicParamsCurve::Curve25519Legacy { .. } => {
                                let raw = public_point.as_ref();
                                if raw.len() == 33 && raw[0] == 0x40 {
                                    &raw[1..]
                                } else {
                                    raw
                                }
                            }
                            _ => public_point.as_ref(),
                        };
                        let cryptogram = build_ecdh_decipher_cryptogram(eph_bytes);

                        match openpgp_card_decipher(transport, pin, &cryptogram, allow_last_attempt) {
                            Ok(shared_secret) => {
                                let derived = ecdh::derive_session_key(
                                    &shared_secret,
                                    encrypted_session_key,
                                    encrypted_session_key.len(),
                                    ecdh_params.curve_params.curve(),
                                    ecdh_params.hash,
                                    ecdh_params.alg_sym,
                                    cand.fingerprint().as_bytes(),
                                );
                                match derived {
                                    Ok(unwrapped) => match decode_session_key_frame(&unwrapped) {
                                        Ok(sk) => {
                                            plain_session_key = Some(sk);
                                            break 'outer;
                                        }
                                        Err(e) => last_err = Some(e),
                                    },
                                    Err(e) => last_err = Some(OpenPgpError::Crypto(e.to_string())),
                                }
                            }
                            Err(e) => {
                                if matches!(e, OpenPgpError::Hardware(_)) {
                                    return Err(e);
                                }
                                last_err = Some(e);
                            }
                        }
                    }
                    _ => {
                        last_err = Some(OpenPgpError::Crypto("Unsupported PKESK algorithm for OpenPGP card".into()));
                    }
                }
            }
        }
    }

    let Some(session_key) = plain_session_key else {
        return Err(last_err.unwrap_or_else(|| {
            OpenPgpError::Crypto("No matching OpenPGP public key found for this encrypted entry".into())
        }));
    };

    let decrypted_msg = msg
        .decrypt_with_session_key(session_key)
        .map_err(|e| OpenPgpError::Crypto(format!("OpenPGP SEIPD decryption failed: {e}")))?;
    let mut inner = decrypted_msg
        .decompress()
        .map_err(|e| OpenPgpError::Crypto(format!("OpenPGP decompression failed: {e}")))?;
    let bytes = inner
        .as_data_vec()
        .map_err(|e| OpenPgpError::Crypto(format!("Failed reading OpenPGP plaintext: {e}")))?;
    Ok(Zeroizing::new(bytes))
}

fn parse_openpgp_message(raw: &[u8]) -> Result<Message<'_>, OpenPgpError> {
    if raw.starts_with(b"-----BEGIN PGP MESSAGE-----") {
        let (msg, _) = Message::from_armor(Cursor::new(raw))
            .map_err(|e| OpenPgpError::Malformed(format!("Invalid armored OpenPGP message: {e}")))?;
        Ok(msg)
    } else {
        Message::from_bytes(Cursor::new(raw))
            .map_err(|e| OpenPgpError::Malformed(format!("Invalid binary OpenPGP message: {e}")))
    }
}

/// Build OpenPGP Card v3.4 DO `0xA6` cipher template for ECDH `PSO: DECIPHER`:
/// `A6 <len> 7F 49 <len> 86 <len> <ephemeral_point>`.
pub fn build_ecdh_decipher_cryptogram(ephemeral_point: &[u8]) -> Vec<u8> {
    let mut inner_86 = Vec::with_capacity(2 + ephemeral_point.len());
    inner_86.push(0x86);
    push_tlv_len(&mut inner_86, ephemeral_point.len());
    inner_86.extend_from_slice(ephemeral_point);

    let mut inner_7f49 = Vec::with_capacity(3 + inner_86.len());
    inner_7f49.extend_from_slice(&[0x7F, 0x49]);
    push_tlv_len(&mut inner_7f49, inner_86.len());
    inner_7f49.extend_from_slice(&inner_86);

    let mut outer_a6 = Vec::with_capacity(2 + inner_7f49.len());
    outer_a6.push(0xA6);
    push_tlv_len(&mut outer_a6, inner_7f49.len());
    outer_a6.extend_from_slice(&inner_7f49);
    outer_a6
}

fn push_tlv_len(buf: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        buf.push(len as u8);
    } else if len <= 0xFF {
        buf.push(0x81);
        buf.push(len as u8);
    } else {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push((len & 0xFF) as u8);
    }
}

fn decode_rsa_session_key(card_output: &[u8]) -> Result<PlainSessionKey, OpenPgpError> {
    // OpenPGP cards strip PKCS#1 v1.5 padding and return `sym_alg || key || cksum(2)`,
    // though some emulators/cards may return the padded block `00 02 <nonzero...> 00 <payload>`.
    let payload = if card_output.len() > 11 && card_output[0] == 0x00 && card_output[1] == 0x02 {
        let sep = card_output[2..]
            .iter()
            .position(|&b| b == 0x00)
            .ok_or_else(|| OpenPgpError::Malformed("Invalid PKCS#1 v1.5 padding separator".into()))?;
        &card_output[2 + sep + 1..]
    } else {
        card_output
    };
    decode_session_key_frame(payload)
}

fn decode_session_key_frame(frame: &[u8]) -> Result<PlainSessionKey, OpenPgpError> {
    if frame.len() < 4 {
        return Err(OpenPgpError::Malformed("Session key frame too short".into()));
    }
    let sym_alg = SymmetricKeyAlgorithm::from(frame[0]);
    let key_bytes = &frame[1..frame.len() - 2];
    let cksum = [frame[frame.len() - 2], frame[frame.len() - 1]];
    checksum::simple(cksum, key_bytes)
        .map_err(|e| OpenPgpError::Crypto(format!("Session key checksum mismatch: {e}")))?;
    Ok(PlainSessionKey::V3_4 {
        sym_alg,
        key: RawSessionKey::from(Zeroizing::new(key_bytes.to_vec())),
    })
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn subkey_can_encrypt(sub: &pgp::composed::SignedPublicSubKey) -> bool {
    if !sub.key.algorithm().can_encrypt() {
        return false;
    }
    let mut saw_flags = false;
    for sig in &sub.signatures {
        let flags = sig.key_flags();
        if flags.encrypt_comms() || flags.encrypt_storage() {
            return true;
        }
        if flags.certify() || flags.sign() || flags.authentication() {
            saw_flags = true;
        }
    }
    !saw_flags
}

fn primary_can_encrypt(key: &SignedPublicKey) -> bool {
    if !key.primary_key.algorithm().can_encrypt() {
        return false;
    }
    let mut saw_flags = false;
    for sig in key
        .details
        .direct_signatures
        .iter()
        .chain(key.details.users.iter().flat_map(|u| u.signatures.iter()))
    {
        let flags = sig.key_flags();
        if flags.encrypt_comms() || flags.encrypt_storage() {
            return true;
        }
        if flags.certify() || flags.sign() || flags.authentication() {
            saw_flags = true;
        }
    }
    !saw_flags
}

fn rsa_modulus_len(rsa_params: &pgp::types::RsaPublicParams) -> Result<usize, OpenPgpError> {
    let mut buf = Vec::with_capacity(rsa_params.write_len());
    rsa_params
        .to_writer(&mut buf)
        .map_err(|e| OpenPgpError::Malformed(format!("Failed serializing RSA public key: {e}")))?;
    if buf.len() < 2 {
        return Err(OpenPgpError::Malformed("RSA modulus MPI truncated".into()));
    }
    let bits = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    Ok(bits.div_ceil(8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    use std::sync::Mutex;

    struct MockOpenPgpCard {
        pw1_retries: u8,
        seen_apdus: Mutex<Vec<Vec<u8>>>,
    }

    impl HardwareTransport for MockOpenPgpCard {
        fn get_pin_attempts(&self, _applet: CardApplet) -> Result<u8, HardwareError> {
            Ok(self.pw1_retries)
        }
        fn piv_calculate_secret(
            &self,
            _slot: u8,
            _pin: Vec<u8>,
            _peer: Vec<u8>,
        ) -> Result<Vec<u8>, HardwareError> {
            Err(HardwareError::Unsupported { detail: "piv".into() })
        }
        fn piv_get_object(&self, _object_id: u32) -> Result<Option<Vec<u8>>, HardwareError> {
            Ok(None)
        }
        fn fido2_hmac_secret(
            &self,
            _rp_id: String,
            _cred: Vec<u8>,
            _salt: Vec<u8>,
            _pin: Option<Vec<u8>>,
        ) -> Result<Vec<u8>, HardwareError> {
            Err(HardwareError::Unsupported { detail: "fido2".into() })
        }
        fn openpgp_transceive(&self, apdu: Vec<u8>) -> Result<Vec<u8>, HardwareError> {
            self.seen_apdus.lock().unwrap().push(apdu.clone());
            match (apdu[1], apdu[2], apdu[3]) {
                (0xA4, 0x04, 0x00) => Ok(vec![0x90, 0x00]),
                (0xCA, 0x00, 0xC4) => Ok(vec![0x00, 127, 127, 127, self.pw1_retries, 3, 3, 0x90, 0x00]),
                (0xCA, 0x5F, 0x50) => {
                    let mut r = b"https://keys.openpgp.org/example.asc".to_vec();
                    r.extend_from_slice(&[0x90, 0x00]);
                    Ok(r)
                }
                (0x20, 0x00, 0x82) => Ok(vec![0x90, 0x00]),
                (0x2A, 0x80, 0x86) => Ok(vec![0xAA, 0xBB, 0x61, 0x02]),
                (0xC0, 0x00, 0x00) => Ok(vec![0xCC, 0xDD, 0x90, 0x00]),
                _ => Ok(vec![0x6D, 0x00]),
            }
        }
    }

    struct Cv25519Card {
        secret_bytes: [u8; 32],
    }

    impl HardwareTransport for Cv25519Card {
        fn get_pin_attempts(&self, _applet: CardApplet) -> Result<u8, HardwareError> {
            Ok(3)
        }
        fn piv_calculate_secret(
            &self,
            _slot: u8,
            _pin: Vec<u8>,
            _peer: Vec<u8>,
        ) -> Result<Vec<u8>, HardwareError> {
            Err(HardwareError::Unsupported { detail: "piv".into() })
        }
        fn piv_get_object(&self, _object_id: u32) -> Result<Option<Vec<u8>>, HardwareError> {
            Ok(None)
        }
        fn fido2_hmac_secret(
            &self,
            _rp_id: String,
            _cred: Vec<u8>,
            _salt: Vec<u8>,
            _pin: Option<Vec<u8>>,
        ) -> Result<Vec<u8>, HardwareError> {
            Err(HardwareError::Unsupported { detail: "fido2".into() })
        }
        fn openpgp_transceive(&self, apdu: Vec<u8>) -> Result<Vec<u8>, HardwareError> {
            match (apdu[1], apdu[2], apdu[3]) {
                (0xA4, 0x04, 0x00) => Ok(vec![0x90, 0x00]),
                (0xCA, 0x00, 0xC4) => Ok(vec![0x00, 127, 127, 127, 3, 3, 3, 0x90, 0x00]),
                (0x20, 0x00, 0x82) => Ok(vec![0x90, 0x00]),
                (0x2A, 0x80, 0x86) => {
                    // Extract 32-byte X25519 ephemeral point from end of DO A6 TLV
                    let lc = apdu[4] as usize;
                    let data = &apdu[5..5 + lc];
                    let eph_slice: [u8; 32] = data[data.len() - 32..].try_into().unwrap();
                    let sk = pgp::crypto::ecdh::Curve25519Legacy::try_from_bytes_rev(&self.secret_bytes).unwrap();
                    let x25519_sk = x25519_dalek::StaticSecret::from(*sk.as_bytes());
                    let eph_pk = x25519_dalek::PublicKey::from(eph_slice);
                    let mut out = x25519_sk.diffie_hellman(&eph_pk).to_bytes().to_vec();
                    out.extend_from_slice(&[0x90, 0x00]);
                    Ok(out)
                }
                _ => Ok(vec![0x6D, 0x00]),
            }
        }
    }

    #[test]
    fn probes_card_and_chains_get_response_on_decipher() {
        let card = MockOpenPgpCard {
            pw1_retries: 3,
            seen_apdus: Mutex::new(Vec::new()),
        };
        let summary = probe_openpgp_card(&card).unwrap();
        assert_eq!(summary.pw1_retries, 3);
        assert_eq!(
            summary.public_key_url.as_deref(),
            Some("https://keys.openpgp.org/example.asc")
        );

        let pt = openpgp_card_decipher(&card, b"123456", &[0x00, 0x01, 0x02], false).unwrap();
        assert_eq!(pt.as_slice(), &[0xAA, 0xBB, 0xCC, 0xDD]);
    }

    #[test]
    fn lockout_guard_blocks_verify_pw1() {
        let card = MockOpenPgpCard {
            pw1_retries: 1,
            seen_apdus: Mutex::new(Vec::new()),
        };
        let err = openpgp_card_decipher(&card, b"123456", &[0x00, 0x01], false).unwrap_err();
        assert!(matches!(
            err,
            OpenPgpError::Hardware(HardwareError::PinLockoutImminent {
                applet: CardApplet::OpenPgp,
                remaining: 1
            })
        ));
        let apdus = card.seen_apdus.lock().unwrap();
        assert!(!apdus.iter().any(|a| a.get(1) == Some(&0x20)));
    }

    #[test]
    fn encrypts_and_decrypts_cv25519_message_via_mock_openpgp_card() {
        let mut rng = rand::rng();
        let params = SecretKeyParamsBuilder::default()
            .key_type(KeyType::Ed25519Legacy)
            .can_sign(true)
            .primary_user_id("Alex <alex@example.com>".into())
            .subkey(
                SubkeyParamsBuilder::default()
                    .key_type(KeyType::ECDH(pgp::crypto::ecc_curve::ECCCurve::Curve25519Legacy))
                    .can_encrypt(EncryptionCaps::All)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        let signed_sk = params.generate(&mut rng).unwrap();
        let signed_pk = signed_sk.to_public_key();
        let armored = signed_pk.to_armored_string(ArmorOptions::default()).unwrap();

        let summary = inspect_openpgp_public_keys(armored.as_bytes()).unwrap();
        assert_eq!(summary.user_id.as_deref(), Some("Alex <alex@example.com>"));
        assert_eq!(summary.encryption_subkey_fingerprints.len(), 1);

        let plaintext = b"s3cr3t!\nusername: alex\nurl: https://example.com\n";
        let ct = encrypt_openpgp_message(plaintext, &[armored.clone()]).unwrap();

        // Extract raw reversed secret scalar from generated ECDH subkey for mock smartcard
        let sub_sk = &signed_sk.secret_subkeys[0];
        let secret_bytes = match sub_sk.key.secret_params() {
            pgp::types::SecretParams::Plain(plain) => match plain {
                pgp::types::PlainSecretParams::ECDH(pgp::crypto::ecdh::SecretKey::Curve25519Legacy(k)) => {
                    k.to_bytes_rev()
                }
                _ => panic!("expected Curve25519Legacy secret"),
            },
            _ => panic!("expected plain secret"),
        };

        let card = Cv25519Card { secret_bytes };
        let decrypted = decrypt_openpgp_message_with_card(&ct, &[armored], &card, b"123456", false).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);
    }
}
