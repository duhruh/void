use crate::crypto::hardware::{enforce_pin_lockout_guard, CardApplet, HardwareError, HardwareTransport};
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

#[cfg(test)]
mod tests {
    use super::*;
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
            Err(HardwareError::Unsupported { message: "piv".into() })
        }
        fn fido2_hmac_secret(
            &self,
            _rp_id: String,
            _cred: Vec<u8>,
            _salt: Vec<u8>,
            _pin: Option<Vec<u8>>,
        ) -> Result<Vec<u8>, HardwareError> {
            Err(HardwareError::Unsupported { message: "fido2".into() })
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
        // Ensure VERIFY (0x20) was never transmitted!
        let apdus = card.seen_apdus.lock().unwrap();
        assert!(!apdus.iter().any(|a| a.get(1) == Some(&0x20)));
    }
}
