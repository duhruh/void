use thiserror::Error;

/// Hardware security token applets supported on a single YubiKey over NFC or USB-C.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CardApplet {
    /// PIV applet (`age-plugin-yubikey`, retired slots 0x82..=0x95)
    Piv,
    /// FIDO2 CTAP2 applet (`age-plugin-fido2-hmac`, `hmac-secret` extension)
    Fido2,
    /// OpenPGP smartcard applet (legacy `gopass` `.gpg` decryption)
    OpenPgp,
}

/// Errors raised across the Rust <-> Android hardware transport boundary.
#[derive(Debug, Clone, Error, PartialEq, Eq, uniffi::Error)]
pub enum HardwareError {
    #[error("PIN lockout guard blocked verify for {applet:?}: only {remaining} attempt(s) left")]
    PinLockoutImminent { applet: CardApplet, remaining: u8 },

    #[error("Invalid PIN for {applet:?}: {remaining} attempt(s) remaining")]
    WrongPin { applet: CardApplet, remaining: u8 },

    #[error("PIN required for {applet:?}")]
    PinRequired { applet: CardApplet },

    #[error("NFC tag connection lost; hold YubiKey steady and retry")]
    TagLost,

    #[error("User presence touch timed out or was cancelled")]
    UserCancelled,

    #[error("Unsupported card operation or algorithm: {detail}")]
    Unsupported { detail: String },

    #[error("Hardware transport error: {detail}")]
    Transport { detail: String },
}

/// Unified hardware callback interface implemented in Kotlin (`core-hardware`)
/// using `yubikit-android` (PIV, FIDO2 CTAP2, and OpenPGP over NFC IsoDep / USB-C CCID).
#[uniffi::export(callback_interface)]
pub trait HardwareTransport: Send + Sync {
    /// Check remaining PIN attempts for `applet` BEFORE sending `VERIFY`.
    fn get_pin_attempts(&self, applet: CardApplet) -> Result<u8, HardwareError>;

    /// Perform P-256 ECDH on PIV retired slot `0x82..=0x95` with an uncompressed SEC1 peer point.
    /// Returns the 32-byte X-coordinate shared secret.
    fn piv_calculate_secret(
        &self,
        slot: u8,
        pin: Vec<u8>,
        peer_public_key_sec1: Vec<u8>,
    ) -> Result<Vec<u8>, HardwareError>;

    /// Read a PIV data object by its 24-bit object ID (e.g., `0x5fa182` for C2SP piv-data,
    /// `0x5fc121` for the PIN-protected Iris sealing key). Returns `Ok(None)` if not found.
    fn piv_get_object(&self, object_id: u32) -> Result<Option<Vec<u8>>, HardwareError>;

    /// Execute CTAP2 `getAssertion` with the `hmac-secret` extension for `age-plugin-fido2-hmac`.
    /// Returns the 32-byte HMAC secret output.
    fn fido2_hmac_secret(
        &self,
        rp_id: String,
        credential_id: Vec<u8>,
        salt: Vec<u8>,
        pin: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, HardwareError>;

    /// Transceive a raw ISO 7816-4 APDU command with the OpenPGP smartcard applet.
    /// Returns response payload bytes concatenated with SW1/SW2.
    fn openpgp_transceive(&self, apdu: Vec<u8>) -> Result<Vec<u8>, HardwareError>;
}

/// Triple-applet PIN lockout guard: aborts before sending VERIFY when `remaining <= 1`
/// unless `allow_last_attempt` is explicitly true.
pub fn enforce_pin_lockout_guard(
    transport: &dyn HardwareTransport,
    applet: CardApplet,
    allow_last_attempt: bool,
) -> Result<u8, HardwareError> {
    let remaining = transport.get_pin_attempts(applet)?;
    if remaining <= 1 && !allow_last_attempt {
        return Err(HardwareError::PinLockoutImminent { applet, remaining });
    }
    Ok(remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockTransport {
        attempts: u8,
    }

    impl HardwareTransport for MockTransport {
        fn get_pin_attempts(&self, _applet: CardApplet) -> Result<u8, HardwareError> {
            Ok(self.attempts)
        }
        fn piv_calculate_secret(
            &self,
            _slot: u8,
            _pin: Vec<u8>,
            _peer: Vec<u8>,
        ) -> Result<Vec<u8>, HardwareError> {
            Ok(vec![0u8; 32])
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
            Ok(vec![0u8; 32])
        }
        fn openpgp_transceive(&self, _apdu: Vec<u8>) -> Result<Vec<u8>, HardwareError> {
            Ok(vec![0x90, 0x00])
        }
    }

    #[test]
    fn lockout_guard_blocks_at_one_remaining_attempt() {
        let low = MockTransport { attempts: 1 };
        assert_eq!(
            enforce_pin_lockout_guard(&low, CardApplet::Piv, false),
            Err(HardwareError::PinLockoutImminent {
                applet: CardApplet::Piv,
                remaining: 1,
            })
        );
        assert_eq!(enforce_pin_lockout_guard(&low, CardApplet::Piv, true), Ok(1));

        let ok = MockTransport { attempts: 3 };
        assert_eq!(enforce_pin_lockout_guard(&ok, CardApplet::Fido2, false), Ok(3));
        assert_eq!(enforce_pin_lockout_guard(&ok, CardApplet::OpenPgp, false), Ok(3));
    }
}
