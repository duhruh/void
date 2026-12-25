use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpParams {
    pub secret: Vec<u8>,
    pub algorithm: TotpAlgorithm,
    pub digits: u32,
    pub period: u64,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

/// Parse an `otpauth://totp/...` URI (or raw base32 secret).
pub fn parse_totp_uri(input: &str) -> Result<TotpParams, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Empty TOTP URI".into());
    }

    if !trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let normalized: String = trimmed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '=')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let secret = BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|e| format!("Invalid Base32 TOTP secret: {e}"))?;
        if secret.is_empty() {
            return Err("Empty TOTP secret".into());
        }
        return Ok(TotpParams {
            secret,
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            account: None,
        });
    }

    let url = Url::parse(trimmed).map_err(|e| format!("Invalid otpauth URI: {e}"))?;
    if url.host_str().map(|h| h.to_ascii_lowercase()).as_deref() != Some("totp") {
        return Err("Only otpauth://totp/ URIs are supported".into());
    }

    let mut secret_b32: Option<String> = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut issuer: Option<String> = None;

    for (k, v) in url.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret_b32 = Some(v.to_string()),
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().as_str() {
                    "SHA1" => TotpAlgorithm::Sha1,
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    other => return Err(format!("Unsupported TOTP algorithm: {other}")),
                };
            }
            "digits" => {
                digits = v
                    .parse::<u32>()
                    .map_err(|_| "Invalid TOTP digits".to_string())?;
                if digits != 6 && digits != 8 {
                    return Err("TOTP digits must be 6 or 8".into());
                }
            }
            "period" => {
                period = v
                    .parse::<u64>()
                    .map_err(|_| "Invalid TOTP period".to_string())?;
                if period == 0 || period > 300 {
                    return Err("TOTP period must be between 1 and 300 seconds".into());
                }
            }
            "issuer" => issuer = Some(v.to_string()),
            _ => {}
        }
    }

    let raw_secret = secret_b32.ok_or_else(|| "Missing secret parameter in otpauth URI".to_string())?;
    let normalized: String = raw_secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let secret = BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|e| format!("Invalid Base32 TOTP secret: {e}"))?;
    if secret.is_empty() {
        return Err("Empty TOTP secret".into());
    }

    let label = url.path().trim_start_matches('/');
    let decoded_label = urlencoding_decode(label);
    let (label_issuer, account) = if let Some((iss, acct)) = decoded_label.split_once(':') {
        (Some(iss.trim().to_string()), Some(acct.trim().to_string()))
    } else if !decoded_label.is_empty() {
        (None, Some(decoded_label))
    } else {
        (None, None)
    };

    Ok(TotpParams {
        secret,
        algorithm,
        digits,
        period,
        issuer: issuer.or(label_issuer),
        account,
    })
}

fn urlencoding_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Generate a TOTP code for the given Unix timestamp (seconds).
pub fn generate_totp_at(params: &TotpParams, unix_seconds: u64) -> TotpCode {
    let period = params.period.max(1);
    let counter = unix_seconds / period;
    let remaining_seconds = period - (unix_seconds % period);
    let counter_bytes = counter.to_be_bytes();

    let digest = match params.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(&params.secret).expect("HMAC key");
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(&params.secret).expect("HMAC key");
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(&params.secret).expect("HMAC key");
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((digest[offset] & 0x7f) as u32) << 24
        | (digest[offset + 1] as u32) << 16
        | (digest[offset + 2] as u32) << 8
        | (digest[offset + 3] as u32);
    let modulo = 10u32.pow(params.digits);
    let value = binary % modulo;
    let code = format!("{:0width$}", value, width = params.digits as usize);

    TotpCode {
        code,
        remaining_seconds,
        period,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Official RFC 6238 Appendix B test vectors
    #[test]
    fn rfc6238_sha1_sha256_sha512_vectors() {
        let sha1 = TotpParams {
            secret: b"12345678901234567890".to_vec(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 8,
            period: 30,
            issuer: None,
            account: None,
        };
        assert_eq!(generate_totp_at(&sha1, 59).code, "94287082");
        assert_eq!(generate_totp_at(&sha1, 1111111109).code, "07081804");
        assert_eq!(generate_totp_at(&sha1, 1234567890).code, "89005924");

        let sha256 = TotpParams {
            secret: b"12345678901234567890123456789012".to_vec(),
            algorithm: TotpAlgorithm::Sha256,
            digits: 8,
            period: 30,
            issuer: None,
            account: None,
        };
        assert_eq!(generate_totp_at(&sha256, 59).code, "46119246");

        let sha512 = TotpParams {
            secret: b"1234567890123456789012345678901234567890123456789012345678901234".to_vec(),
            algorithm: TotpAlgorithm::Sha512,
            digits: 8,
            period: 30,
            issuer: None,
            account: None,
        };
        assert_eq!(generate_totp_at(&sha512, 59).code, "90693936");
    }

    #[test]
    fn parses_otpauth_uri() {
        let params = parse_totp_uri(
            "otpauth://totp/GitHub:david%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30",
        )
        .unwrap();
        assert_eq!(params.issuer.as_deref(), Some("GitHub"));
        assert_eq!(params.account.as_deref(), Some("david@example.com"));
        assert_eq!(params.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(params.digits, 6);
        assert_eq!(params.period, 30);
    }
}
