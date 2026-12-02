//! TOTP codes and otpauth parsing.
//!
//! Codes are computed by `totp-rs`. This module normalizes secrets and turns
//! a timestamp into `{code, seconds_remaining}`.

use secrecy::{ExposeSecret, SecretSlice};
use totp_rs::{Algorithm, Builder, Secret, Totp};

/// Hash used for the TOTP HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TotpAlgorithm {
    /// HMAC-SHA1. This is the common default.
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

/// Parameters needed to compute a code. The secret is wiped on drop.
pub struct TotpParams {
    /// Raw HMAC secret.
    pub secret: SecretSlice<u8>,
    /// HMAC algorithm.
    pub algorithm: TotpAlgorithm,
    /// Number of digits, 6 through 8.
    pub digits: u8,
    /// Step length in seconds.
    pub period: u64,
    /// Issuer from an otpauth URL, when one was present.
    pub issuer: Option<String>,
    /// Account name from an otpauth URL. Empty when the secret was typed in.
    pub account: String,
}

/// A code and how many seconds it has left in its step.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct TotpCode {
    /// Zero-padded decimal code.
    pub code: String,
    /// Seconds until the next step, from 1 through the period.
    pub seconds_remaining: u64,
}

impl std::fmt::Debug for TotpCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TotpCode")
            .field("code", &"<redacted>")
            .field("seconds_remaining", &self.seconds_remaining)
            .finish()
    }
}

/// Why a secret or otpauth URL was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TotpParseError {
    /// The secret is not valid Base32 after normalization.
    #[error("the TOTP secret is not valid")]
    Secret,
    /// The otpauth URL could not be parsed.
    #[error("the otpauth link is not valid")]
    Otpauth,
    /// Digits or the period are outside the supported range.
    #[error("the TOTP parameters are not allowed")]
    Parameters,
}

/// Strip spaces, dashes, and padding, then uppercase and check Base32.
///
/// # Errors
///
/// Returns [`TotpParseError::Secret`] when the result is empty or not Base32.
pub fn normalize_totp_secret(input: &str) -> Result<String, TotpParseError> {
    let mut normalized = String::new();
    for character in input.chars() {
        if character.is_ascii_whitespace() || character == '-' || character == '=' {
            continue;
        }
        if !character.is_ascii() {
            return Err(TotpParseError::Secret);
        }
        normalized.push(character.to_ascii_uppercase());
    }
    if normalized.is_empty()
        || data_encoding::BASE32_NOPAD
            .decode(normalized.as_bytes())
            .is_err()
    {
        return Err(TotpParseError::Secret);
    }
    Ok(normalized)
}

/// Build TOTP parameters from a Base32 secret.
///
/// The decoded secret must be at least 80 bits (10 bytes, 16 Base32
/// characters). `digits` must be 6, 7, or 8. `period` must be 15 through 120
/// seconds. `totp-rs` rejects secrets under 128 bits in its strict builder, so
/// the engine is built with `build_noncompliant` after these checks.
///
/// # Errors
///
/// Returns an error when the secret or the parameters are rejected.
pub fn totp_from_base32(
    secret: &str,
    algorithm: TotpAlgorithm,
    digits: u8,
    period: u64,
) -> Result<TotpParams, TotpParseError> {
    check_parameters(digits, period)?;
    let normalized = normalize_totp_secret(secret)?;
    let parsed = Secret::try_from_base32(&normalized).map_err(|_| TotpParseError::Secret)?;
    if parsed.as_bytes().len() < TOTP_SECRET_MIN_BYTES {
        return Err(TotpParseError::Secret);
    }
    let params = TotpParams {
        secret: SecretSlice::from(parsed.as_bytes().to_vec()),
        algorithm,
        digits,
        period,
        issuer: None,
        account: String::new(),
    };
    engine(&params)?;
    Ok(params)
}

/// Parse an `otpauth://totp/...` URL.
///
/// # Errors
///
/// Returns [`TotpParseError::Otpauth`] when the URL is not a supported TOTP link.
pub fn totp_from_otpauth(url: &str) -> Result<TotpParams, TotpParseError> {
    let totp = Totp::from_url_unchecked(url).map_err(|_| TotpParseError::Otpauth)?;
    if totp.secret().as_bytes().len() < TOTP_SECRET_MIN_BYTES {
        return Err(TotpParseError::Secret);
    }
    let algorithm = match totp.algorithm() {
        Algorithm::SHA1 => TotpAlgorithm::Sha1,
        Algorithm::SHA256 => TotpAlgorithm::Sha256,
        Algorithm::SHA512 => TotpAlgorithm::Sha512,
        _ => return Err(TotpParseError::Otpauth),
    };
    let digits = totp.digits();
    let period = totp.step();
    check_parameters(digits, period)?;
    Ok(TotpParams {
        secret: SecretSlice::from(totp.secret().as_bytes().to_vec()),
        algorithm,
        digits,
        period,
        issuer: totp.issuer().map(str::to_owned),
        account: totp.account_name().to_owned(),
    })
}

/// Compute the code for `unix_time` and how many seconds remain in that step.
///
/// # Errors
///
/// Returns an error when the parameters cannot be turned into a TOTP engine.
pub fn totp_code(params: &TotpParams, unix_time: u64) -> Result<TotpCode, TotpParseError> {
    check_parameters(params.digits, params.period)?;
    let code = engine(params)?.generate(unix_time).to_string();
    let elapsed = unix_time % params.period;
    Ok(TotpCode {
        code,
        seconds_remaining: params.period - elapsed,
    })
}

/// Shortest accepted HMAC secret. Sixteen Base32 characters is 80 bits.
pub const TOTP_SECRET_MIN_BYTES: usize = 10;

/// Smallest accepted code length.
pub const TOTP_DIGITS_MIN: u8 = 6;

/// Largest accepted code length.
pub const TOTP_DIGITS_MAX: u8 = 8;

/// Shortest accepted step, in seconds.
pub const TOTP_PERIOD_MIN: u64 = 15;

/// Longest accepted step, in seconds.
pub const TOTP_PERIOD_MAX: u64 = 120;

fn check_parameters(digits: u8, period: u64) -> Result<(), TotpParseError> {
    if !(TOTP_DIGITS_MIN..=TOTP_DIGITS_MAX).contains(&digits)
        || !(TOTP_PERIOD_MIN..=TOTP_PERIOD_MAX).contains(&period)
    {
        Err(TotpParseError::Parameters)
    } else {
        Ok(())
    }
}

fn engine(params: &TotpParams) -> Result<Totp, TotpParseError> {
    let account = if params.account.is_empty() {
        "vault".to_string()
    } else {
        params.account.clone()
    };
    if params.secret.expose_secret().len() < TOTP_SECRET_MIN_BYTES {
        return Err(TotpParseError::Secret);
    }
    Ok(Builder::new()
        .with_secret(params.secret.expose_secret().to_vec())
        .with_algorithm(match params.algorithm {
            TotpAlgorithm::Sha1 => Algorithm::SHA1,
            TotpAlgorithm::Sha256 => Algorithm::SHA256,
            TotpAlgorithm::Sha512 => Algorithm::SHA512,
        })
        .with_digits(params.digits)
        .with_step_duration(params.period)
        .with_account_name(account)
        .with_issuer(params.issuer.clone())
        .build_noncompliant())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    fn rfc_params(secret: &[u8], algorithm: TotpAlgorithm) -> TotpParams {
        TotpParams {
            secret: SecretSlice::from(secret.to_vec()),
            algorithm,
            digits: 8,
            period: 30,
            issuer: None,
            account: String::new(),
        }
    }

    #[test]
    fn rfc6238_vectors() {
        let cases = [
            (59_u64, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        let sha1 = rfc_params(b"12345678901234567890", TotpAlgorithm::Sha1);
        let sha256 = rfc_params(b"12345678901234567890123456789012", TotpAlgorithm::Sha256);
        let sha512 = rfc_params(
            b"1234567890123456789012345678901234567890123456789012345678901234",
            TotpAlgorithm::Sha512,
        );
        for (time, sha1_code, sha256_code, sha512_code) in cases {
            assert_eq!(totp_code(&sha1, time).expect("sha1").code, sha1_code);
            assert_eq!(totp_code(&sha256, time).expect("sha256").code, sha256_code);
            assert_eq!(totp_code(&sha512, time).expect("sha512").code, sha512_code);
            assert_eq!(
                totp_code(&sha1, time).expect("ttl").seconds_remaining,
                30 - (time % 30)
            );
        }
    }

    #[test]
    fn base32_secrets_are_normalized_before_they_are_accepted() {
        let spaced = normalize_totp_secret("jbsw y3dp-ehpk-3pxp").expect("normalize");
        assert_eq!(spaced, "JBSWY3DPEHPK3PXP");
        let padded = normalize_totp_secret("JBSWY3DPEHPK3PXP======").expect("padding");
        assert_eq!(padded, "JBSWY3DPEHPK3PXP");
        assert_eq!(
            normalize_totp_secret("018").err(),
            Some(TotpParseError::Secret)
        );
        assert_eq!(
            normalize_totp_secret("   ").err(),
            Some(TotpParseError::Secret)
        );
        assert_eq!(
            totp_from_base32("JBSWY3DP", TotpAlgorithm::Sha1, 6, 30).err(),
            Some(TotpParseError::Secret)
        );

        let long = "GEZD-GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ";
        let params = totp_from_base32(long, TotpAlgorithm::Sha1, 6, 30).expect("from base32");
        assert_eq!(params.digits, 6);
        assert_eq!(params.period, 30);
        assert!(!params.secret.expose_secret().is_empty());
        assert_eq!(params.secret.expose_secret().len(), 20);
        assert!(totp_from_base32(long, TotpAlgorithm::Sha1, 7, 30).is_ok());
        assert_eq!(
            totp_from_base32(long, TotpAlgorithm::Sha1, 5, 30).err(),
            Some(TotpParseError::Parameters)
        );
        assert_eq!(
            totp_from_base32(long, TotpAlgorithm::Sha1, 9, 30).err(),
            Some(TotpParseError::Parameters)
        );
        assert!(totp_from_base32(long, TotpAlgorithm::Sha1, 8, 15).is_ok());
        assert!(totp_from_base32(long, TotpAlgorithm::Sha1, 8, 120).is_ok());
        assert_eq!(
            totp_from_base32(long, TotpAlgorithm::Sha1, 6, 14).err(),
            Some(TotpParseError::Parameters)
        );
        assert_eq!(
            totp_from_base32(long, TotpAlgorithm::Sha1, 6, 121).err(),
            Some(TotpParseError::Parameters)
        );
    }

    #[test]
    fn eighty_bit_base32_secret_is_accepted() {
        let params =
            totp_from_base32("JBSWY3DPEHPK3PXP", TotpAlgorithm::Sha1, 6, 30).expect("80-bit");
        assert_eq!(params.secret.expose_secret().len(), 10);
        let code = totp_code(&params, 1_234_567_890).expect("code");
        assert_eq!(code.code.len(), 6);
        assert!(code
            .code
            .chars()
            .all(|character| character.is_ascii_digit()));
        let parsed = totp_from_otpauth(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30",
        )
        .expect("otpauth");
        assert_eq!(parsed.secret.expose_secret(), params.secret.expose_secret());
    }

    #[test]
    fn code_changes_on_the_step_boundary() {
        let params = rfc_params(b"12345678901234567890", TotpAlgorithm::Sha1);
        let at_start = totp_code(&params, 30).expect("start");
        let at_end = totp_code(&params, 59).expect("end");
        let at_next = totp_code(&params, 60).expect("next");
        assert_eq!(at_end.code, "94287082");
        assert_eq!(at_start.code, at_end.code);
        assert_ne!(at_end.code, at_next.code);
        assert_eq!(at_start.seconds_remaining, 30);
        assert_eq!(at_end.seconds_remaining, 1);
        assert_eq!(at_next.seconds_remaining, 30);
    }

    #[test]
    fn otpauth_urls_keep_the_issuer_account_and_parameters() {
        let url = "otpauth://totp/ACME:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME&algorithm=SHA256&digits=8&period=45";
        let parsed = totp_from_otpauth(url).expect("otpauth");
        assert_eq!(parsed.account, "alice@example.com");
        assert_eq!(parsed.issuer.as_deref(), Some("ACME"));
        assert_eq!(parsed.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 45);
        let code = totp_code(&parsed, 1_700_000_000).expect("code");
        assert_eq!(code.code.len(), 8);
        assert_eq!(code.seconds_remaining, 45 - (1_700_000_000 % 45));
        let printed = format!("{code:?}");
        assert!(!printed.contains(&code.code));
        assert!(printed.contains("<redacted>"));
        assert_eq!(
            totp_from_otpauth("https://example.com").err(),
            Some(TotpParseError::Otpauth)
        );
    }
}
