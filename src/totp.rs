use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

use crate::error::{AuthError, Result};

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const SECRET_BYTES: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpConfig {
    digits: u32,
    period: u64,
    skew: u32,
}

impl TotpConfig {
    pub fn new(digits: u32, period: u64, skew: u32) -> Result<Self> {
        if !(6..=8).contains(&digits) {
            return Err(AuthError::InvalidConfig(
                "TOTP digits must be between 6 and 8",
            ));
        }

        if period == 0 {
            return Err(AuthError::InvalidConfig(
                "TOTP period must be greater than zero",
            ));
        }

        if skew > 10 {
            return Err(AuthError::InvalidConfig(
                "TOTP skew must be 10 steps or fewer",
            ));
        }

        Ok(Self {
            digits,
            period,
            skew,
        })
    }

    pub fn digits(&self) -> u32 {
        self.digits
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    pub fn skew(&self) -> u32 {
        self.skew
    }
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            digits: 6,
            period: 30,
            skew: 1,
        }
    }
}

pub fn generate_secret() -> Result<String> {
    let mut bytes = [0u8; SECRET_BYTES];
    getrandom::getrandom(&mut bytes)?;

    Ok(encode_base32(&bytes))
}

pub fn encode_base32(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;

        while bits >= 5 {
            bits -= 5;
            output.push(char::from(
                BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize],
            ));
        }

        buffer &= (1u32 << bits) - 1;
    }

    if bits > 0 {
        output.push(char::from(
            BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize],
        ));
    }

    output
}

pub fn decode_base32(secret: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut symbols = 0usize;

    for character in secret.chars() {
        if character.is_whitespace() || character == '-' || character == '=' {
            continue;
        }

        if !character.is_ascii() {
            return Err(AuthError::InvalidTotpSecret);
        }

        let upper = character.to_ascii_uppercase();
        let Some(value) = BASE32_ALPHABET
            .iter()
            .position(|&candidate| candidate == upper as u8)
        else {
            return Err(AuthError::InvalidTotpSecret);
        };

        buffer = (buffer << 5) | value as u32;
        bits += 5;
        symbols += 1;

        if bits >= 8 {
            bits -= 8;
            bytes.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1u32 << bits) - 1;
        }
    }

    if symbols == 0 {
        return Err(AuthError::InvalidTotpSecret);
    }

    if bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0 {
        return Err(AuthError::InvalidTotpSecret);
    }

    if bytes.is_empty() {
        return Err(AuthError::InvalidTotpSecret);
    }

    Ok(bytes)
}

pub fn code(secret: &str, timestamp: u64, config: TotpConfig) -> Result<String> {
    let secret = decode_base32(secret)?;

    hotp(&secret, timestamp / config.period, config.digits)
}

pub fn verify_step(
    secret: &str,
    code: &str,
    timestamp: u64,
    last_used_step: Option<u64>,
    config: TotpConfig,
) -> Result<Option<u64>> {
    if code.len() != config.digits as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(None);
    }

    let secret = decode_base32(secret)?;
    let current_step = timestamp / config.period;
    let mut matched_step = None;

    for offset in -(i64::from(config.skew))..=i64::from(config.skew) {
        let candidate_step = i64::try_from(current_step)
            .unwrap_or(i64::MAX)
            .saturating_add(offset);

        if candidate_step < 0 {
            continue;
        }

        let step = candidate_step as u64;
        let expected = hotp(&secret, step, config.digits)?;

        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            let is_fresh = last_used_step.is_none_or(|last| step > last);

            if is_fresh {
                matched_step = Some(matched_step.map_or(step, |best: u64| best.max(step)));
            }
        }
    }

    Ok(matched_step)
}

pub fn provisioning_uri(
    issuer: &str,
    account: &str,
    secret: &str,
    config: TotpConfig,
) -> Result<String> {
    if issuer.trim().is_empty() || account.trim().is_empty() {
        return Err(AuthError::InvalidConfig(
            "issuer and account must not be empty",
        ));
    }

    let secret = encode_base32(&decode_base32(secret)?);
    let issuer_encoded = percent_encode(issuer.trim());
    let account_encoded = percent_encode(account.trim());

    Ok(format!(
        "otpauth://totp/{issuer_encoded}:{account_encoded}?secret={secret}&issuer={issuer_encoded}&algorithm=SHA1&digits={}&period={}",
        config.digits, config.period
    ))
}

fn hotp(secret: &[u8], counter: u64, digits: u32) -> Result<String> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).map_err(|_| AuthError::InvalidTotpSecret)?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;

    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let modulo = 10u64.pow(digits);
    let value = u64::from(binary) % modulo;

    Ok(format!("{value:0width$}", width = digits as usize))
}

fn percent_encode(value: &str) -> String {
    let mut output = String::with_capacity(value.len());

    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            output.push(char::from(byte));
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc_secret() -> String {
        encode_base32(b"12345678901234567890")
    }

    #[test]
    fn base32_round_trips() {
        let encoded = rfc_secret();

        assert_eq!(encoded, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(decode_base32(&encoded).unwrap(), b"12345678901234567890");
        assert_eq!(
            decode_base32("gezd gnbv-gy3tqojq gezdgnbvgy3tqojq==").unwrap(),
            b"12345678901234567890"
        );
    }

    #[test]
    fn base32_rejects_bad_input() {
        assert_eq!(decode_base32(""), Err(AuthError::InvalidTotpSecret));
        assert_eq!(
            decode_base32("not base32!"),
            Err(AuthError::InvalidTotpSecret)
        );
        assert_eq!(decode_base32("no!"), Err(AuthError::InvalidTotpSecret));
        // Non-ASCII characters must not be truncated into valid ASCII symbols.
        assert_eq!(decode_base32("\u{0141}"), Err(AuthError::InvalidTotpSecret));
        assert_eq!(decode_base32("é"), Err(AuthError::InvalidTotpSecret));
        // Secrets that decode to zero bytes are invalid.
        assert_eq!(decode_base32("A"), Err(AuthError::InvalidTotpSecret));
        assert_eq!(decode_base32("===="), Err(AuthError::InvalidTotpSecret));
    }

    #[test]
    fn generated_secrets_are_random_160_bit_values() {
        let first = generate_secret().unwrap();
        let second = generate_secret().unwrap();

        assert_eq!(decode_base32(&first).unwrap().len(), SECRET_BYTES);
        assert_eq!(decode_base32(&second).unwrap().len(), SECRET_BYTES);
        assert_ne!(first, second);
    }

    #[test]
    fn matches_rfc_6238_vectors() {
        let secret = rfc_secret();
        let config = TotpConfig::new(8, 30, 1).unwrap();

        let vectors = [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];

        for (timestamp, expected) in vectors {
            assert_eq!(code(&secret, timestamp, config).unwrap(), expected);
        }
    }

    #[test]
    fn verifies_with_window_and_blocks_replay() {
        let secret = generate_secret().unwrap();
        let config = TotpConfig::default();
        let now = 1_700_000_000;
        let next = code(&secret, now + config.period, config).unwrap();

        let step = verify_step(&secret, &next, now, None, config)
            .unwrap()
            .unwrap();
        assert_eq!(step, (now + config.period) / config.period);

        assert_eq!(
            verify_step(&secret, &next, now, Some(step), config).unwrap(),
            None
        );
    }

    #[test]
    fn rejects_codes_outside_the_window() {
        let secret = generate_secret().unwrap();
        let config = TotpConfig::default();
        let now = 1_700_000_000;
        let old = code(&secret, now - config.period * 3, config).unwrap();

        assert_eq!(verify_step(&secret, &old, now, None, config).unwrap(), None);
    }

    #[test]
    fn accepts_codes_within_the_skew_window() {
        let secret = generate_secret().unwrap();
        let config = TotpConfig::default();
        let now = 1_700_000_010;

        let previous = code(&secret, now - config.period, config).unwrap();
        let next = code(&secret, now + config.period, config).unwrap();
        let too_old = code(&secret, now - config.period * 2, config).unwrap();

        assert!(
            verify_step(&secret, &previous, now, None, config)
                .unwrap()
                .is_some()
        );
        assert!(
            verify_step(&secret, &next, now, None, config)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            verify_step(&secret, &too_old, now, None, config).unwrap(),
            None
        );
    }

    #[test]
    fn blocks_rollback_after_using_a_future_step() {
        let secret = generate_secret().unwrap();
        let config = TotpConfig::default();
        let now = 1_700_000_010;
        let future = code(&secret, now + config.period, config).unwrap();
        let current = code(&secret, now, config).unwrap();

        let step = verify_step(&secret, &future, now, None, config)
            .unwrap()
            .unwrap();

        assert_eq!(
            verify_step(&secret, &future, now, Some(step), config).unwrap(),
            None
        );
        assert_eq!(
            verify_step(&secret, &current, now, Some(step), config).unwrap(),
            None
        );
    }

    #[test]
    fn rejects_malformed_codes() {
        let secret = generate_secret().unwrap();
        let config = TotpConfig::default();

        assert_eq!(
            verify_step(&secret, "abcdef", 0, None, config).unwrap(),
            None
        );
        assert_eq!(
            verify_step(&secret, "12345", 0, None, config).unwrap(),
            None
        );
        assert_eq!(
            verify_step(&secret, "1234567", 0, None, config).unwrap(),
            None
        );
    }

    #[test]
    fn builds_a_provisioning_uri() {
        let uri = provisioning_uri(
            "My App",
            "alice@example.com",
            &rfc_secret(),
            TotpConfig::default(),
        )
        .unwrap();

        assert!(uri.starts_with("otpauth://totp/My%20App:alice%40example.com?"));
        assert!(uri.contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        assert!(uri.contains("issuer=My%20App"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("period=30"));
    }

    #[test]
    fn validates_config() {
        assert!(TotpConfig::new(5, 30, 1).is_err());
        assert!(TotpConfig::new(9, 30, 1).is_err());
        assert!(TotpConfig::new(6, 0, 1).is_err());
        assert!(TotpConfig::new(6, 30, 11).is_err());
    }
}
