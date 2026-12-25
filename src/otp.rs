use crate::error::{AuthError, Result};
use crate::password::{hash_secret, verify_password};

const MIN_CODE_DIGITS: usize = 4;
const MAX_CODE_DIGITS: usize = 9;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneTimeCode {
    code_hash: String,
    expires_at: u64,
    digits: usize,
}

impl OneTimeCode {
    pub fn issue(now: u64, ttl_secs: u64, digits: usize) -> Result<(String, Self)> {
        if ttl_secs == 0 {
            return Err(AuthError::InvalidConfig("one-time code lifetime must be greater than zero"));
        }

        let code = generate_numeric_code(digits)?;
        let code_hash = hash_secret(&code)?;
        let expires_at = now.saturating_add(ttl_secs);

        Ok((code, Self { code_hash, expires_at, digits }))
    }

    pub fn verify(&self, code: &str, now: u64) -> Result<bool> {
        if now >= self.expires_at {
            return Ok(false);
        }

        if code.len() != self.digits || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Ok(false);
        }

        verify_password(code, &self.code_hash)
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

pub fn generate_numeric_code(digits: usize) -> Result<String> {
    if !(MIN_CODE_DIGITS..=MAX_CODE_DIGITS).contains(&digits) {
        return Err(AuthError::InvalidConfig("one-time code digits must be between 4 and 9"));
    }

    let modulo = 10u64.pow(digits as u32);
    let zone = (u64::from(u32::MAX) + 1) / modulo * modulo;

    loop {
        let mut bytes = [0u8; 4];
        getrandom::getrandom(&mut bytes)?;
        let value = u64::from(u32::from_le_bytes(bytes));

        if value < zone {
            return Ok(format!("{:0width$}", value % modulo, width = digits));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_and_verifies_a_code_before_expiry() {
        let now = 1_700_000_000;
        let (code, otp) = OneTimeCode::issue(now, 300, 6).unwrap();

        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
        assert_eq!(otp.expires_at(), now + 300);
        assert!(otp.verify(&code, now).unwrap());
        assert!(otp.verify(&code, now + 299).unwrap());
        assert!(!otp.verify("000000", now).unwrap());
        assert!(!otp.verify(&code, now + 300).unwrap());
    }

    #[test]
    fn rejects_wrong_length_and_non_digits() {
        let now = 1_700_000_000;
        let (_code, otp) = OneTimeCode::issue(now, 300, 6).unwrap();

        assert!(!otp.verify("12345", now).unwrap());
        assert!(!otp.verify("1234567", now).unwrap());
        assert!(!otp.verify("12345a", now).unwrap());
    }

    #[test]
    fn generated_codes_have_the_requested_length() {
        for digits in 4..=9 {
            let code = generate_numeric_code(digits).unwrap();

            assert_eq!(code.len(), digits);
            assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
        }
    }

    #[test]
    fn rejects_invalid_settings() {
        assert!(generate_numeric_code(3).is_err());
        assert!(generate_numeric_code(10).is_err());
        assert!(OneTimeCode::issue(0, 0, 6).is_err());
    }
}
