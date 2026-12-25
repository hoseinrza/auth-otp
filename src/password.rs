use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};

use crate::error::{AuthError, Result};

pub const MIN_PASSWORD_LEN: usize = 12;
pub const MAX_PASSWORD_LEN: usize = 128;

pub fn validate_password(password: &str) -> Result<()> {
    let length = password.chars().count();

    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&length) {
        return Err(AuthError::WeakPassword);
    }

    Ok(())
}

pub fn hash_password(password: &str) -> Result<String> {
    validate_password(password)?;
    hash_secret(password)
}

pub fn verify_password(password: &str, hash: &str) -> Result<bool> {
    if password.chars().count() > MAX_PASSWORD_LEN {
        return Ok(false);
    }

    let Ok(parsed) = PasswordHash::new(hash) else {
        return Ok(false);
    };

    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

pub(crate) fn hash_secret(secret: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt)?;

    let salt =
        SaltString::encode_b64(&salt).map_err(|error| AuthError::Internal(error.to_string()))?;

    Argon2::default()
        .hash_password(secret.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| AuthError::Internal(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_verifies_a_password() {
        let hash = hash_password("correct horse battery staple").unwrap();

        assert!(hash.starts_with("$argon2id$v=19$"));
        assert!(verify_password("correct horse battery staple", &hash).unwrap());
        assert!(!verify_password("wrong password", &hash).unwrap());
    }

    #[test]
    fn length_limits_count_characters_not_bytes() {
        let password = "پ".repeat(MAX_PASSWORD_LEN);
        let hash = hash_password(&password).unwrap();

        assert!(verify_password(&password, &hash).unwrap());
        assert_eq!(
            hash_password(&"پ".repeat(MAX_PASSWORD_LEN + 1)),
            Err(AuthError::WeakPassword)
        );
    }

    #[test]
    fn rejects_short_and_long_passwords() {
        assert_eq!(hash_password("short"), Err(AuthError::WeakPassword));
        assert_eq!(
            hash_password(&"a".repeat(129)),
            Err(AuthError::WeakPassword)
        );
    }

    #[test]
    fn malformed_hash_never_verifies() {
        assert!(!verify_password("anything", "not-a-password-hash").unwrap());
    }

    #[test]
    fn oversized_input_never_verifies() {
        let hash = hash_password("correct horse battery staple").unwrap();

        assert!(!verify_password(&"a".repeat(129), &hash).unwrap());
    }

    #[test]
    fn hashes_use_a_fresh_salt() {
        let first = hash_password("correct horse battery staple").unwrap();
        let second = hash_password("correct horse battery staple").unwrap();

        assert_ne!(first, second);
    }
}
