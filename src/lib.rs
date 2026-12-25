//! Username and password authentication with TOTP and one-time codes.
//!
//! The crate provides small building blocks:
//!
//! - [`password`] hashes and verifies passwords with Argon2id.
//! - [`totp`] implements RFC 6238 TOTP with replay protection and skew.
//! - [`otp`] issues and verifies expiring numeric one-time codes.
//! - [`rate_limit`] provides a thread-safe fixed-window limiter.
//! - [`AuthManager`] ties user registration, login, OTP, and rate limiting together.
//!
//! ```no_run
//! use auth_otp::{AuthConfig, AuthManager, now_unix};
//!
//! # fn main() -> Result<(), auth_otp::AuthError> {
//! let mut auth = AuthManager::new(AuthConfig::default())?;
//! let now = now_unix();
//!
//! auth.register("alice", "correct horse battery staple")?;
//! let user = auth.login("alice", "correct horse battery staple", None, now)?;
//!
//! assert_eq!(user.username(), "alice");
//! # Ok(())
//! # }
//! ```

pub mod error;
mod auth;
pub mod otp;
pub mod password;
pub mod rate_limit;
pub mod totp;
mod user;

use std::time::{SystemTime, UNIX_EPOCH};

pub use auth::{AuthConfig, AuthManager, normalize_username};
pub use error::{AuthError, Result};
pub use otp::OneTimeCode;
pub use rate_limit::RateLimitConfig;
pub use totp::TotpConfig;
pub use user::{TotpSetup, User};

/// Returns the current Unix timestamp in seconds.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
