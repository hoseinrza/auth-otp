use std::collections::HashMap;
use std::sync::OnceLock;

use crate::error::{AuthError, Result};
use crate::password::{hash_password, hash_secret, verify_password};
use crate::rate_limit::{RateLimitConfig, RateLimiter};
use crate::totp::{self, TotpConfig};
use crate::user::{TotpSetup, User};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthConfig {
    pub totp: TotpConfig,
    pub login_limit: RateLimitConfig,
    pub otp_limit: RateLimitConfig,
    pub issuer: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            totp: TotpConfig::default(),
            login_limit: RateLimitConfig::new(5, 15 * 60).expect("default login limit is valid"),
            otp_limit: RateLimitConfig::new(5, 5 * 60).expect("default OTP limit is valid"),
            issuer: "auth-otp".to_owned(),
        }
    }
}

impl AuthConfig {
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            ..Self::default()
        }
    }

    pub fn login_limit(mut self, limit: RateLimitConfig) -> Self {
        self.login_limit = limit;
        self
    }

    pub fn otp_limit(mut self, limit: RateLimitConfig) -> Self {
        self.otp_limit = limit;
        self
    }

    pub fn totp_config(mut self, config: TotpConfig) -> Self {
        self.totp = config;
        self
    }

    fn validate(&self) -> Result<()> {
        if self.issuer.trim().is_empty() {
            return Err(AuthError::InvalidConfig("issuer must not be empty"));
        }

        Ok(())
    }
}

pub struct AuthManager {
    config: AuthConfig,
    users: HashMap<String, User>,
    next_id: u64,
    login_limiter: RateLimiter,
    otp_limiter: RateLimiter,
}

impl AuthManager {
    pub fn new(config: AuthConfig) -> Result<Self> {
        config.validate()?;

        Ok(Self {
            login_limiter: RateLimiter::new(config.login_limit),
            otp_limiter: RateLimiter::new(config.otp_limit),
            config,
            users: HashMap::new(),
            next_id: 1,
        })
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    pub fn register(&mut self, username: &str, password: &str) -> Result<User> {
        let username = normalize_username(username)?;

        if self.users.contains_key(&username) {
            return Err(AuthError::UsernameTaken);
        }

        let password_hash = hash_password(password)?;
        let user = User {
            id: self.next_id,
            username: username.clone(),
            password_hash,
            otp_secret: None,
            otp_enabled: false,
            last_otp_step: None,
        };

        self.next_id = self.next_id.saturating_add(1);
        self.users.insert(username, user.clone());

        Ok(user)
    }

    pub fn user(&self, username: &str) -> Option<&User> {
        normalize_username(username)
            .ok()
            .and_then(|username| self.users.get(&username))
    }

    /// Returns all users ordered by id. Callers must authorize access to this
    /// administrative view before exposing it.
    pub fn users(&self) -> Vec<User> {
        let mut users: Vec<User> = self.users.values().cloned().collect();
        users.sort_by_key(User::id);
        users
    }

    /// Deletes a user and clears their rate-limit counters. Callers must
    /// authorize this administrative operation.
    pub fn delete_user(&mut self, username: &str) -> Result<()> {
        let username = normalize_username(username)?;

        if self.users.remove(&username).is_none() {
            return Err(AuthError::UserNotFound);
        }

        self.clear_limits(&username);
        Ok(())
    }

    /// Disables TOTP and discards any pending secret for a user. Callers must
    /// authorize this administrative operation.
    pub fn reset_totp(&mut self, username: &str) -> Result<()> {
        let username = normalize_username(username)?;
        let user = self
            .users
            .get_mut(&username)
            .ok_or(AuthError::UserNotFound)?;

        if !user.otp_enabled && user.otp_secret.is_none() {
            return Err(AuthError::OtpNotEnabled);
        }

        user.otp_enabled = false;
        user.otp_secret = None;
        user.last_otp_step = None;
        self.otp_limiter.reset(&format!("otp:{username}"));

        Ok(())
    }

    /// Clears login, OTP, and disable-TOTP rate-limit counters for a user.
    /// Callers must authorize this administrative operation.
    pub fn unlock(&mut self, username: &str) -> Result<()> {
        let username = normalize_username(username)?;

        if !self.users.contains_key(&username) {
            return Err(AuthError::UserNotFound);
        }

        self.clear_limits(&username);
        Ok(())
    }

    fn clear_limits(&self, username: &str) {
        self.login_limiter.reset(&format!("login:{username}"));
        self.login_limiter
            .reset(&format!("disable-totp:{username}"));
        self.otp_limiter.reset(&format!("otp:{username}"));
    }

    pub fn login(
        &mut self,
        username: &str,
        password: &str,
        otp_code: Option<&str>,
        now: u64,
    ) -> Result<User> {
        let username = normalize_username(username)?;
        let login_key = format!("login:{username}");

        self.login_limiter.hit(&login_key, now)?;

        let Some(user) = self.users.get(&username).cloned() else {
            let _ = verify_password(password, dummy_hash());
            return Err(AuthError::InvalidCredentials);
        };

        if !verify_password(password, &user.password_hash)? {
            return Err(AuthError::InvalidCredentials);
        }

        self.login_limiter.reset(&login_key);

        if !user.otp_enabled {
            return Ok(user);
        }

        let Some(code) = otp_code else {
            return Err(AuthError::OtpRequired);
        };

        let Some(secret) = user.otp_secret.as_deref() else {
            return Err(AuthError::OtpNotEnabled);
        };

        let otp_key = format!("otp:{username}");
        self.otp_limiter.hit(&otp_key, now)?;

        match totp::verify_step(secret, code, now, user.last_otp_step, self.config.totp)? {
            Some(step) => {
                self.otp_limiter.reset(&otp_key);

                let user = self
                    .users
                    .get_mut(&username)
                    .ok_or(AuthError::UserNotFound)?;
                user.last_otp_step = Some(step);

                Ok(user.clone())
            }
            None => Err(AuthError::InvalidOtp),
        }
    }

    pub fn setup_totp(&mut self, username: &str) -> Result<TotpSetup> {
        let username = normalize_username(username)?;

        let user = self
            .users
            .get_mut(&username)
            .ok_or(AuthError::UserNotFound)?;

        if user.otp_enabled {
            return Err(AuthError::OtpAlreadyEnabled);
        }

        let secret = totp::generate_secret()?;
        let uri =
            totp::provisioning_uri(&self.config.issuer, &username, &secret, self.config.totp)?;

        user.otp_secret = Some(secret.clone());
        user.last_otp_step = None;

        Ok(TotpSetup { secret, uri })
    }

    pub fn enable_totp(&mut self, username: &str, code: &str, now: u64) -> Result<()> {
        let username = normalize_username(username)?;
        let otp_key = format!("otp:{username}");

        let (secret, enabled) = {
            let user = self.users.get(&username).ok_or(AuthError::UserNotFound)?;
            (user.otp_secret.clone(), user.otp_enabled)
        };

        if enabled {
            return Err(AuthError::OtpAlreadyEnabled);
        }

        let secret = secret.ok_or(AuthError::OtpNotEnabled)?;

        self.otp_limiter.hit(&otp_key, now)?;

        match totp::verify_step(&secret, code, now, None, self.config.totp)? {
            Some(step) => {
                let user = self
                    .users
                    .get_mut(&username)
                    .ok_or(AuthError::UserNotFound)?;
                user.otp_enabled = true;
                user.last_otp_step = Some(step);
                self.otp_limiter.reset(&otp_key);

                Ok(())
            }
            None => Err(AuthError::InvalidOtp),
        }
    }

    pub fn disable_totp(&mut self, username: &str, password: &str, now: u64) -> Result<()> {
        let username = normalize_username(username)?;
        let disable_key = format!("disable-totp:{username}");

        self.login_limiter.hit(&disable_key, now)?;

        let Some(user) = self.users.get(&username) else {
            let _ = verify_password(password, dummy_hash());
            return Err(AuthError::InvalidCredentials);
        };

        if !verify_password(password, &user.password_hash)? {
            return Err(AuthError::InvalidCredentials);
        }

        self.login_limiter.reset(&disable_key);

        if !user.otp_enabled {
            return Err(AuthError::OtpNotEnabled);
        }

        let user = self
            .users
            .get_mut(&username)
            .ok_or(AuthError::UserNotFound)?;
        user.otp_enabled = false;
        user.otp_secret = None;
        user.last_otp_step = None;

        Ok(())
    }
}

pub fn normalize_username(username: &str) -> Result<String> {
    let trimmed = username.trim();
    let length = trimmed.chars().count();

    if !(3..=32).contains(&length) {
        return Err(AuthError::InvalidUsername);
    }

    if !trimmed
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-'))
    {
        return Err(AuthError::InvalidUsername);
    }

    Ok(trimmed.to_ascii_lowercase())
}

fn dummy_hash() -> &'static str {
    static DUMMY_HASH: OnceLock<String> = OnceLock::new();

    DUMMY_HASH
        .get_or_init(|| hash_secret("dummy password for timing equalization").unwrap_or_default())
}
