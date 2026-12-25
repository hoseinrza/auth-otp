use std::fmt;

#[derive(Clone, PartialEq, Eq)]
pub struct TotpSetup {
    pub secret: String,
    pub uri: String,
}

impl fmt::Debug for TotpSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSetup")
            .field("secret", &"<redacted>")
            .field("uri", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct User {
    pub(crate) id: u64,
    pub(crate) username: String,
    pub(crate) password_hash: String,
    pub(crate) otp_secret: Option<String>,
    pub(crate) otp_enabled: bool,
    pub(crate) last_otp_step: Option<u64>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("otp_secret", &"<redacted>")
            .field("otp_enabled", &self.otp_enabled)
            .field("last_otp_step", &self.last_otp_step)
            .finish()
    }
}

impl User {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn is_otp_enabled(&self) -> bool {
        self.otp_enabled
    }
}
