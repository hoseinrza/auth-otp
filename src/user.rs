#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpSetup {
    pub secret: String,
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub(crate) id: u64,
    pub(crate) username: String,
    pub(crate) password_hash: String,
    pub(crate) otp_secret: Option<String>,
    pub(crate) otp_enabled: bool,
    pub(crate) last_otp_step: Option<u64>,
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
