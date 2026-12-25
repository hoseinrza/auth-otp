use std::fmt;

pub type Result<T> = std::result::Result<T, AuthError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidUsername,
    WeakPassword,
    UsernameTaken,
    UserNotFound,
    InvalidCredentials,
    OtpRequired,
    InvalidOtp,
    OtpAlreadyEnabled,
    OtpNotEnabled,
    RateLimited { retry_after_secs: u64 },
    InvalidTotpSecret,
    InvalidConfig(&'static str),
    Internal(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUsername => {
                f.write_str("username must be 3 to 32 ASCII letters, digits, '.', '_' or '-'")
            }
            Self::WeakPassword => f.write_str("password must be 12 to 128 characters"),
            Self::UsernameTaken => f.write_str("username is already taken"),
            Self::UserNotFound => f.write_str("user not found"),
            Self::InvalidCredentials => f.write_str("invalid username or password"),
            Self::OtpRequired => f.write_str("a one-time password is required"),
            Self::InvalidOtp => f.write_str("invalid or already used one-time password"),
            Self::OtpAlreadyEnabled => f.write_str("two-factor authentication is already enabled"),
            Self::OtpNotEnabled => f.write_str("two-factor authentication is not set up"),
            Self::RateLimited { retry_after_secs } => {
                write!(
                    f,
                    "too many attempts; try again in {retry_after_secs} seconds"
                )
            }
            Self::InvalidTotpSecret => f.write_str("invalid TOTP secret"),
            Self::InvalidConfig(message) => write!(f, "invalid configuration: {message}"),
            Self::Internal(message) => write!(f, "internal authentication error: {message}"),
        }
    }
}

impl std::error::Error for AuthError {}

impl From<getrandom::Error> for AuthError {
    fn from(error: getrandom::Error) -> Self {
        Self::Internal(error.to_string())
    }
}
