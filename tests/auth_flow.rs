use auth_otp::{AuthConfig, AuthError, AuthManager, RateLimitConfig, totp};

fn manager() -> AuthManager {
    AuthManager::new(AuthConfig::default()).unwrap()
}

#[test]
fn registers_and_logs_in_with_password() {
    let mut auth = manager();

    let user = auth
        .register(" Alice ", "correct horse battery staple")
        .unwrap();
    assert_eq!(user.username(), "alice");

    assert_eq!(
        auth.register("ALICE", "another long enough password").err(),
        Some(AuthError::UsernameTaken)
    );

    let logged_in = auth
        .login("alice", "correct horse battery staple", None, 100)
        .unwrap();
    assert_eq!(logged_in.id(), user.id());
}

#[test]
fn rejects_bad_credentials_and_limits_attempts() {
    let config = AuthConfig::default().login_limit(RateLimitConfig::new(3, 60).unwrap());
    let mut auth = AuthManager::new(config).unwrap();
    auth.register("alice", "correct horse battery staple")
        .unwrap();

    for _ in 0..3 {
        assert_eq!(
            auth.login("alice", "wrong password", None, 100).err(),
            Some(AuthError::InvalidCredentials)
        );
    }

    assert_eq!(
        auth.login("alice", "correct horse battery staple", None, 130)
            .err(),
        Some(AuthError::RateLimited {
            retry_after_secs: 30
        })
    );
    assert!(
        auth.login("alice", "correct horse battery staple", None, 160)
            .is_ok()
    );
}

#[test]
fn resets_the_login_limit_after_success() {
    let config = AuthConfig::default().login_limit(RateLimitConfig::new(2, 60).unwrap());
    let mut auth = AuthManager::new(config).unwrap();
    auth.register("alice", "correct horse battery staple")
        .unwrap();

    assert!(auth.login("alice", "wrong password", None, 100).is_err());
    assert!(
        auth.login("alice", "correct horse battery staple", None, 100)
            .is_ok()
    );
    assert!(auth.login("alice", "wrong password", None, 100).is_err());
    assert!(auth.login("alice", "wrong password", None, 100).is_err());
}

#[test]
fn rate_limit_is_shared_across_username_spellings() {
    let config = AuthConfig::default().login_limit(RateLimitConfig::new(1, 60).unwrap());
    let mut auth = AuthManager::new(config).unwrap();
    auth.register("alice", "correct horse battery staple")
        .unwrap();

    assert!(auth.login("ALICE", "wrong password", None, 100).is_err());

    assert_eq!(
        auth.login(" alice ", "correct horse battery staple", None, 100)
            .err(),
        Some(AuthError::RateLimited {
            retry_after_secs: 60
        })
    );
}

#[test]
fn sets_up_enables_and_logs_in_with_totp() {
    let mut auth = manager();
    auth.register("alice", "correct horse battery staple")
        .unwrap();
    let now = 1_700_000_000;

    let setup = auth.setup_totp("alice").unwrap();
    assert!(setup.uri.starts_with("otpauth://totp/auth-otp:alice?"));

    let code = totp::code(&setup.secret, now, auth.config().totp).unwrap();
    auth.enable_totp("alice", &code, now).unwrap();
    assert!(auth.user("alice").unwrap().is_otp_enabled());

    assert_eq!(
        auth.login("alice", "correct horse battery staple", None, now)
            .err(),
        Some(AuthError::OtpRequired)
    );

    let login_code = totp::code(&setup.secret, now + 30, auth.config().totp).unwrap();
    assert!(
        auth.login(
            "alice",
            "correct horse battery staple",
            Some(&login_code),
            now + 30
        )
        .is_ok()
    );

    assert_eq!(
        auth.login(
            "alice",
            "correct horse battery staple",
            Some(&login_code),
            now + 30
        )
        .err(),
        Some(AuthError::InvalidOtp)
    );
}

#[test]
fn limits_wrong_otp_codes() {
    let config = AuthConfig::default().otp_limit(RateLimitConfig::new(2, 60).unwrap());
    let mut auth = AuthManager::new(config).unwrap();
    auth.register("alice", "correct horse battery staple")
        .unwrap();
    let now = 1_700_000_000;

    let setup = auth.setup_totp("alice").unwrap();
    let code = totp::code(&setup.secret, now, auth.config().totp).unwrap();
    auth.enable_totp("alice", &code, now).unwrap();

    for _ in 0..2 {
        assert_eq!(
            auth.login(
                "alice",
                "correct horse battery staple",
                Some("000000"),
                now + 30
            )
            .err(),
            Some(AuthError::InvalidOtp)
        );
    }

    assert_eq!(
        auth.login(
            "alice",
            "correct horse battery staple",
            Some("000000"),
            now + 30
        )
        .err(),
        Some(AuthError::RateLimited {
            retry_after_secs: 60
        })
    );
}

#[test]
fn disabling_totp_requires_the_password() {
    let mut auth = manager();
    auth.register("alice", "correct horse battery staple")
        .unwrap();
    let now = 1_700_000_000;

    let setup = auth.setup_totp("alice").unwrap();
    let code = totp::code(&setup.secret, now, auth.config().totp).unwrap();
    auth.enable_totp("alice", &code, now).unwrap();

    assert_eq!(
        auth.disable_totp("alice", "wrong password", 1_700_000_000),
        Err(AuthError::InvalidCredentials)
    );
    assert!(auth.user("alice").unwrap().is_otp_enabled());

    auth.disable_totp("alice", "correct horse battery staple", 1_700_000_000)
        .unwrap();
    assert!(!auth.user("alice").unwrap().is_otp_enabled());
    assert!(
        auth.login("alice", "correct horse battery staple", None, now)
            .is_ok()
    );
}

#[test]
fn validation_errors_cover_usernames_and_passwords() {
    let mut auth = manager();

    assert_eq!(
        auth.register("ab", "correct horse battery staple"),
        Err(AuthError::InvalidUsername)
    );
    assert_eq!(
        auth.register("bad name", "correct horse battery staple"),
        Err(AuthError::InvalidUsername)
    );
    assert_eq!(
        auth.register("alice", "short"),
        Err(AuthError::WeakPassword)
    );
    assert_eq!(
        auth.login("missing", "correct horse battery staple", None, 0)
            .err(),
        Some(AuthError::InvalidCredentials)
    );
    assert_eq!(auth.setup_totp("missing"), Err(AuthError::UserNotFound));
}
