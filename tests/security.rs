use auth_otp::{AuthConfig, AuthError, AuthManager, OneTimeCode, RateLimitConfig, totp};

const PASSWORD: &str = "correct horse battery staple";

fn manager() -> AuthManager {
    AuthManager::new(AuthConfig::default()).unwrap()
}

fn wrong_totp(code: &str) -> String {
    let mut chars: Vec<char> = code.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

#[test]
fn unknown_users_do_not_get_distinct_login_or_disable_errors() {
    let mut auth = manager();
    auth.register("alice", PASSWORD).unwrap();

    assert_eq!(
        auth.login("alice", "wrong password", None, 100).err(),
        Some(AuthError::InvalidCredentials)
    );
    assert_eq!(
        auth.login("nobody", "wrong password", None, 100).err(),
        Some(AuthError::InvalidCredentials)
    );
    assert_eq!(
        auth.disable_totp("alice", "wrong password", 100),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(
        auth.disable_totp("nobody", "wrong password", 100),
        Err(AuthError::InvalidCredentials)
    );
}

#[test]
fn disable_totp_attempts_are_rate_limited_across_spellings() {
    let config = AuthConfig::default().login_limit(RateLimitConfig::new(2, 60).unwrap());
    let mut auth = AuthManager::new(config).unwrap();
    auth.register("alice", PASSWORD).unwrap();

    assert_eq!(
        auth.disable_totp("alice", "wrong password", 100),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(
        auth.disable_totp(" ALICE ", "wrong password", 100),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(
        auth.disable_totp("alice", PASSWORD, 130),
        Err(AuthError::RateLimited {
            retry_after_secs: 30
        })
    );
    assert_eq!(
        auth.disable_totp("alice", PASSWORD, 160),
        Err(AuthError::OtpNotEnabled)
    );
}

#[test]
fn otp_prompts_do_not_consume_otp_attempts() {
    let config = AuthConfig::default().otp_limit(RateLimitConfig::new(2, 60).unwrap());
    let mut auth = AuthManager::new(config).unwrap();
    auth.register("alice", PASSWORD).unwrap();
    let now = 1_700_000_010;
    let setup = auth.setup_totp("alice").unwrap();
    let enable_code = totp::code(&setup.secret, now, auth.config().totp).unwrap();
    auth.enable_totp("alice", &enable_code, now).unwrap();

    for _ in 0..2 {
        assert_eq!(
            auth.login("alice", PASSWORD, None, now + 30).err(),
            Some(AuthError::OtpRequired)
        );
    }

    let login_code = totp::code(&setup.secret, now + 30, auth.config().totp).unwrap();
    let bad_code = wrong_totp(&login_code);

    for _ in 0..2 {
        assert_eq!(
            auth.login("alice", PASSWORD, Some(&bad_code), now + 30)
                .err(),
            Some(AuthError::InvalidOtp)
        );
    }

    assert_eq!(
        auth.login("alice", PASSWORD, Some(&bad_code), now + 30)
            .err(),
        Some(AuthError::RateLimited {
            retry_after_secs: 60
        })
    );

    let fresh_code = totp::code(&setup.secret, now + 90, auth.config().totp).unwrap();
    assert!(
        auth.login("alice", PASSWORD, Some(&fresh_code), now + 90)
            .is_ok()
    );
}

#[test]
fn totp_codes_cannot_be_replayed_or_rolled_back() {
    let mut auth = manager();
    auth.register("alice", PASSWORD).unwrap();
    let now = 1_700_000_010;
    let setup = auth.setup_totp("alice").unwrap();
    let enable_code = totp::code(&setup.secret, now, auth.config().totp).unwrap();
    auth.enable_totp("alice", &enable_code, now).unwrap();

    let next_code = totp::code(&setup.secret, now + 30, auth.config().totp).unwrap();
    auth.login("alice", PASSWORD, Some(&next_code), now + 30)
        .unwrap();

    assert_eq!(
        auth.login("alice", PASSWORD, Some(&next_code), now + 30)
            .err(),
        Some(AuthError::InvalidOtp)
    );

    let current_code = totp::code(&setup.secret, now, auth.config().totp).unwrap();
    assert_ne!(current_code, next_code);
    assert_eq!(
        auth.login("alice", PASSWORD, Some(&current_code), now)
            .err(),
        Some(AuthError::InvalidOtp)
    );
}

#[test]
fn debug_output_does_not_leak_password_hash_or_totp_secrets() {
    let mut auth = manager();
    let user = auth.register("alice", PASSWORD).unwrap();
    let setup = auth.setup_totp("alice").unwrap();

    let user_debug = format!("{user:?}");
    let setup_debug = format!("{setup:?}");

    assert!(user_debug.contains("<redacted>"));
    assert!(!user_debug.contains("argon2"));
    assert!(!user_debug.contains(&setup.secret));
    assert!(setup_debug.contains("<redacted>"));
    assert!(!setup_debug.contains(&setup.secret));
    assert!(!setup_debug.contains(&setup.uri));

    let now = 1_700_000_010;
    let code = totp::code(&setup.secret, now, auth.config().totp).unwrap();
    auth.enable_totp("alice", &code, now).unwrap();
    let logged_in = auth.login("alice", PASSWORD, Some(&code), now).err();
    assert_eq!(logged_in, Some(AuthError::InvalidOtp));

    let user_debug = format!("{:?}", auth.user("alice").unwrap());
    assert!(!user_debug.contains("argon2"));
    assert!(!user_debug.contains(&setup.secret));
}

#[test]
fn one_time_codes_are_single_use_when_consumed() {
    let now = 1_700_000_000;
    let (code, mut otp) = OneTimeCode::issue(now, 300, 6).unwrap();
    let bad_code = wrong_totp(&code);

    assert!(!otp.consume(&bad_code, now).unwrap());
    assert!(otp.verify(&code, now).unwrap());
    assert!(otp.consume(&code, now).unwrap());
    assert!(!otp.consume(&code, now).unwrap());
    assert!(!otp.verify(&code, now).unwrap());
}

#[test]
fn admin_operations_manage_users_totp_and_rate_limits() {
    let config = AuthConfig::default().login_limit(RateLimitConfig::new(1, 60).unwrap());
    let mut auth = AuthManager::new(config).unwrap();
    let now = 1_700_000_010;
    let alice = auth.register("alice", PASSWORD).unwrap();
    let bob = auth.register("bob", PASSWORD).unwrap();

    let users = auth.users();
    assert_eq!(users.len(), 2);
    assert_eq!(users[0].id(), alice.id());
    assert_eq!(users[1].id(), bob.id());

    let setup = auth.setup_totp("alice").unwrap();
    let code = totp::code(&setup.secret, now, auth.config().totp).unwrap();
    auth.enable_totp("alice", &code, now).unwrap();
    auth.reset_totp("alice").unwrap();
    assert!(!auth.user("alice").unwrap().is_otp_enabled());
    assert_eq!(auth.reset_totp("alice"), Err(AuthError::OtpNotEnabled));
    assert_eq!(auth.reset_totp("missing"), Err(AuthError::UserNotFound));

    assert_eq!(
        auth.login("alice", "wrong password", None, now).err(),
        Some(AuthError::InvalidCredentials)
    );
    assert_eq!(
        auth.login("alice", PASSWORD, None, now).err(),
        Some(AuthError::RateLimited {
            retry_after_secs: 60
        })
    );
    auth.unlock("alice").unwrap();
    assert!(auth.login("alice", PASSWORD, None, now).is_ok());
    assert_eq!(auth.unlock("missing"), Err(AuthError::UserNotFound));

    auth.delete_user("bob").unwrap();
    assert_eq!(auth.delete_user("bob"), Err(AuthError::UserNotFound));
    assert_eq!(auth.users().len(), 1);
    assert_eq!(
        auth.login("bob", PASSWORD, None, now).err(),
        Some(AuthError::InvalidCredentials)
    );
}

#[test]
fn invalid_configuration_and_totp_state_errors_are_rejected() {
    assert_eq!(
        AuthManager::new(AuthConfig::new("   ")).err(),
        Some(AuthError::InvalidConfig("issuer must not be empty"))
    );

    let mut auth = manager();
    let now = 1_700_000_010;
    auth.register("alice", PASSWORD).unwrap();

    assert_eq!(
        auth.enable_totp("alice", "123456", now),
        Err(AuthError::OtpNotEnabled)
    );
    assert_eq!(
        auth.disable_totp("alice", PASSWORD, now),
        Err(AuthError::OtpNotEnabled)
    );

    let setup = auth.setup_totp("alice").unwrap();
    let code = totp::code(&setup.secret, now, auth.config().totp).unwrap();
    auth.enable_totp("alice", &code, now).unwrap();

    assert_eq!(auth.setup_totp("alice"), Err(AuthError::OtpAlreadyEnabled));
    assert_eq!(
        auth.enable_totp("alice", &code, now),
        Err(AuthError::OtpAlreadyEnabled)
    );
    assert_eq!(
        auth.disable_totp("alice", "wrong password", now),
        Err(AuthError::InvalidCredentials)
    );
    assert!(auth.disable_totp("alice", PASSWORD, now).is_ok());
    assert_eq!(
        auth.disable_totp("alice", PASSWORD, now),
        Err(AuthError::OtpNotEnabled)
    );
    assert!(!auth.user("alice").unwrap().is_otp_enabled());
}
