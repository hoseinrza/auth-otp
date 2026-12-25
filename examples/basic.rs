use auth_otp::{AuthConfig, AuthManager, now_unix, totp};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut auth = AuthManager::new(AuthConfig::default())?;
    let now = now_unix();

    auth.register("alice", "correct horse battery staple")?;
    let user = auth.login("alice", "correct horse battery staple", None, now)?;
    println!("logged in as {} (id {})", user.username(), user.id());

    let setup = auth.setup_totp("alice")?;
    println!("add this URI to an authenticator app: {}", setup.uri);

    let setup_code = totp::code(&setup.secret, now, auth.config().totp)?;
    auth.enable_totp("alice", &setup_code, now)?;

    let login_code = totp::code(
        &setup.secret,
        now + auth.config().totp.period(),
        auth.config().totp,
    )?;
    let user = auth.login(
        "alice",
        "correct horse battery staple",
        Some(&login_code),
        now + auth.config().totp.period(),
    )?;
    println!("logged in with OTP as {}", user.username());

    Ok(())
}
