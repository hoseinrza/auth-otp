# auth-otp

Username and password authentication for Rust with TOTP, numeric one-time codes, Argon2id hashing, and built-in rate limiting.

## Features

- Password registration and login with Argon2id hashes.
- TOTP two-factor authentication (RFC 6238) with a time skew window, replay protection, and `otpauth://` provisioning URIs.
- Expiring numeric one-time codes for email or SMS delivery.
- Thread-safe fixed-window rate limiting for login and OTP attempts.
- Constant-time OTP comparisons and timing equalization for unknown usernames.

## Add the crate

```toml
[dependencies]
auth-otp = { path = "../auth-otp" }
```

Or copy the `auth-otp` folder into its own repository and publish it to crates.io.

## Quick start

```rust
use auth_otp::{AuthConfig, AuthManager, now_unix, totp};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut auth = AuthManager::new(AuthConfig::default())?;
    let now = now_unix();

    auth.register("alice", "correct horse battery staple")?;
    let user = auth.login("alice", "correct horse battery staple", None, now)?;
    println!("logged in as {} (id {})", user.username(), user.id());

    // Enable TOTP.
    let setup = auth.setup_totp("alice")?;
    println!("Scan this URI in an authenticator app: {}", setup.uri);

    let code = totp::code(&setup.secret, now, auth.config().totp)?;
    auth.enable_totp("alice", &code, now)?;

    // Later logins require a fresh TOTP code.
    let next_code = totp::code(&setup.secret, now + 30, auth.config().totp)?;
    auth.login("alice", "correct horse battery staple", Some(&next_code), now + 30)?;

    Ok(())
}
```

## Pieces of the crate

| Module | Purpose |
| --- | --- |
| `password` | `hash_password`, `verify_password`, `validate_password` |
| `totp` | `generate_secret`, `code`, `verify_step`, `provisioning_uri` |
| `otp` | `OneTimeCode::issue`, `OneTimeCode::verify`, `OneTimeCode::consume`, `generate_numeric_code` |
| `rate_limit` | `RateLimitConfig`, `RateLimiter` |
| `AuthManager` | in-memory user store with register, login, and TOTP flows |

## Rate limiting behavior

- `AuthConfig::default()` allows 5 failed logins per 15 minutes and 5 failed OTP checks per 5 minutes per username.
- Successful login resets the login counter. Successful OTP verification resets the OTP counter.
- `disable_totp` password checks use the login limiter.
- `RateLimiter::hit` checks and records an attempt in one locked step.
- Usernames are normalized before lookup and rate-limit keys are built from the normalized username, so `Alice`, `ALICE`, and ` alice ` share one limit.
- `RateLimiter` uses an in-memory `Mutex<HashMap<..>>`. For multi-process or multi-server deployments, use a shared store such as Redis or a database and keep the same key format.

## OTP notes

- TOTP uses HMAC-SHA1 (the default for authenticator apps), 6 digits, a 30-second period, and ±1 step skew. All are configurable with `TotpConfig`.
- `verify_step` returns the matched step. Store it as `last_used_step` and pass it on the next verification to block code reuse.
- Numeric email/SMS codes are hashed with Argon2id before storage and carry an expiry timestamp.
- `OneTimeCode::verify` is stateless. Call `OneTimeCode::consume` to verify and invalidate the code after a successful check so it cannot be replayed.

## Security notes

- Passwords must be 12 to 128 characters.
- Oversized passwords and OTP codes are rejected before Argon2 hashing.
- One-time codes store their digit count and reject malformed input before hashing.
- Use HTTPS, keep secrets out of logs, and store `User` data in a durable database in production.
- `Debug` output for `User`, `TotpSetup`, and `OneTimeCode` redacts password hashes, TOTP secrets, and code hashes.
- Unknown usernames follow the same error and hashing path as wrong passwords in `login` and `disable_totp`.
- `login` prompts for an OTP without consuming an OTP attempt; only submitted OTP codes count toward the OTP limit.
- The in-memory `AuthManager` is intended for tests, examples, and single-process apps only.

## Tests

```sh
cargo test
```

## License

MIT
