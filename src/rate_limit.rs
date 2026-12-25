use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use crate::error::{AuthError, Result};

const PRUNE_THRESHOLD: usize = 1024;
const MAX_TRACKED_KEYS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    max_attempts: u32,
    window_secs: u64,
}

impl RateLimitConfig {
    pub fn new(max_attempts: u32, window_secs: u64) -> Result<Self> {
        if max_attempts == 0 {
            return Err(AuthError::InvalidConfig(
                "rate limit max attempts must be greater than zero",
            ));
        }

        if window_secs == 0 {
            return Err(AuthError::InvalidConfig(
                "rate limit window must be greater than zero",
            ));
        }

        Ok(Self {
            max_attempts,
            window_secs,
        })
    }

    pub fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    window_start: u64,
    attempts: u32,
}

pub struct RateLimiter {
    config: RateLimitConfig,
    entries: Mutex<HashMap<String, Entry>>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> RateLimitConfig {
        self.config
    }

    pub fn check(&self, key: &str, now: u64) -> Result<()> {
        let mut entries = self.entries();

        let Some(entry) = entries.get(key).copied() else {
            return Ok(());
        };

        if self.is_expired(entry, now) {
            entries.remove(key);
            return Ok(());
        }

        if entry.attempts >= self.config.max_attempts {
            return Err(AuthError::RateLimited {
                retry_after_secs: self.retry_after(entry, now),
            });
        }

        Ok(())
    }

    pub fn hit(&self, key: &str, now: u64) -> Result<()> {
        let mut entries = self.entries();

        if !entries.contains_key(key) {
            self.evict_if_needed(&mut entries, now);
        }

        let entry = entries.entry(key.to_owned()).or_insert(Entry {
            window_start: now,
            attempts: 0,
        });

        if self.is_expired(*entry, now) {
            entry.window_start = now;
            entry.attempts = 0;
        }

        if entry.attempts >= self.config.max_attempts {
            return Err(AuthError::RateLimited {
                retry_after_secs: self.retry_after(*entry, now),
            });
        }

        entry.attempts = entry.attempts.saturating_add(1);

        if entries.len() > PRUNE_THRESHOLD {
            entries.retain(|_, entry| !self.is_expired(*entry, now));
        }

        Ok(())
    }

    pub fn record_failure(&self, key: &str, now: u64) -> u32 {
        let mut entries = self.entries();

        if !entries.contains_key(key) {
            self.evict_if_needed(&mut entries, now);
        }

        let attempts = {
            let entry = entries.entry(key.to_owned()).or_insert(Entry {
                window_start: now,
                attempts: 0,
            });

            if self.is_expired(*entry, now) {
                entry.window_start = now;
                entry.attempts = 0;
            }

            entry.attempts = entry.attempts.saturating_add(1);
            entry.attempts
        };

        if entries.len() > PRUNE_THRESHOLD {
            entries.retain(|_, entry| !self.is_expired(*entry, now));
        }

        attempts
    }

    pub fn reset(&self, key: &str) {
        self.entries().remove(key);
    }

    pub fn attempts(&self, key: &str, now: u64) -> u32 {
        self.entries()
            .get(key)
            .copied()
            .filter(|entry| !self.is_expired(*entry, now))
            .map_or(0, |entry| entry.attempts)
    }

    pub fn remaining(&self, key: &str, now: u64) -> u32 {
        self.config
            .max_attempts
            .saturating_sub(self.attempts(key, now))
    }

    pub fn prune(&self, now: u64) {
        self.entries()
            .retain(|_, entry| !self.is_expired(*entry, now));
    }

    pub fn tracked_keys(&self, now: u64) -> usize {
        let mut entries = self.entries();
        entries.retain(|_, entry| !self.is_expired(*entry, now));
        entries.len()
    }

    fn evict_if_needed(&self, entries: &mut HashMap<String, Entry>, now: u64) {
        if entries.len() < MAX_TRACKED_KEYS {
            return;
        }

        entries.retain(|_, entry| !self.is_expired(*entry, now));

        if entries.len() < MAX_TRACKED_KEYS {
            return;
        }

        if let Some(key) = entries
            .iter()
            .min_by_key(|(_, entry)| entry.window_start)
            .map(|(key, _)| key.clone())
        {
            entries.remove(&key);
        }
    }

    fn is_expired(&self, entry: Entry, now: u64) -> bool {
        now >= entry.window_start.saturating_add(self.config.window_secs)
    }

    fn retry_after(&self, entry: Entry, now: u64) -> u64 {
        entry
            .window_start
            .saturating_add(self.config.window_secs)
            .saturating_sub(now)
            .max(1)
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_max_attempts_and_recovers_after_window() {
        let limiter = RateLimiter::new(RateLimitConfig::new(3, 60).unwrap());
        let now = 1_000;

        assert!(limiter.check("login:alice", now).is_ok());

        for _ in 0..3 {
            limiter.record_failure("login:alice", now);
        }

        assert_eq!(
            limiter.check("login:alice", now),
            Err(AuthError::RateLimited {
                retry_after_secs: 60
            })
        );
        assert_eq!(limiter.remaining("login:alice", now), 0);
        assert_eq!(
            limiter.check("login:alice", now + 30),
            Err(AuthError::RateLimited {
                retry_after_secs: 30
            })
        );
        assert!(limiter.check("login:alice", now + 60).is_ok());
        assert_eq!(limiter.attempts("login:alice", now + 60), 0);
        assert_eq!(limiter.remaining("login:alice", now + 60), 3);
    }

    #[test]
    fn hit_counts_and_blocks_atomically() {
        let limiter = RateLimiter::new(RateLimitConfig::new(2, 60).unwrap());
        let now = 1_000;

        assert!(limiter.hit("login:alice", now).is_ok());
        assert!(limiter.hit("login:alice", now).is_ok());
        assert_eq!(
            limiter.hit("login:alice", now),
            Err(AuthError::RateLimited {
                retry_after_secs: 60
            })
        );
        assert_eq!(limiter.attempts("login:alice", now), 2);
    }

    #[test]
    fn keys_are_independent() {
        let limiter = RateLimiter::new(RateLimitConfig::new(1, 60).unwrap());

        limiter.record_failure("login:alice", 100);

        assert!(limiter.check("login:alice", 100).is_err());
        assert!(limiter.check("login:bob", 100).is_ok());
    }

    #[test]
    fn reset_clears_attempts() {
        let limiter = RateLimiter::new(RateLimitConfig::new(1, 60).unwrap());

        limiter.record_failure("login:alice", 100);
        limiter.reset("login:alice");

        assert!(limiter.check("login:alice", 100).is_ok());
        assert_eq!(limiter.attempts("login:alice", 100), 0);
    }

    #[test]
    fn new_window_starts_after_expiry() {
        let limiter = RateLimiter::new(RateLimitConfig::new(2, 60).unwrap());

        limiter.record_failure("login:alice", 100);
        limiter.record_failure("login:alice", 130);

        assert_eq!(limiter.attempts("login:alice", 130), 2);
        assert!(limiter.check("login:alice", 160).is_ok());

        limiter.record_failure("login:alice", 160);

        assert_eq!(limiter.attempts("login:alice", 160), 1);
    }

    #[test]
    fn pruning_removes_expired_keys() {
        let limiter = RateLimiter::new(RateLimitConfig::new(5, 60).unwrap());

        limiter.record_failure("login:alice", 100);
        limiter.record_failure("login:bob", 130);

        assert_eq!(limiter.tracked_keys(130), 2);
        assert_eq!(limiter.tracked_keys(160), 1);
        assert_eq!(limiter.tracked_keys(190), 0);
    }

    #[test]
    fn validates_config() {
        assert!(RateLimitConfig::new(0, 60).is_err());
        assert!(RateLimitConfig::new(5, 0).is_err());
    }

    #[test]
    fn concurrent_hits_are_counted_atomically() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let limiter = Arc::new(RateLimiter::new(RateLimitConfig::new(10, 60).unwrap()));
        let barrier = Arc::new(Barrier::new(20));
        let handles: Vec<_> = (0..20)
            .map(|_| {
                let limiter = Arc::clone(&limiter);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    limiter.hit("login:alice", 100).is_ok()
                })
            })
            .collect();

        let mut allowed = 0;
        for handle in handles {
            if handle.join().unwrap() {
                allowed += 1;
            }
        }

        assert_eq!(allowed, 10);
        assert_eq!(limiter.attempts("login:alice", 100), 10);
    }

    #[test]
    fn tracked_keys_are_bounded_under_a_key_flood() {
        let limiter = RateLimiter::new(RateLimitConfig::new(5, 60).unwrap());
        let total = MAX_TRACKED_KEYS + 100;

        for index in 0..total {
            limiter.hit(&format!("key:{index}"), 100).unwrap();
        }

        assert_eq!(limiter.tracked_keys(100), MAX_TRACKED_KEYS);
        assert_eq!(limiter.attempts(&format!("key:{}", total - 1), 100), 1);
    }
}
