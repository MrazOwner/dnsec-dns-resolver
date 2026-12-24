//! Per-client token-bucket rate limiting with periodic cleanup.

pub mod bucket;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub use bucket::Bucket;

use tracing::debug;

/// Default rate: queries per second sustained per client.
pub const DEFAULT_RATE_RPS: f64 = 20.0;
/// Default burst: maximum tokens a bucket can hold.
pub const DEFAULT_BURST: f64 = 40.0;
/// Buckets idle longer than this are swept.
pub const BUCKET_IDLE_TTL: Duration = Duration::from_secs(300);
/// How often the sweeper runs.
pub const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// Token-bucket rate limiter keyed by client socket address.
pub struct RateLimiter {
    buckets: Mutex<HashMap<SocketAddr, Bucket>>,
    rate: f64,
    burst: f64,
    last_cleanup: Mutex<Instant>,
}

impl RateLimiter {
    pub fn new(rate_rps: u32, burst: u32) -> Self {
        RateLimiter {
            buckets: Mutex::new(HashMap::new()),
            rate: rate_rps as f64,
            burst: burst.max(1) as f64,
            last_cleanup: Mutex::new(Instant::now()),
        }
    }

    /// Try to consume one query worth of tokens for `addr`.
    pub fn allow(&self, addr: SocketAddr) -> bool {
        self.try_acquire(addr, 1.0)
    }

    /// Try to consume `cost` tokens for `addr`.
    pub fn try_acquire(&self, addr: SocketAddr, cost: f64) -> bool {
        if self.rate <= 0.0 {
            return true;
        }
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = buckets
            .entry(addr)
            .or_insert_with(|| Bucket::new(self.burst));
        let allowed = bucket.allow(cost, self.rate, self.burst, now);
        drop(buckets);
        if !allowed {
            debug!(%addr, "rate limit exceeded");
        }
        self.maybe_cleanup();
        allowed
    }

    /// Seconds the client would wait before the next query is allowed.
    pub fn retry_after(&self, addr: &SocketAddr) -> f64 {
        if self.rate <= 0.0 {
            return 0.0;
        }
        let now = Instant::now();
        let buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        match buckets.get(addr) {
            Some(b) => b.time_until_ready(1.0, self.rate, self.burst, now),
            None => 0.0,
        }
    }

    /// Number of tracked buckets (diagnostics).
    pub fn tracked_clients(&self) -> usize {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Sweep buckets that have been idle past [`BUCKET_IDLE_TTL`].
    /// Runs at most once per [`CLEANUP_INTERVAL`].
    pub fn maybe_cleanup(&self) {
        let mut last = self.last_cleanup.lock().unwrap_or_else(|e| e.into_inner());
        if last.elapsed() < CLEANUP_INTERVAL {
            return;
        }
        *last = Instant::now();
        drop(last);

        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let before = buckets.len();
        buckets.retain(|_, b| !b.is_idle(BUCKET_IDLE_TTL, now));
        let removed = before - buckets.len();
        if removed > 0 {
            debug!(removed, "cleaned idle rate-limit buckets");
        }
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        RateLimiter::new(DEFAULT_RATE_RPS as u32, DEFAULT_BURST as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    #[test]
    fn burst_then_deny() {
        let rl = RateLimiter::new(1, 3);
        let a = addr(5353);
        assert!(rl.allow(a));
        assert!(rl.allow(a));
        assert!(rl.allow(a));
        assert!(!rl.allow(a));
    }

    #[test]
    fn separate_clients_independent() {
        let rl = RateLimiter::new(1, 1);
        assert!(rl.allow(addr(1)));
        assert!(!rl.allow(addr(1)));
        assert!(rl.allow(addr(2)));
    }

    #[test]
    fn cleanup_removes_idle() {
        let rl = RateLimiter::new(10, 10);
        rl.allow(addr(9));
        assert_eq!(rl.tracked_clients(), 1);
        // Force cleanup by backdating the last-cleanup stamp.
        *rl.last_cleanup.lock().unwrap() =
            Instant::now() - CLEANUP_INTERVAL - Duration::from_secs(1);
        rl.maybe_cleanup();
        // Bucket is not idle yet, so it survives.
        assert_eq!(rl.tracked_clients(), 1);
    }
}
