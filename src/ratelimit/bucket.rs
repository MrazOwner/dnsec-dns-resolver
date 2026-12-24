//! Token bucket implementation.

use std::time::Instant;

/// A single token bucket keyed by client address.
#[derive(Debug, Clone)]
pub struct Bucket {
    /// Current token count (fractional).
    pub tokens: f64,
    /// Instant of the last refill.
    pub last_refill: Instant,
}

impl Bucket {
    /// Create a full bucket.
    pub fn new(capacity: f64) -> Self {
        Bucket {
            tokens: capacity,
            last_refill: Instant::now(),
        }
    }

    /// Refill tokens based on elapsed time since the last refill.
    ///
    /// `rate` is tokens per second; `capacity` is the maximum tokens.
    pub fn refill(&mut self, rate: f64, capacity: f64, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * rate).min(capacity);
            self.last_refill = now;
        }
    }

    /// Try to consume `cost` tokens. Returns true when allowed.
    pub fn allow(&mut self, cost: f64, rate: f64, capacity: f64, now: Instant) -> bool {
        self.refill(rate, capacity, now);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }

    /// Seconds until at least `cost` tokens are available (0.0 when ready).
    pub fn time_until_ready(&self, cost: f64, rate: f64, capacity: f64, now: Instant) -> f64 {
        let mut tokens = self.tokens;
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        tokens = (tokens + elapsed * rate).min(capacity);
        if tokens >= cost {
            0.0
        } else {
            (cost - tokens) / rate.max(1e-9)
        }
    }

    /// True when the bucket has been idle longer than `idle_ttl`.
    pub fn is_idle(&self, idle_ttl: std::time::Duration, now: Instant) -> bool {
        now.saturating_duration_since(self.last_refill) > idle_ttl
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_burst() {
        let mut b = Bucket::new(3.0);
        assert!(b.allow(1.0, 1.0, 3.0, Instant::now()));
        assert!(b.allow(1.0, 1.0, 3.0, Instant::now()));
        assert!(b.allow(1.0, 1.0, 3.0, Instant::now()));
        assert!(!b.allow(1.0, 1.0, 3.0, Instant::now()));
    }

    #[test]
    fn refills_over_time() {
        let start = Instant::now();
        let mut b = Bucket::new(1.0);
        assert!(b.allow(1.0, 10.0, 1.0, start));
        assert!(!b.allow(1.0, 10.0, 1.0, start));
        let later = start + std::time::Duration::from_millis(150);
        assert!(b.allow(1.0, 10.0, 1.0, later));
    }

    #[test]
    fn caps_at_capacity() {
        let start = Instant::now();
        let mut b = Bucket::new(2.0);
        let later = start + std::time::Duration::from_secs(100);
        b.refill(1.0, 2.0, later);
        assert!((b.tokens - 2.0).abs() < 1e-9);
    }

    #[test]
    fn time_until_ready() {
        let start = Instant::now();
        let mut b = Bucket::new(1.0);
        assert!(b.allow(1.0, 1.0, 1.0, start));
        let wait = b.time_until_ready(1.0, 1.0, 1.0, start);
        assert!(wait > 0.9 && wait < 1.1, "wait was {wait}");
    }
}
