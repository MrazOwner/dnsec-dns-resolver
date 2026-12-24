//! Per-upstream health tracking: consecutive-failure counting with a
//! circuit breaker, exponential-backoff cooldown and half-open probe
//! semantics (failure counters decay when the cooldown expires).

use std::time::{Duration, Instant};

use tracing::{info, warn};

/// Whether an upstream currently accepts queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    Healthy,
    /// Tripped after too many consecutive failures; stays out until the
    /// cooldown elapses.
    Unhealthy,
}

/// Mutable health state for one upstream.
#[derive(Debug, Clone)]
pub struct Health {
    consecutive_failures: u32,
    unhealthy_until: Option<Instant>,
    /// Cooldown expired: the next attempt is a half-open probe. Success
    /// resets the counter; failure re-escalates from the base cooldown
    /// instead of the accumulated exponential cap.
    half_open: bool,
    /// When the most recent failure was recorded (probe ordering when all
    /// breakers are open).
    last_failure: Option<Instant>,
    total_successes: u64,
    total_failures: u64,
}

impl Health {
    pub fn new() -> Self {
        Self {
            consecutive_failures: 0,
            unhealthy_until: None,
            half_open: false,
            last_failure: None,
            total_successes: 0,
            total_failures: 0,
        }
    }

    /// Current status relative to `now`.
    pub fn status(&self, now: Instant) -> HealthStatus {
        match self.unhealthy_until {
            Some(until) if now < until => HealthStatus::Unhealthy,
            _ => HealthStatus::Healthy,
        }
    }

    /// True when the upstream may be tried at `now`.
    pub fn is_available(&self, now: Instant) -> bool {
        self.status(now) == HealthStatus::Healthy
    }

    /// Availability check that applies half-open decay: when the cooldown
    /// has expired the breaker closes and the upstream becomes half-open,
    /// so the next attempt is a probe whose outcome decays or re-escalates
    /// the failure counter (see [`Health::record_failure`]).
    pub fn check_available(&mut self, now: Instant) -> bool {
        if let Some(until) = self.unhealthy_until {
            if now >= until {
                self.unhealthy_until = None;
                self.half_open = true;
            }
        }
        self.unhealthy_until.is_none()
    }

    /// Instant of the most recent failure, if any was recorded.
    pub fn last_failure_at(&self) -> Option<Instant> {
        self.last_failure
    }

    /// Remaining cooldown, if the breaker is open.
    pub fn retry_in(&self, now: Instant) -> Option<Duration> {
        self.unhealthy_until
            .map(|until| until.saturating_duration_since(now))
    }

    /// Number of consecutive failures currently recorded.
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Record a successful exchange: resets the breaker, the half-open
    /// probe flag and the failure count.
    pub fn record_success(&mut self) {
        let was_tripped =
            self.unhealthy_until.is_some() || self.half_open || self.consecutive_failures > 0;
        self.consecutive_failures = 0;
        self.unhealthy_until = None;
        self.half_open = false;
        self.total_successes += 1;
        if was_tripped {
            info!("upstream recovered after failures");
        }
    }

    /// Record a failed exchange.
    ///
    /// Once `threshold` consecutive failures are reached the breaker opens
    /// for `base_cooldown`, doubling per additional failure up to
    /// `max_cooldown` (exponential backoff). When the breaker is half-open
    /// (cooldown expired, probe attempted), a probe failure re-escalates
    /// from the base cooldown with the counter decayed to the threshold,
    /// so a flapping upstream cannot compound 30s -> 60s -> ... -> 600s.
    pub fn record_failure(
        &mut self,
        name: &str,
        threshold: u32,
        base_cooldown: Duration,
        max_cooldown: Duration,
        now: Instant,
    ) {
        self.total_failures += 1;
        self.last_failure = Some(now);
        let threshold = threshold.max(1);

        if self.half_open {
            // Half-open probe failed: re-open from the base cooldown with a
            // decayed counter instead of the accumulated escalation.
            self.half_open = false;
            self.consecutive_failures = threshold;
            let until = now + base_cooldown;
            let already_open = self.unhealthy_until.is_some_and(|u| u >= until);
            self.unhealthy_until = Some(until);
            if !already_open {
                warn!(
                    upstream = name,
                    consecutive_failures = self.consecutive_failures,
                    cooldown_secs = base_cooldown.as_secs(),
                    "half-open probe failed; breaker re-opened from base cooldown"
                );
            }
            return;
        }

        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures < threshold {
            return;
        }

        // Exponential backoff: base * 2^(failures - threshold), capped.
        let exponent = (self.consecutive_failures - threshold).min(16);
        let multiplier = 1u64 << exponent;
        let cooldown = base_cooldown
            .saturating_mul(multiplier as u32)
            .min(max_cooldown)
            .max(base_cooldown);
        let until = now + cooldown;

        let already_open = self.unhealthy_until.is_some_and(|u| u >= until);
        self.unhealthy_until = Some(until);
        if !already_open {
            warn!(
                upstream = name,
                consecutive_failures = self.consecutive_failures,
                cooldown_secs = cooldown.as_secs(),
                "upstream marked unhealthy (circuit breaker open)"
            );
        }
    }

    /// Force the breaker closed (e.g. after config reload or manual reset).
    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.unhealthy_until = None;
        self.half_open = false;
    }
}

impl Default for Health {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_by_default() {
        let h = Health::new();
        assert_eq!(h.status(Instant::now()), HealthStatus::Healthy);
        assert!(h.is_available(Instant::now()));
        assert_eq!(h.retry_in(Instant::now()), None);
    }

    #[test]
    fn breaker_opens_at_threshold() {
        let mut h = Health::new();
        let now = Instant::now();
        let base = Duration::from_secs(30);
        h.record_failure("u1", 3, base, Duration::from_secs(600), now);
        h.record_failure("u1", 3, base, Duration::from_secs(600), now);
        assert!(h.is_available(now), "below threshold stays healthy");
        h.record_failure("u1", 3, base, Duration::from_secs(600), now);
        assert_eq!(h.status(now), HealthStatus::Unhealthy);
        assert!(!h.is_available(now));
        assert!(h.retry_in(now).unwrap() > Duration::ZERO);
    }

    #[test]
    fn cooldown_expires_and_success_resets() {
        let mut h = Health::new();
        let now = Instant::now();
        let base = Duration::from_secs(1);
        for _ in 0..3 {
            h.record_failure("u1", 3, base, Duration::from_secs(60), now);
        }
        let later = now + Duration::from_secs(2);
        assert!(h.is_available(later), "cooldown elapsed");
        h.record_success();
        assert_eq!(h.consecutive_failures(), 0);
        assert!(h.is_available(later));
    }

    #[test]
    fn backoff_grows_exponentially_and_caps() {
        let mut h = Health::new();
        let now = Instant::now();
        let base = Duration::from_secs(10);
        let max = Duration::from_secs(40);
        // 3rd failure -> 10s, 4th -> 20s, 5th -> 40s (cap), 6th -> 40s.
        for _ in 0..3 {
            h.record_failure("u1", 3, base, max, now);
        }
        assert_eq!(h.retry_in(now).unwrap(), Duration::from_secs(10));
        h.record_failure("u1", 3, base, max, now);
        assert_eq!(h.retry_in(now).unwrap(), Duration::from_secs(20));
        h.record_failure("u1", 3, base, max, now);
        assert_eq!(h.retry_in(now).unwrap(), Duration::from_secs(40));
        h.record_failure("u1", 3, base, max, now);
        assert_eq!(h.retry_in(now).unwrap(), Duration::from_secs(40));
    }

    #[test]
    fn failure_below_threshold_does_not_trip() {
        let mut h = Health::new();
        let now = Instant::now();
        h.record_failure(
            "u1",
            5,
            Duration::from_secs(30),
            Duration::from_secs(300),
            now,
        );
        h.record_failure(
            "u1",
            5,
            Duration::from_secs(30),
            Duration::from_secs(300),
            now,
        );
        assert_eq!(h.status(now), HealthStatus::Healthy);
        assert_eq!(h.consecutive_failures(), 2);
    }

    #[test]
    fn breaker_stays_open_until_cooldown_expires() {
        let mut h = Health::new();
        let now = Instant::now();
        for _ in 0..3 {
            h.record_failure(
                "u1",
                3,
                Duration::from_secs(30),
                Duration::from_secs(600),
                now,
            );
        }
        assert!(!h.check_available(now + Duration::from_secs(10)));
        assert!(h.check_available(now + Duration::from_secs(30)));
    }

    #[test]
    fn half_open_probe_success_resets_counter() {
        let mut h = Health::new();
        let now = Instant::now();
        let base = Duration::from_secs(30);
        for _ in 0..3 {
            h.record_failure("u1", 3, base, Duration::from_secs(600), now);
        }
        assert_eq!(h.consecutive_failures(), 3);
        let later = now + Duration::from_secs(31);
        assert!(
            h.check_available(later),
            "cooldown expired -> probe allowed"
        );
        h.record_success();
        assert_eq!(h.consecutive_failures(), 0, "probe success resets counter");
        assert_eq!(h.status(later), HealthStatus::Healthy);
    }

    #[test]
    fn half_open_probe_failure_reescalates_from_base() {
        let mut h = Health::new();
        let now = Instant::now();
        let base = Duration::from_secs(30);
        let max = Duration::from_secs(600);
        // Drive the breaker deep into the escalation curve: failures 3,4,5
        // -> cooldowns 30s, 60s, 120s.
        for _ in 0..5 {
            h.record_failure("u1", 3, base, max, now);
        }
        assert_eq!(h.retry_in(now).unwrap(), Duration::from_secs(120));

        // Cooldown expires: half-open probe.
        let later = now + Duration::from_secs(121);
        assert!(h.check_available(later));

        // Probe fails: re-escalate from the base cooldown, not 240s+.
        h.record_failure("u1", 3, base, max, later);
        assert_eq!(
            h.retry_in(later).unwrap(),
            base,
            "probe failure must restart escalation from base cooldown"
        );
        assert_eq!(h.consecutive_failures(), 3);
    }

    #[test]
    fn half_open_probe_then_success_full_reset() {
        let mut h = Health::new();
        let now = Instant::now();
        let base = Duration::from_secs(10);
        for _ in 0..4 {
            h.record_failure("u1", 3, base, Duration::from_secs(600), now);
        }
        let later = now + Duration::from_secs(21);
        assert!(h.check_available(later));
        // Probe fails, cooldown re-opens from base...
        h.record_failure("u1", 3, base, Duration::from_secs(600), later);
        let after_reopen = later + Duration::from_secs(11);
        assert!(h.check_available(after_reopen));
        // ...and a successful probe fully clears the state.
        h.record_success();
        assert_eq!(h.consecutive_failures(), 0);
        assert!(h.is_available(after_reopen));
    }

    #[test]
    fn last_failure_timestamp_tracked() {
        let mut h = Health::new();
        let now = Instant::now();
        assert_eq!(h.last_failure_at(), None);
        h.record_failure("u1", 3, Duration::from_secs(1), Duration::from_secs(1), now);
        assert_eq!(h.last_failure_at(), Some(now));
    }
}
