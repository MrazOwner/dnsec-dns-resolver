//! Atomic runtime counters.
//!
//! Every counter is a plain `AtomicU64` incremented with relaxed ordering;
//! exact ordering between counters is not meaningful, only the totals
//! surfaced by [`Metrics::snapshot`].

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

/// Lock-free counter set covering the resolver hot path.
#[derive(Debug, Default)]
pub struct Metrics {
    /// DNS queries received on any listener plane.
    pub queries_total: AtomicU64,
    /// Cache lookups answered from the cache (fresh or stale).
    pub cache_hits: AtomicU64,
    /// Cache lookups that required an upstream exchange.
    pub cache_misses: AtomicU64,
    /// Upstream exchanges that failed (including spoof-check failures).
    pub upstream_errors: AtomicU64,
    /// Upstream responses that failed wire parsing (malformed, truncated or
    /// bad compression pointers); each is served as SERVFAIL.
    pub parse_errors_total: AtomicU64,
    /// Responses validated as DNSSEC `Secure` (AD bit set).
    pub dnssec_secure: AtomicU64,
    /// Responses whose DNSSEC validation failed (served as SERVFAIL).
    pub dnssec_bogus: AtomicU64,
}

impl Metrics {
    pub fn record_query(&self) {
        self.queries_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_upstream_error(&self) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_parse_error(&self) {
        self.parse_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_dnssec_secure(&self) {
        self.dnssec_secure.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_dnssec_bogus(&self) {
        self.dnssec_bogus.fetch_add(1, Ordering::Relaxed);
    }

    /// Immutable point-in-time view of every counter (serializable for the
    /// `stats` CLI command and the UDS control API).
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            queries_total: self.queries_total.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            parse_errors_total: self.parse_errors_total.load(Ordering::Relaxed),
            dnssec_secure: self.dnssec_secure.load(Ordering::Relaxed),
            dnssec_bogus: self.dnssec_bogus.load(Ordering::Relaxed),
        }
    }
}

/// Serializable snapshot of [`Metrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Snapshot {
    pub queries_total: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub upstream_errors: u64,
    pub parse_errors_total: u64,
    pub dnssec_secure: u64,
    pub dnssec_bogus: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate() {
        let m = Metrics::default();
        for _ in 0..3 {
            m.record_query();
        }
        m.record_cache_hit();
        m.record_dnssec_secure();
        m.record_parse_error();
        let s = m.snapshot();
        assert_eq!(s.queries_total, 3);
        assert_eq!(s.cache_hits, 1);
        assert_eq!(s.dnssec_secure, 1);
        assert_eq!(s.parse_errors_total, 1);
        assert_eq!(s.cache_misses, 0);
    }
}
