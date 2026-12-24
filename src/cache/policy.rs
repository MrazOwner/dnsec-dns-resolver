//! Cache policy: TTL clamping, negative caching, stale serving.

/// Policy knobs controlling how responses are cached and served.
#[derive(Debug, Clone)]
pub struct CachePolicy {
    /// Whether caching is enabled at all.
    pub enabled: bool,
    /// Lower bound applied to every cached TTL.
    pub min_ttl_secs: u32,
    /// Upper bound applied to every cached TTL.
    pub max_ttl_secs: u32,
    /// TTL used for negative responses (NXDOMAIN / NODATA).
    pub negative_ttl_secs: u32,
    /// Allow serving entries past expiry while refreshing upstream.
    pub serve_stale: bool,
    /// Per-shard maximum entries.
    pub max_entries_per_shard: usize,
}

impl CachePolicy {
    pub fn new(
        enabled: bool,
        min_ttl_secs: u32,
        max_ttl_secs: u32,
        negative_ttl_secs: u32,
        serve_stale: bool,
        max_entries_per_shard: usize,
    ) -> Self {
        CachePolicy {
            enabled,
            min_ttl_secs,
            max_ttl_secs,
            negative_ttl_secs,
            serve_stale,
            max_entries_per_shard,
        }
    }

    /// Clamp a positive response TTL into `[min_ttl, max_ttl]`. A TTL of
    /// 0 (the RRset is already expired at the origin) is preserved:
    /// clamping it up to `min_ttl` would cache data the origin says must
    /// not be cached.
    pub fn clamp_ttl(&self, ttl: u32) -> u32 {
        if ttl == 0 {
            return 0;
        }
        if self.min_ttl_secs > self.max_ttl_secs {
            // Misconfiguration guard: max wins.
            return self.max_ttl_secs;
        }
        ttl.clamp(self.min_ttl_secs, self.max_ttl_secs)
    }

    /// Effective cache TTL for a response.
    ///
    /// `nxdomain` selects the negative TTL (also used for NODATA); the
    /// negative TTL is itself clamped between min and max for safety.
    pub fn response_ttl(&self, ttl: u32, nxdomain: bool) -> u32 {
        if !self.enabled {
            return 0;
        }
        if nxdomain {
            return self
                .negative_ttl_secs
                .min(self.max_ttl_secs.max(self.min_ttl_secs));
        }
        self.clamp_ttl(ttl)
    }

    /// Compute the absolute expiration timestamp for a TTL.
    pub fn expires_at(&self, now: u64, ttl_secs: u32) -> u64 {
        now.saturating_add(ttl_secs as u64)
    }

    /// True when the entry is still fresh.
    pub fn is_fresh(&self, entry_expires_at: u64, now: u64) -> bool {
        now < entry_expires_at
    }

    /// True when an expired entry may still be served (stale-while-revalidate).
    pub fn is_stale_serveable(&self, entry_expires_at: u64, now: u64) -> bool {
        self.serve_stale && now >= entry_expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamps() {
        let p = CachePolicy::new(true, 30, 3600, 60, false, 100);
        assert_eq!(p.clamp_ttl(5), 30);
        assert_eq!(p.clamp_ttl(100), 100);
        assert_eq!(p.clamp_ttl(99999), 3600);
        assert_eq!(p.response_ttl(0, true), 60);
        assert_eq!(p.response_ttl(10, false), 30);
        // TTL=0 must never be clamped up to min_ttl.
        assert_eq!(p.clamp_ttl(0), 0);
        assert_eq!(p.response_ttl(0, false), 0);
    }

    #[test]
    fn disabled_cache_yields_zero_ttl() {
        let p = CachePolicy::new(false, 30, 3600, 60, false, 100);
        assert_eq!(p.response_ttl(300, false), 0);
    }

    #[test]
    fn stale_window() {
        let p = CachePolicy::new(true, 30, 3600, 60, true, 100);
        assert!(p.is_fresh(100, 99));
        assert!(!p.is_fresh(100, 100));
        assert!(p.is_stale_serveable(100, 150));
    }
}
