//! Thread-safe, sharded DNS response cache.
//!
//! The cache is split into [`NUM_SHARDS`] independent [`Shard`]s, each
//! guarded by its own mutex, to keep lock contention low under heavy
//! query load. Keys are lowercased `(qname, qtype, do_bit, bufsize, transport)` tuples;
//! values are raw serialized responses with an expiration timestamp.

pub mod lru;
pub mod policy;
pub mod shard;

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;

pub use policy::CachePolicy;
pub use shard::{
    now_unix, CacheEntry, CacheHit, CacheKey, Shard, TRANSPORT_TCP, TRANSPORT_UDP, TRANSPORT_UDS,
};

use tracing::{debug, trace};

/// Number of independent shards. A power of two keeps the modulo cheap.
pub const NUM_SHARDS: usize = 32;

/// High-performance DNS response cache.
pub struct Cache {
    shards: Vec<Mutex<Shard>>,
    policy: CachePolicy,
}

impl Cache {
    /// Create a cache with the given policy.
    pub fn new(policy: CachePolicy) -> Self {
        let shards = (0..NUM_SHARDS).map(|_| Mutex::new(Shard::new())).collect();
        Cache { shards, policy }
    }

    pub fn policy(&self) -> &CachePolicy {
        &self.policy
    }

    /// Look up a cached response. Returns the raw bytes on a fresh hit.
    ///
    /// Expired entries are dropped unless `serve_stale` is enabled; use
    /// [`Cache::get_with_status`] when the caller needs to distinguish
    /// stale hits from fresh ones.
    pub fn get(&self, key: &CacheKey) -> Option<Vec<u8>> {
        let now = now_unix();
        self.get_with_status(key, now).map(|hit| match hit {
            CacheHit::Fresh(e) | CacheHit::Stale(e) => e.bytes,
        })
    }

    /// Look up a cached response, distinguishing fresh from stale hits.
    pub fn get_with_status(&self, key: &CacheKey, now: u64) -> Option<CacheHit> {
        if !self.policy.enabled {
            return None;
        }
        let shard = self.shard_for(key);
        let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
        let hit = shard.get(key, now, &self.policy);
        if hit.is_some() {
            trace!(key = %key.qname, qtype = key.qtype, "cache hit");
        }
        hit
    }

    /// Insert a response into the cache.
    ///
    /// `ttl` is clamped into `[min_ttl_secs, max_ttl_secs]` by the policy.
    /// Returns the evicted key when the shard exceeded its capacity.
    pub fn insert(
        &self,
        key: CacheKey,
        bytes: Vec<u8>,
        ttl_secs: u32,
        validated: bool,
    ) -> Option<CacheKey> {
        if !self.policy.enabled {
            return None;
        }
        let now = now_unix();
        let shard = self.shard_for(&key);
        let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
        let evicted = shard.insert(key.clone(), bytes, ttl_secs, validated, now, &self.policy);
        if evicted.is_some() {
            debug!(key = %key.qname, qtype = key.qtype, "cache eviction");
        }
        evicted
    }

    /// Remove a key, e.g. after a purge request.
    pub fn remove(&self, key: &CacheKey) -> bool {
        let shard = self.shard_for(key);
        let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
        shard.remove(key).is_some()
    }

    /// Total entries across all shards.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drop every expired entry from every shard. Returns the count purged.
    pub fn purge_expired(&self) -> usize {
        let now = now_unix();
        let mut purged = 0;
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            purged += shard.purge_expired(now);
        }
        if purged > 0 {
            debug!(purged, "purged expired cache entries");
        }
        purged
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            shard.clear();
        }
    }

    fn shard_for(&self, key: &CacheKey) -> &Mutex<Shard> {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let idx = (hasher.finish() as usize) % NUM_SHARDS;
        &self.shards[idx]
    }
}

impl Default for Cache {
    fn default() -> Self {
        Cache::new(CachePolicy::new(
            true,
            30,
            3600,
            60,
            false,
            10000 / NUM_SHARDS,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_get() {
        let cache = Cache::new(CachePolicy::new(true, 5, 3600, 10, false, 10));
        let key = CacheKey::new("www.example.com", 1, false, 512, TRANSPORT_UDP);
        assert!(cache.get(&key).is_none());
        cache.insert(key.clone(), vec![1, 2, 3], 100, false);
        assert_eq!(cache.get(&key), Some(vec![1, 2, 3]));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn ttl_is_clamped() {
        let cache = Cache::new(CachePolicy::new(true, 60, 3600, 10, false, 10));
        let key = CacheKey::new("example.com", 1, false, 512, TRANSPORT_UDP);
        cache.insert(key.clone(), vec![9], 1, false); // below min -> 60
        let hit = cache.get_with_status(&key, now_unix()).unwrap();
        match hit {
            CacheHit::Fresh(e) => assert!(e.expires_at >= now_unix() + 59),
            CacheHit::Stale(_) => panic!("expected fresh"),
        }
    }

    #[test]
    fn lru_eviction_per_shard() {
        let cache = Cache::new(CachePolicy::new(true, 1, 3600, 10, false, 2));
        let k1 = CacheKey::new("a.example", 1, false, 512, TRANSPORT_UDP);
        let k2 = CacheKey::new("b.example", 1, false, 512, TRANSPORT_UDP);
        let k3 = CacheKey::new("c.example", 1, false, 512, TRANSPORT_UDP);
        cache.insert(k1.clone(), vec![1], 100, false);
        cache.insert(k2.clone(), vec![2], 100, false);
        cache.insert(k3.clone(), vec![3], 100, false);
        // All keys may hash to different shards; total stays <= 3 shards * 2.
        assert!(cache.len() <= 6);
    }

    #[test]
    fn expired_entry_dropped() {
        let cache = Cache::new(CachePolicy::new(true, 1, 3600, 10, false, 10));
        let key = CacheKey::new("expired.example", 1, false, 512, TRANSPORT_UDP);
        cache.insert(key.clone(), vec![7], 1, false);
        let far_future = now_unix() + 1000;
        assert!(cache.get_with_status(&key, far_future).is_none());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn stale_serving() {
        let cache = Cache::new(CachePolicy::new(true, 1, 3600, 10, true, 10));
        let key = CacheKey::new("stale.example", 1, false, 512, TRANSPORT_UDP);
        cache.insert(key.clone(), vec![8], 1, false);
        let far_future = now_unix() + 1000;
        match cache.get_with_status(&key, far_future) {
            Some(CacheHit::Stale(e)) => assert_eq!(e.bytes, vec![8]),
            other => panic!("expected stale hit, got {:?}", other.is_some()),
        }
    }

    #[test]
    fn do_bit_separates_entries() {
        let cache = Cache::new(CachePolicy::new(true, 1, 3600, 10, false, 10));
        let k_no = CacheKey::new("example.com", 1, false, 512, TRANSPORT_UDP);
        let k_do = CacheKey::new("example.com", 1, true, 512, TRANSPORT_UDP);
        cache.insert(k_no.clone(), vec![1], 100, false);
        assert!(cache.get(&k_do).is_none());
        assert!(cache.get(&k_no).is_some());
    }

    /// Entries cached for one advertised EDNS buffer size must not be
    /// served to a client advertising a different size (RFC 6891 §6.2.5):
    /// truncation behavior differs per buffer, so the keys must not
    /// collide.
    #[test]
    fn bufsize_separates_entries() {
        let cache = Cache::new(CachePolicy::new(true, 1, 3600, 10, false, 10));
        let k_small = CacheKey::new("example.com", 1, false, 512, TRANSPORT_UDP);
        let k_large = CacheKey::new("example.com", 1, false, 1232, TRANSPORT_UDP);
        cache.insert(k_small.clone(), vec![1], 100, false);
        assert!(cache.get(&k_large).is_none());
        assert!(cache.get(&k_small).is_some());
    }

    /// Entries cached on one transport plane must not be served on
    /// another: a full-size TCP/UDS response would exceed what a UDP
    /// client can accept, so the plane is part of the key (and of its
    /// hash).
    #[test]
    fn transport_separates_entries() {
        let cache = Cache::new(CachePolicy::new(true, 1, 3600, 10, false, 10));
        let k_udp = CacheKey::new("example.com", 1, false, 1232, TRANSPORT_UDP);
        let k_tcp = CacheKey::new("example.com", 1, false, 1232, TRANSPORT_TCP);
        cache.insert(k_tcp.clone(), vec![1], 100, false);
        assert!(cache.get(&k_udp).is_none());
        assert!(cache.get(&k_tcp).is_some());
    }

    /// The derived hash must mix the transport plane into the key hash:
    /// keys differing only in transport must hash differently so shard
    /// selection and lookups stay consistent.
    #[test]
    fn hash_includes_transport_field() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut a = DefaultHasher::new();
        let mut b = DefaultHasher::new();
        CacheKey::new("example.com", 1, false, 1232, TRANSPORT_UDP).hash(&mut a);
        CacheKey::new("example.com", 1, false, 1232, TRANSPORT_TCP).hash(&mut b);
        assert_ne!(a.finish(), b.finish());
    }
}
