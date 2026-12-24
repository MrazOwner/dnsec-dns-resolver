//! One cache shard: hash map plus LRU ordering.

use std::collections::HashMap;

use super::lru::{Lru, NO_NODE};
use super::policy::CachePolicy;

/// Cache-plane identifiers. The transport plane is part of the cache key:
/// a full-size response cached over TCP/UDS must never be served to a UDP
/// client that expects <512/1232 bytes, because UDP responses are bounded
/// by the client's advertised buffer while TCP/UDS carry the full message.
pub const TRANSPORT_UDP: u8 = 0;
pub const TRANSPORT_TCP: u8 = 1;
pub const TRANSPORT_UDS: u8 = 2;

/// Cache key: lowercased query name, type, DNSSEC OK bit, the client's
/// EDNS buffer size, and the transport plane. Responses are not
/// interchangeable across clients advertising different buffers (RFC
/// 6891 §6.2.5 truncates per buffer) or across listener planes, so both
/// bufsize and transport are part of the key. The derived `Hash` covers
/// every field, including `transport`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub qname: String,
    pub qtype: u16,
    pub do_bit: bool,
    pub bufsize: u16,
    pub transport: u8,
}

impl CacheKey {
    pub fn new(
        qname: impl Into<String>,
        qtype: u16,
        do_bit: bool,
        bufsize: u16,
        transport: u8,
    ) -> Self {
        CacheKey {
            qname: qname.into(),
            qtype,
            do_bit,
            bufsize,
            transport,
        }
    }
}

/// A cached raw response.
#[derive(Debug, Clone)]
pub struct CacheEntry {
    /// Serialized DNS response bytes, ready to send back to a client.
    pub bytes: Vec<u8>,
    /// Absolute unix timestamp (seconds) when the entry expires.
    pub expires_at: u64,
    /// Whether the entry was validated with DNSSEC.
    pub validated: bool,
    /// LRU arena slot.
    pub lru_id: u32,
}

/// Outcome of a cache lookup.
#[derive(Debug, Clone)]
pub enum CacheHit {
    /// Fresh entry.
    Fresh(CacheEntry),
    /// Expired entry served because `serve_stale` is enabled.
    Stale(CacheEntry),
}

/// One sharded cache bucket. All methods require the shard lock.
#[derive(Debug)]
pub struct Shard {
    map: HashMap<CacheKey, CacheEntry>,
    lru: Lru,
}

impl Shard {
    pub fn new() -> Self {
        Shard {
            map: HashMap::new(),
            lru: Lru::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Look up a key. Moves the entry to the front of the LRU on hit.
    /// Expired entries are evicted unless stale serving is allowed, in
    /// which case the expired entry is returned for revalidation.
    pub fn get(&mut self, key: &CacheKey, now: u64, policy: &CachePolicy) -> Option<CacheHit> {
        let entry = self.map.get(key)?;
        let lru_id = entry.lru_id;
        let expired = !policy.is_fresh(entry.expires_at, now);
        if expired && !policy.is_stale_serveable(entry.expires_at, now) {
            self.remove_at(key, lru_id);
            return None;
        }
        self.lru.touch(lru_id);
        let clone = CacheEntry {
            bytes: entry.bytes.clone(),
            expires_at: entry.expires_at,
            validated: entry.validated,
            lru_id,
        };
        Some(if expired {
            CacheHit::Stale(clone)
        } else {
            CacheHit::Fresh(clone)
        })
    }

    /// Insert or replace an entry. TTL is clamped by the policy.
    /// Returns the evicted key when the shard was over capacity.
    pub fn insert(
        &mut self,
        key: CacheKey,
        bytes: Vec<u8>,
        ttl_secs: u32,
        validated: bool,
        now: u64,
        policy: &CachePolicy,
    ) -> Option<CacheKey> {
        if !policy.enabled || ttl_secs == 0 {
            return None;
        }
        let ttl = policy.clamp_ttl(ttl_secs);
        let expires_at = policy.expires_at(now, ttl);

        if let Some(existing) = self.map.get(&key) {
            let lru_id = existing.lru_id;
            self.map.insert(
                key,
                CacheEntry {
                    bytes,
                    expires_at,
                    validated,
                    lru_id,
                },
            );
            self.lru.touch(lru_id);
            return None;
        }

        let lru_id = self.lru.push_front();
        self.map.insert(
            key.clone(),
            CacheEntry {
                bytes,
                expires_at,
                validated,
                lru_id,
            },
        );

        let mut evicted = None;
        while self.map.len() > policy.max_entries_per_shard {
            let lru_id = self.lru.pop_lru();
            if lru_id == NO_NODE {
                break;
            }
            if let Some(k) = self.remove_by_lru_id(lru_id) {
                evicted = Some(k);
                break;
            }
        }
        evicted
    }

    /// Remove a key explicitly (e.g. purge after an upstream change).
    pub fn remove(&mut self, key: &CacheKey) -> Option<CacheEntry> {
        let entry = self.map.remove(key)?;
        self.lru.remove(entry.lru_id);
        Some(entry)
    }

    /// Remove every expired entry; returns how many were dropped.
    pub fn purge_expired(&mut self, now: u64) -> usize {
        let mut to_remove = Vec::new();
        for (key, entry) in &self.map {
            if !policy_fresh(entry.expires_at, now) {
                to_remove.push(key.clone());
            }
        }
        let count = to_remove.len();
        for key in to_remove {
            self.remove(&key);
        }
        count
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.lru.clear();
    }

    fn remove_at(&mut self, key: &CacheKey, lru_id: u32) {
        self.map.remove(key);
        self.lru.remove(lru_id);
    }

    fn remove_by_lru_id(&mut self, lru_id: u32) -> Option<CacheKey> {
        let key = self
            .map
            .iter()
            .find(|(_, e)| e.lru_id == lru_id)
            .map(|(k, _)| k.clone());
        if let Some(k) = &key {
            self.map.remove(k);
        }
        self.lru.remove(lru_id);
        key
    }
}

fn policy_fresh(expires_at: u64, now: u64) -> bool {
    now < expires_at
}

impl Default for Shard {
    fn default() -> Self {
        Self::new()
    }
}

/// Current unix timestamp in seconds.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
