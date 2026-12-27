//! `dnsec` — a DNS resolver with DNSSEC validation, caching, rate limiting
//! and domain blocking.
//!
//! This crate is organized into focused modules:
//!
//! - [`config`]: TOML/JSON configuration schema, loading and validation.
//! - [`wire`]: DNS message parsing and serialization with safe compression.
//! - [`cache`]: sharded, LRU-evicted response cache.
//! - [`ratelimit`]: per-client token-bucket rate limiting.
//! - [`block`]: exact/suffix domain blocking rules.
//! - [`transport`]: UDP, TCP, DoT and DoH wire transports.
//! - [`upstream`]: upstream pool, health tracking and selection.
//! - [`cli`]: UDS admin commands (`query`, `stats`, `flush`).
//! - [`metrics`]: atomic runtime counters surfaced by `dnsec stats`.
//! - [`server`]: listeners (UDP/TCP/UDS/D-Bus), shared state and the
//!   query handler pipeline.
//!
//! The server loop itself is wired in `main.rs`.

pub mod block;
pub mod cache;
pub mod cli;
pub mod config;
pub mod dnssec;
pub mod metrics;
pub mod ratelimit;
pub mod server;
pub mod transport;
pub mod upstream;
pub mod wire;

pub use block::{BlockAction, BlockList};
pub use cache::{Cache, CacheHit, CacheKey, CachePolicy};
pub use config::{Config, ConfigError, Endpoint, Protocol};
pub use dnssec::{DnssecError, ValidationResult, Validator};
pub use metrics::{Metrics, Snapshot};
pub use ratelimit::{Bucket, RateLimiter};
pub use server::{ClientInfo, HandlerError, Server, State, Transport};
pub use transport::{
    AnyTransport, DnsTransport, DohTransport, DoqTransport, DotTransport, TcpTransport,
    TransportError, UdpTransport,
};
pub use upstream::{
    Health, ManagerOptions, Picker, SelectionStrategy, Upstream, UpstreamError, UpstreamManager,
};
pub use wire::{Header, Message, Name, Question, RData, Record};

/// Crate version, surfaced by the CLI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runtime state assembled from a validated [`Config`].
///
/// The server loop (later wave) consumes this struct; everything it needs
/// is constructed and validated here.
pub struct ResolverState {
    pub config: Config,
    pub cache: Cache,
    pub rate_limiter: RateLimiter,
    pub block_list: BlockList,
    pub endpoints: Vec<Endpoint>,
}

impl ResolverState {
    /// Build all runtime components from a loaded configuration.
    pub fn new(config: Config) -> Result<ResolverState, ConfigError> {
        let endpoints = config.upstream_endpoints()?;

        let cache_policy = CachePolicy::new(
            config.cache.enabled,
            config.cache.min_ttl,
            config.cache.max_ttl,
            config.cache.negative_ttl,
            config.cache.serve_stale,
            // Spread entries across shards evenly.
            (config.cache.max_entries / cache::NUM_SHARDS).max(1),
        );
        let cache = Cache::new(cache_policy);

        let rate_limiter = RateLimiter::new(
            config.security.rate_limit_rps,
            config.security.rate_limit_burst,
        );

        let block_list = BlockList::from_rules(config.block.clone());

        Ok(ResolverState {
            config,
            cache,
            rate_limiter,
            block_list,
            endpoints,
        })
    }

    /// Build the upstream orchestrator from the configured upstreams.
    pub fn upstream_manager(&self) -> Result<UpstreamManager, UpstreamError> {
        UpstreamManager::new(&self.config.upstream, ManagerOptions::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_state_builds_from_defaults_plus_upstream() {
        let mut cfg = Config::default();
        cfg.upstream.push(config::UpstreamConfig {
            name: "test".into(),
            url: "udp://127.0.0.1:5353".into(),
            weight: 1,
            pin: None,
        });
        let state = ResolverState::new(cfg).unwrap();
        assert_eq!(state.endpoints.len(), 1);
        assert!(state.block_list.is_empty());
        assert!(state.cache.is_empty());
    }

    #[test]
    fn wire_message_roundtrip_via_lib() {
        let mut msg = Vec::new();
        let h = Header {
            id: 7,
            rd: true,
            qdcount: 1,
            ..Header::default()
        };
        h.write(&mut msg);
        Question::new(Name::from_string("example.org").unwrap(), 1, 1).write(&mut msg);
        let m = Message::parse(&msg).unwrap();
        assert_eq!(m.query_name_lower().unwrap(), "example.org");
        let bytes = m.to_bytes();
        assert_eq!(Message::parse(&bytes).unwrap().header.id, 7);
    }
}
