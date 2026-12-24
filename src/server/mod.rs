//! Server plane: listener plumbing, shared runtime state and lifecycle.
//!
//! [`State`] holds the hot-swappable runtime components (config, blocklist,
//! upstream pool, validator) behind [`ArcSwap`], plus the cache, rate
//! limiter, metrics and in-flight revalidation bookkeeping. [`Server`] owns
//! the UDP/TCP/UDS listener tasks and coordinates graceful shutdown.

pub mod handler;
pub mod protocol;
pub mod tcp;
pub mod udp;
pub mod uds;

#[cfg(feature = "dbus")]
pub mod dbus;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

pub use handler::{ClientInfo, HandlerError, Transport};
pub use protocol::{DnsQuery, DnsResponse, Request, Response, StatsRequest};

use crate::block::BlockList;
use crate::cache::{Cache, CacheKey, CachePolicy, NUM_SHARDS};
use crate::config::{Config, ConfigError};
use crate::dnssec::Validator;
use crate::metrics::Metrics;
use crate::ratelimit::RateLimiter;
use crate::upstream::{ManagerOptions, UpstreamManager};

/// How long workers get to drain after a shutdown signal before being
/// aborted.
const SHUTDOWN_GRACE: Duration = Duration::from_millis(500);

/// Build upstream tuning knobs from the server config section.
fn manager_options(config: &Config) -> ManagerOptions {
    ManagerOptions {
        manager_timeout: Duration::from_secs(config.server.manager_timeout_secs.max(1)),
        ..ManagerOptions::default()
    }
}

/// Runtime state shared by every listener and request handler.
///
/// Components that a config reload can change live behind [`ArcSwap`]:
/// [`apply_config`](State::apply_config) builds the replacements first, so a
/// validation failure leaves the old state fully intact. The cache survives
/// reloads; rate-limit buckets are reset.
pub struct State {
    /// Active configuration (hot-reloadable).
    pub config: ArcSwap<Config>,
    /// Response cache (survives config reloads).
    pub cache: Cache,
    /// Per-client token buckets, keyed by client address.
    pub rate_limiter: Mutex<RateLimiter>,
    /// Domain blocking rules (hot-reloadable).
    pub block_list: ArcSwap<BlockList>,
    /// Upstream pool with health tracking (hot-reloadable).
    pub upstreams: ArcSwap<UpstreamManager>,
    /// DNSSEC validator with trust anchors (hot-reloadable).
    pub validator: ArcSwap<Validator>,
    /// Runtime counters.
    pub metrics: Metrics,
    /// Cache keys currently being refreshed in the background, so stale
    /// lookups coalesce instead of stampeding upstreams.
    pub revalidate: Mutex<HashSet<CacheKey>>,
    /// Monotonic start time, for uptime reporting.
    pub started: Instant,
}

impl State {
    /// Build all runtime components from a validated [`Config`].
    ///
    /// Fails if upstreams are missing/invalid or DNSSEC anchors are bad.
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        let upstreams = UpstreamManager::new(&config.upstream, manager_options(&config))
            .map_err(|e| ConfigError::Validation(format!("upstream pool: {e}")))?;
        let validator = Validator::from_config(&config.security.dnssec)
            .map_err(|e| ConfigError::Validation(format!("dnssec: {e}")))?;
        let cache = Cache::new(CachePolicy::new(
            config.cache.enabled,
            config.cache.min_ttl,
            config.cache.max_ttl,
            config.cache.negative_ttl,
            config.cache.serve_stale,
            (config.cache.max_entries / NUM_SHARDS).max(1),
        ));
        let rate_limiter = RateLimiter::new(
            config.security.rate_limit_rps,
            config.security.rate_limit_burst,
        );
        let block_list = BlockList::from_rules(config.block.clone());

        Ok(State {
            config: ArcSwap::from(Arc::new(config)),
            cache,
            rate_limiter: Mutex::new(rate_limiter),
            block_list: ArcSwap::from(Arc::new(block_list)),
            upstreams: ArcSwap::from(Arc::new(upstreams)),
            validator: ArcSwap::from(Arc::new(validator)),
            metrics: Metrics::default(),
            revalidate: Mutex::new(HashSet::new()),
            started: Instant::now(),
        })
    }

    /// Hot-reload: build replacement components first, then swap them in.
    ///
    /// On error nothing changes. On success listeners keep running, the
    /// cache is preserved, rate-limit buckets reset and in-flight
    /// revalidations are dropped (they will be re-triggered on demand).
    pub fn apply_config(&self, config: Config) -> Result<(), ConfigError> {
        let upstreams = UpstreamManager::new(&config.upstream, manager_options(&config))
            .map_err(|e| ConfigError::Validation(format!("upstream pool: {e}")))?;
        let validator = Validator::from_config(&config.security.dnssec)
            .map_err(|e| ConfigError::Validation(format!("dnssec: {e}")))?;
        let block_list = BlockList::from_rules(config.block.clone());
        let rate_limiter = RateLimiter::new(
            config.security.rate_limit_rps,
            config.security.rate_limit_burst,
        );

        self.config.swap(Arc::new(config));
        self.upstreams.swap(Arc::new(upstreams));
        self.validator.swap(Arc::new(validator));
        self.block_list.swap(Arc::new(block_list));
        *self.rate_limiter.lock().unwrap_or_else(|e| e.into_inner()) = rate_limiter;
        self.revalidate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        info!("configuration reloaded");
        Ok(())
    }

    /// Uptime in seconds since [`State::new`].
    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }
}

/// Owns the listener tasks and drives graceful shutdown.
pub struct Server {
    state: Arc<State>,
    shutdown_tx: broadcast::Sender<()>,
    tasks: tokio::task::JoinSet<()>,
}

impl Server {
    /// Create a server around shared state (no listeners bound yet).
    pub fn new(state: Arc<State>) -> Self {
        let (shutdown_tx, _) = broadcast::channel(8);
        Server {
            state,
            shutdown_tx,
            tasks: tokio::task::JoinSet::new(),
        }
    }

    /// Access the shared state.
    pub fn state(&self) -> &Arc<State> {
        &self.state
    }

    /// Bind and spawn all configured listeners (UDP, TCP, UDS).
    ///
    /// Fails with [`ServerError::NoListeners`] when nothing is configured.
    pub async fn start(&mut self) -> Result<(), ServerError> {
        let cfg = self.state.config.load_full();

        for socket in udp::bind(&cfg.server.listen_udp).map_err(ServerError::Bind)? {
            let rx = self.shutdown_tx.subscribe();
            let st = self.state.clone();
            self.tasks.spawn(async move {
                udp::worker(st, socket, rx).await;
            });
        }

        if !cfg.server.listen_tcp.is_empty() {
            let rx = self.shutdown_tx.subscribe();
            let st = self.state.clone();
            let addrs = cfg.server.listen_tcp.clone();
            self.tasks.spawn(async move {
                if let Err(e) = tcp::run(st, &addrs, rx).await {
                    warn!(error = %e, "tcp listener failed");
                }
            });
        }

        if let Some(path) = cfg.server.uds.clone() {
            let rx = self.shutdown_tx.subscribe();
            let st = self.state.clone();
            self.tasks.spawn(async move {
                if let Err(e) = uds::run(st, &path, rx).await {
                    warn!(error = %e, "uds listener failed");
                }
            });
        }

        if self.tasks.is_empty() {
            return Err(ServerError::NoListeners);
        }

        #[cfg(feature = "dbus")]
        if dbus::enabled() {
            let rx = self.shutdown_tx.subscribe();
            let st = self.state.clone();
            self.tasks.spawn(async move {
                if let Err(e) = dbus::run(st, rx).await {
                    warn!(error = %e, "dbus interface failed");
                }
            });
        }

        info!(tasks = self.tasks.len(), "server listeners started");
        Ok(())
    }

    /// Signal all workers to stop, then wait for them to drain.
    ///
    /// Workers that do not finish within [`SHUTDOWN_GRACE`] are aborted.
    pub async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(());

        let waiting = async { while self.tasks.join_next().await.is_some() {} };
        match tokio::time::timeout(SHUTDOWN_GRACE, waiting).await {
            Ok(()) => debug!("all workers drained"),
            Err(_) => {
                warn!("shutdown grace period elapsed; aborting straggler workers");
                self.tasks.abort_all();
                while self.tasks.join_next().await.is_some() {}
            }
        }
    }
}

/// Errors from binding or running the listener plane.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("failed to bind listener: {0}")]
    Bind(#[source] std::io::Error),

    #[error("no listeners configured")]
    NoListeners,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpstreamConfig;

    fn test_config() -> Config {
        let mut cfg = Config::default();
        cfg.upstream.push(UpstreamConfig {
            name: "test".into(),
            url: "udp://127.0.0.1:1".into(),
            weight: 1,
            pin: None,
        });
        cfg
    }

    #[test]
    fn state_builds_and_swaps() {
        let state = State::new(test_config()).unwrap();
        assert_eq!(state.uptime_secs(), 0);
        assert!(state.metrics.snapshot().queries_total == 0);

        let mut cfg = test_config();
        cfg.upstream[0].url = "tcp://127.0.0.1:1".into();
        state.apply_config(cfg).unwrap();
        assert_eq!(state.config.load().upstream[0].url, "tcp://127.0.0.1:1");
    }

    #[test]
    fn apply_config_rejects_invalid_upstream() {
        let state = State::new(test_config()).unwrap();
        let mut cfg = test_config();
        cfg.upstream[0].url = "not-a-url".into();
        assert!(state.apply_config(cfg).is_err());
        // Old state intact.
        assert_eq!(state.config.load().upstream[0].url, "udp://127.0.0.1:1");
    }
}
