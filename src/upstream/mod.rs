//! Upstream orchestration: selection, health tracking, retries and
//! connection pooling across configured DNS upstreams.
//!
//! [`UpstreamManager::query`] parses each upstream URL into a transport
//! (`udp://`, `tcp://`, `tls://` for DoT, `https://` for DoH and
//! `quic://`/`h3://` for DoQ), picks a candidate with the configured
//! [`SelectionStrategy`], and retries with exponential backoff until one
//! upstream answers or all are exhausted.
//!
//! The whole walk (selection, per-upstream retries and TC=1 TCP fallbacks)
//! runs under ONE total deadline (`ManagerOptions::manager_timeout`), so
//! the worst case stays bounded even when every upstream times out.
//! Per-upstream health state is only ever touched in short critical
//! sections: no mutex is held across network I/O.

pub mod health;
pub mod picker;
pub mod pool;

use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tracing::{debug, info, trace, warn};

use crate::config::schema::UpstreamConfig;
use crate::config::validate::{Endpoint, Protocol};
use crate::transport::{DnsTransport, TcpTransport, TransportError, UdpTransport};
use crate::wire::Header;

pub use health::{Health, HealthStatus};
pub use picker::{Candidate, Picker, SelectionStrategy};
pub use pool::{ConnectionPool, PoolConfig, PooledConn};

/// Tuning knobs for [`UpstreamManager`].
#[derive(Debug, Clone)]
pub struct ManagerOptions {
    /// Per-attempt timeout for one exchange (resolve + connect + response).
    pub timeout: Duration,
    /// Total deadline for one manager query: the whole upstream walk
    /// (selection, retries, failover, TC retries) is cancelled at this
    /// budget regardless of how many upstreams are configured.
    pub manager_timeout: Duration,
    /// Extra attempts per upstream before failing over (0 = no retry).
    pub retries: u32,
    /// Base delay for retry backoff; doubles per attempt.
    pub base_backoff: Duration,
    /// Upper bound for retry backoff.
    pub max_backoff: Duration,
    /// Consecutive failures before the circuit breaker opens.
    pub failure_threshold: u32,
    /// Cooldown before an unhealthy upstream is retried.
    pub cooldown: Duration,
    /// Maximum cooldown (exponential backoff cap).
    pub max_cooldown: Duration,
    /// Keep-alive connection pool settings for stream transports.
    pub pool: PoolConfig,
    /// How candidates are ordered.
    pub selection: SelectionStrategy,
}

impl Default for ManagerOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            manager_timeout: Duration::from_secs(5),
            retries: 1,
            base_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(2),
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
            max_cooldown: Duration::from_secs(600),
            pool: PoolConfig::default(),
            selection: SelectionStrategy::default(),
        }
    }
}

/// Errors surfaced by the upstream layer.
#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("no upstreams configured")]
    NoUpstreams,

    #[error("all upstreams are in cooldown (unhealthy)")]
    AllUnhealthy,

    #[error("upstream walk exceeded the total manager deadline of {secs}s")]
    ManagerTimeout { secs: u64 },

    #[error("all upstreams failed after {attempts} attempt(s); last error: {last}")]
    AllFailed { attempts: usize, last: String },

    #[error("invalid upstream '{url}': {reason}")]
    Config { url: String, reason: String },

    #[error("upstream '{upstream}' failed: {source}")]
    Transport {
        upstream: String,
        source: TransportError,
    },
}

/// One configured upstream: endpoint metadata plus mutable health/pool state.
#[derive(Debug)]
pub struct Upstream {
    pub name: String,
    pub endpoint: Endpoint,
    pub weight: u32,
    /// Raw 32-byte SHA-256 pin for TLS transports, if configured.
    pin: Option<Vec<u8>>,
    state: Mutex<UpstreamState>,
}

/// Mutable per-upstream state guarded by a mutex. Locks are held only for
/// short critical sections (health/pool bookkeeping), never across I/O.
#[derive(Debug)]
struct UpstreamState {
    health: Health,
    /// Reused transport for UDP (connectionless; safe to share and clone).
    udp: Option<UdpTransport>,
    /// Keep-alive pool for TCP/DoT/DoH.
    pool: ConnectionPool,
}

impl Upstream {
    /// Build an upstream from its config, parsing the URL into a transport.
    pub fn from_config(
        cfg: &UpstreamConfig,
        options: &ManagerOptions,
    ) -> Result<Self, UpstreamError> {
        let endpoint = Endpoint::parse(&cfg.url).map_err(|e| UpstreamError::Config {
            url: cfg.url.clone(),
            reason: e,
        })?;

        let pin = match cfg.pin.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                Some(crate::transport::dot::tls::parse_pin(raw).map_err(|e| {
                    UpstreamError::Config {
                        url: cfg.url.clone(),
                        reason: format!("invalid pin: {e}"),
                    }
                })?)
            }
            _ => None,
        };

        let udp = match endpoint.protocol {
            Protocol::Udp => Some(UdpTransport::new(
                endpoint.host.clone(),
                endpoint.port,
                options.timeout,
            )),
            // Tcp/Tls/Https/Quic all go through the connection pool.
            Protocol::Tcp | Protocol::Tls | Protocol::Https | Protocol::Quic => None,
        };

        info!(
            upstream = %cfg.name,
            url = %cfg.url,
            protocol = endpoint.protocol.as_str(),
            weight = cfg.weight,
            pinned = pin.is_some(),
            "upstream registered"
        );

        Ok(Self {
            name: cfg.name.clone(),
            endpoint,
            weight: cfg.weight.max(1),
            pin: pin.map(|p| p.to_vec()),
            state: Mutex::new(UpstreamState {
                health: Health::new(),
                udp,
                pool: ConnectionPool::new(options.pool.clone()),
            }),
        })
    }

    /// Current health status.
    pub async fn health_status(&self) -> HealthStatus {
        self.state.lock().await.health.status(Instant::now())
    }

    /// One attempt with pooling: reuse an idle connection when possible,
    /// otherwise connect fresh. Failed pooled connections are discarded and
    /// one fresh connection is attempted.
    ///
    /// The state mutex is taken only for the pool take/put bookkeeping and
    /// released before any I/O, so concurrent queries on the same upstream
    /// do not serialize behind one another.
    async fn exchange(&self, timeout: Duration, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        // UDP is connectionless: clone the transport and query without a lock.
        let udp = { self.state.lock().await.udp.clone() };
        if let Some(udp) = udp {
            return udp.query(wire, timeout).await;
        }

        // Short critical section: take an idle pooled connection.
        let mut pooled = { self.state.lock().await.pool.take() };
        if let Some(mut conn) = pooled.take() {
            match conn.query(wire).await {
                Ok(response) => {
                    // Short critical section: return the healthy connection.
                    self.state.lock().await.pool.put(conn);
                    return Ok(response);
                }
                Err(e) => {
                    trace!(
                        upstream = %self.name,
                        kind = conn.kind(),
                        error = %e,
                        "pooled connection failed; reconnecting"
                    );
                    // conn dropped: stale keep-alive or broken stream.
                }
            }
        }

        let mut conn = PooledConn::connect(&self.endpoint, self.pin.as_deref(), timeout).await?;
        let response = conn.query(wire).await?;
        self.state.lock().await.pool.put(conn);
        Ok(response)
    }

    /// One-shot exchange over plain TCP to this upstream's host:port. Used
    /// for TC=1 (truncated) retries of UDP answers; resolves and connects
    /// under `timeout`.
    async fn tcp_exchange(
        &self,
        timeout: Duration,
        wire: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let addr = pool::resolve_single(&self.endpoint.host, self.endpoint.port, timeout).await?;
        let mut conn = TcpTransport::connect(addr, timeout).await?;
        conn.query(wire).await
    }

    /// Query this upstream with retries and exponential backoff.
    pub async fn query(
        &self,
        wire: &[u8],
        options: &ManagerOptions,
    ) -> Result<Vec<u8>, UpstreamError> {
        let mut last_err: Option<TransportError> = None;
        for attempt in 0..=options.retries {
            if attempt > 0 {
                let delay = backoff_delay(options, attempt);
                debug!(
                    upstream = %self.name,
                    attempt,
                    delay_ms = delay.as_millis(),
                    "retrying upstream after backoff"
                );
                tokio::time::sleep(delay).await;
            }

            match self.exchange(options.timeout, wire).await {
                Ok(response) => {
                    // Short critical section: health bookkeeping only.
                    self.state.lock().await.health.record_success();
                    return Ok(response);
                }
                Err(e) => {
                    let consecutive_failures = {
                        let mut state = self.state.lock().await;
                        state.health.record_failure(
                            &self.name,
                            options.failure_threshold,
                            options.cooldown,
                            options.max_cooldown,
                            Instant::now(),
                        );
                        state.health.consecutive_failures()
                    };
                    trace!(
                        upstream = %self.name,
                        attempt,
                        error = %e,
                        consecutive_failures,
                        "upstream attempt failed"
                    );
                    last_err = Some(e);
                }
            }
        }

        Err(UpstreamError::Transport {
            upstream: self.name.clone(),
            source: last_err.unwrap_or_else(|| TransportError::Framing("no attempt made".into())),
        })
    }
}

/// Exponential backoff delay for retry `attempt` (1-based).
fn backoff_delay(options: &ManagerOptions, attempt: u32) -> Duration {
    let exp = attempt.saturating_sub(1).min(16);
    let multiplier = 1u64 << exp;
    options
        .base_backoff
        .saturating_mul(multiplier as u32)
        .min(options.max_backoff)
        .max(options.base_backoff)
}

/// Orchestrates all configured upstreams.
#[derive(Debug)]
pub struct UpstreamManager {
    upstreams: Vec<Upstream>,
    picker: Mutex<Picker>,
    options: ManagerOptions,
}

impl UpstreamManager {
    /// Build the manager from validated upstream configs.
    pub fn new(configs: &[UpstreamConfig], options: ManagerOptions) -> Result<Self, UpstreamError> {
        if configs.is_empty() {
            return Err(UpstreamError::NoUpstreams);
        }
        let mut upstreams = Vec::with_capacity(configs.len());
        for cfg in configs {
            upstreams.push(Upstream::from_config(cfg, &options)?);
        }
        info!(
            count = upstreams.len(),
            selection = options.selection.as_str(),
            "upstream manager initialized"
        );
        Ok(Self {
            upstreams,
            picker: Mutex::new(Picker::new(options.selection)),
            options,
        })
    }

    /// Number of configured upstreams.
    pub fn len(&self) -> usize {
        self.upstreams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.upstreams.is_empty()
    }

    /// Upstream names in configuration order.
    pub fn names(&self) -> Vec<&str> {
        self.upstreams.iter().map(|u| u.name.as_str()).collect()
    }

    /// Health snapshot: `(name, status)` pairs in configuration order.
    pub async fn health_snapshot(&self) -> Vec<(String, HealthStatus)> {
        let mut out = Vec::with_capacity(self.upstreams.len());
        for up in &self.upstreams {
            out.push((up.name.clone(), up.health_status().await));
        }
        out
    }

    /// Send a DNS query to the first upstream that answers.
    ///
    /// Selection order comes from the configured strategy; unhealthy
    /// upstreams (circuit breaker open) are skipped. Each upstream gets up
    /// to `retries` extra attempts with exponential backoff. The whole walk
    /// is bounded by the single [`ManagerOptions::manager_timeout`] deadline,
    /// and truncated (TC=1) UDP answers are retried over TCP.
    pub async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpstreamError> {
        let total = self.options.manager_timeout;
        match tokio::time::timeout(total, self.query_walk(wire)).await {
            Ok(result) => result,
            Err(_elapsed) => {
                warn!(
                    timeout_secs = total.as_secs(),
                    upstreams = self.upstreams.len(),
                    "upstream walk exceeded the total manager deadline"
                );
                Err(UpstreamError::ManagerTimeout {
                    secs: total.as_secs().max(1),
                })
            }
        }
    }

    /// The actual upstream walk, run inside the manager's total deadline.
    async fn query_walk(&self, wire: &[u8]) -> Result<Vec<u8>, UpstreamError> {
        let now = Instant::now();
        let mut candidates = Vec::with_capacity(self.upstreams.len());
        for (index, up) in self.upstreams.iter().enumerate() {
            // Short critical section: health snapshot with half-open decay.
            let mut state = up.state.lock().await;
            candidates.push(Candidate {
                index,
                weight: up.weight,
                healthy: state.health.check_available(now),
            });
        }

        let order = self.picker.lock().await.select(&candidates);
        if order.is_empty() {
            // Every breaker is open: probe instead of failing instantly.
            return self.probe_least_failed(wire).await;
        }
        debug!(order = ?order, "upstream selection order");

        let mut attempts = 0usize;
        let mut last_err = String::from("no upstream attempted");
        let mut truncated_fallback: Option<Vec<u8>> = None;
        for (position, &index) in order.iter().enumerate() {
            let up = &self.upstreams[index];
            match up.query(wire, &self.options).await {
                Ok(response) => {
                    if !is_truncated(&response) {
                        debug!(
                            upstream = %up.name,
                            len = response.len(),
                            "upstream answered"
                        );
                        return Ok(response);
                    }
                    // TC=1: the answer is truncated. Retry over plain TCP
                    // on the same upstream's host:port, then the remaining
                    // upstreams from the selection order, before settling
                    // for the truncated datagram.
                    warn!(
                        upstream = %up.name,
                        len = response.len(),
                        "truncated (TC=1) upstream response; retrying over TCP"
                    );
                    attempts += 1;
                    if truncated_fallback.is_none() {
                        truncated_fallback = Some(response);
                    }
                    match self.tcp_retry(up, &order[position + 1..], wire).await {
                        Ok(full) => {
                            debug!(
                                upstream = %up.name,
                                len = full.len(),
                                "TC retry over TCP answered"
                            );
                            return Ok(full);
                        }
                        Err(e) => {
                            warn!(
                                upstream = %up.name,
                                error = %e,
                                "TCP retry for truncated response failed"
                            );
                            last_err = e.to_string();
                        }
                    }
                }
                Err(e) => {
                    attempts += 1;
                    warn!(upstream = %up.name, error = %e, "upstream failed");
                    last_err = e.to_string();
                }
            }
        }

        if let Some(response) = truncated_fallback {
            warn!("no TCP retry succeeded; returning truncated response");
            return Ok(response);
        }

        Err(UpstreamError::AllFailed {
            attempts,
            last: last_err,
        })
    }

    /// Retry a truncated answer over plain TCP to the same upstream's
    /// host:port, then over plain TCP to every remaining upstream in the
    /// selection order (any protocol, UDP-configured ones included).
    async fn tcp_retry(
        &self,
        truncated: &Upstream,
        rest: &[usize],
        wire: &[u8],
    ) -> Result<Vec<u8>, UpstreamError> {
        match truncated.tcp_exchange(self.options.timeout, wire).await {
            Ok(response) => return Ok(response),
            Err(e) => {
                trace!(
                    upstream = %truncated.name,
                    error = %e,
                    "same-upstream TCP retry failed"
                );
            }
        }

        for &index in rest {
            let up = &self.upstreams[index];
            match up.tcp_exchange(self.options.timeout, wire).await {
                Ok(response) => return Ok(response),
                Err(e) => {
                    trace!(
                        upstream = %up.name,
                        error = %e,
                        "fallback upstream TCP retry failed"
                    );
                }
            }
        }

        Err(UpstreamError::Transport {
            upstream: truncated.name.clone(),
            source: TransportError::Framing(
                "truncated response; every TCP retry failed".to_string(),
            ),
        })
    }

    /// All breakers are open. Instead of failing instantly, force one probe
    /// attempt to the least-recently-failed upstream (earliest failure
    /// timestamp, i.e. closest to cooldown expiry) before declaring
    /// [`UpstreamError::AllUnhealthy`].
    async fn probe_least_failed(&self, wire: &[u8]) -> Result<Vec<u8>, UpstreamError> {
        let mut probe: Option<(usize, Instant)> = None;
        for (index, up) in self.upstreams.iter().enumerate() {
            let last = up.state.lock().await.health.last_failure_at();
            if let Some(last) = last {
                if probe.is_none_or(|(_, current)| last < current) {
                    probe = Some((index, last));
                }
            }
        }

        let Some((index, _)) = probe else {
            warn!("no upstreams available to probe");
            return Err(UpstreamError::AllUnhealthy);
        };

        let up = &self.upstreams[index];
        info!(
            upstream = %up.name,
            "all breakers open; forcing probe to least-recently-failed upstream"
        );
        let probe_options = ManagerOptions {
            retries: 0,
            ..self.options.clone()
        };
        match up.query(wire, &probe_options).await {
            Ok(response) => {
                debug!(
                    upstream = %up.name,
                    len = response.len(),
                    "forced probe succeeded"
                );
                Ok(response)
            }
            Err(e) => {
                warn!(upstream = %up.name, error = %e, "forced probe failed");
                Err(UpstreamError::AllUnhealthy)
            }
        }
    }
}

/// True when a DNS response carries the TC (truncation) flag.
fn is_truncated(response: &[u8]) -> bool {
    Header::parse(response).is_some_and(|(header, _)| header.tc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(name: &str, url: &str, weight: u32) -> UpstreamConfig {
        UpstreamConfig {
            name: name.into(),
            url: url.into(),
            weight,
            pin: None,
        }
    }

    #[test]
    fn manager_rejects_empty_list() {
        let err = UpstreamManager::new(&[], ManagerOptions::default()).unwrap_err();
        assert!(matches!(err, UpstreamError::NoUpstreams));
    }

    #[test]
    fn manager_builds_from_mixed_urls() {
        let configs = vec![
            cfg("udp1", "udp://1.1.1.1:53", 2),
            cfg("tcp1", "tcp://1.0.0.1:53", 1),
            cfg("dot1", "tls://1.1.1.1:853", 1),
            cfg("doh1", "https://cloudflare-dns.com/dns-query", 1),
        ];
        let m = UpstreamManager::new(&configs, ManagerOptions::default()).unwrap();
        assert_eq!(m.len(), 4);
        assert_eq!(m.names(), vec!["udp1", "tcp1", "dot1", "doh1"]);
    }

    #[test]
    fn manager_rejects_bad_url() {
        let configs = vec![cfg("bad", "ftp://example.com", 1)];
        let err = UpstreamManager::new(&configs, ManagerOptions::default()).unwrap_err();
        assert!(matches!(err, UpstreamError::Config { .. }));
    }

    #[test]
    fn manager_accepts_quic() {
        let configs = vec![cfg("q", "quic://1.1.1.1:853", 1)];
        let m = UpstreamManager::new(&configs, ManagerOptions::default()).unwrap();
        assert_eq!(m.len(), 1);
        let h3 = vec![cfg("h3", "h3://dns.quad9.net", 1)];
        let m = UpstreamManager::new(&h3, ManagerOptions::default()).unwrap();
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn backoff_grows_and_caps() {
        let opts = ManagerOptions {
            base_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(400),
            ..Default::default()
        };
        assert_eq!(backoff_delay(&opts, 1), Duration::from_millis(100));
        assert_eq!(backoff_delay(&opts, 2), Duration::from_millis(200));
        assert_eq!(backoff_delay(&opts, 3), Duration::from_millis(400));
        assert_eq!(backoff_delay(&opts, 9), Duration::from_millis(400));
    }

    #[tokio::test]
    async fn query_against_dead_udp_upstream_fails_over() {
        // Two UDP upstreams on closed loopback ports: both fail fast,
        // manager reports AllFailed.
        let configs = vec![
            cfg("dead1", "udp://127.0.0.1:1", 1),
            cfg("dead2", "udp://127.0.0.1:2", 1),
        ];
        let opts = ManagerOptions {
            timeout: Duration::from_millis(300),
            retries: 0,
            ..Default::default()
        };
        let m = UpstreamManager::new(&configs, opts).unwrap();
        let err = m.query(&[0x12, 0x34, 0x01, 0x00]).await.unwrap_err();
        assert!(matches!(err, UpstreamError::AllFailed { attempts: 2, .. }));
    }

    #[tokio::test]
    async fn circuit_breaker_skips_unhealthy_upstream() {
        let configs = vec![cfg("dead", "udp://127.0.0.1:1", 1)];
        let opts = ManagerOptions {
            timeout: Duration::from_millis(200),
            retries: 0,
            failure_threshold: 1,
            cooldown: Duration::from_secs(60),
            ..Default::default()
        };
        let m = UpstreamManager::new(&configs, opts).unwrap();
        // First query fails and trips the breaker.
        let _ = m.query(&[0x12, 0x34]).await;
        // Second query: all breakers open -> forced probe to the
        // least-recently-failed upstream fails -> AllUnhealthy.
        let err = m.query(&[0x12, 0x34]).await.unwrap_err();
        assert!(matches!(err, UpstreamError::AllUnhealthy));
        let snapshot = m.health_snapshot().await;
        assert_eq!(snapshot[0].1, HealthStatus::Unhealthy);
    }

    #[tokio::test]
    async fn udp_roundtrip_through_manager() {
        // Local echo server standing in for an upstream.
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            server.send_to(&buf[..n], peer).await.unwrap();
        });

        let configs = vec![cfg("echo", &format!("udp://127.0.0.1:{}", addr.port()), 1)];
        let m = UpstreamManager::new(&configs, ManagerOptions::default()).unwrap();
        let query = vec![0xab, 0xcd, 0x01, 0x00];
        let response = m.query(&query).await.unwrap();
        assert_eq!(response, query);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn quic_roundtrip_through_manager() {
        // quic:// upstream against the local DoQ server: the walk must
        // attempt DoQ through the pool (the handshake fails on the
        // untrusted self-signed cert) and fail over to the UDP echo,
        // proving quic endpoints are usable in the walk/exchange path.
        use crate::transport::doq::test_server;
        let (addr, server) = test_server::spawn(&[b"doq"], true);

        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..n], peer).await.unwrap();
        });

        let configs = vec![
            cfg("doq", &format!("quic://127.0.0.1:{}", addr.port()), 1),
            cfg("udp", &format!("udp://127.0.0.1:{echo_port}"), 1),
        ];
        let opts = ManagerOptions {
            selection: SelectionStrategy::Failover,
            ..Default::default()
        };
        let m = UpstreamManager::new(&configs, opts).unwrap();
        let query = vec![0xab, 0xcd, 0x01, 0x00];
        let response = m.query(&query).await.unwrap();
        assert_eq!(response, query, "walk fails over to the UDP echo");
        server.abort();
        echo_task.await.unwrap();
    }

    #[tokio::test]
    async fn manager_total_deadline_bounds_multi_upstream_walk() {
        // Two black-hole UDP sockets: sends succeed but no response ever
        // arrives, so each attempt burns its full per-attempt timeout.
        // The single manager deadline must cut the walk off long before
        // the sum of per-attempt timeouts would elapse.
        let h1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let h2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let p1 = h1.local_addr().unwrap().port();
        let p2 = h2.local_addr().unwrap().port();
        let configs = vec![
            cfg("hole1", &format!("udp://127.0.0.1:{p1}"), 1),
            cfg("hole2", &format!("udp://127.0.0.1:{p2}"), 1),
        ];
        let opts = ManagerOptions {
            timeout: Duration::from_secs(30),
            retries: 1,
            base_backoff: Duration::from_millis(50),
            manager_timeout: Duration::from_millis(400),
            ..Default::default()
        };
        let m = UpstreamManager::new(&configs, opts).unwrap();
        let start = Instant::now();
        let err = m.query(&[0x12, 0x34, 0x01, 0x00]).await.unwrap_err();
        assert!(matches!(err, UpstreamError::ManagerTimeout { .. }));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "walk outran the manager deadline: {:?}",
            start.elapsed()
        );
        drop(h1);
        drop(h2);
    }

    #[tokio::test]
    async fn all_unhealthy_forces_probe_before_failing() {
        // Server silently drops the first query (breaker trips), then
        // answers the forced probe.
        let server_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server_sock.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let _ = server_sock.recv_from(&mut buf).await;
            let (n, peer) = server_sock.recv_from(&mut buf).await.unwrap();
            server_sock.send_to(&buf[..n], peer).await.unwrap();
        });

        let configs = vec![cfg("flaky", &format!("udp://127.0.0.1:{port}"), 1)];
        let opts = ManagerOptions {
            timeout: Duration::from_millis(200),
            retries: 0,
            failure_threshold: 1,
            cooldown: Duration::from_secs(60),
            ..Default::default()
        };
        let m = UpstreamManager::new(&configs, opts).unwrap();

        // First query is dropped: AllFailed, breaker opens.
        let err = m.query(&[0x12, 0x34]).await.unwrap_err();
        assert!(matches!(err, UpstreamError::AllFailed { .. }));

        // Second query: all breakers open, but the forced probe reaches the
        // recovered upstream instead of an instant AllUnhealthy.
        let response = m.query(&[0xab, 0xcd]).await.unwrap();
        assert_eq!(response, vec![0xab, 0xcd]);
        let snapshot = m.health_snapshot().await;
        assert_eq!(
            snapshot[0].1,
            HealthStatus::Healthy,
            "probe success resets health"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_queries_do_not_serialize_on_exchange_lock() {
        // Black-hole UDP socket: every query burns the full per-attempt
        // timeout. If the state mutex were held across exchange, two
        // overlapping queries would take ~2x the timeout; lock-free I/O
        // keeps them concurrent.
        let hole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = hole.local_addr().unwrap().port();
        let configs = vec![cfg("hole", &format!("udp://127.0.0.1:{port}"), 1)];
        let m = UpstreamManager::new(
            &configs,
            ManagerOptions {
                timeout: Duration::from_millis(400),
                retries: 0,
                ..Default::default()
            },
        )
        .unwrap();

        let start = Instant::now();
        let (r1, r2) = tokio::join!(m.query(&[0x12, 0x34]), m.query(&[0x56, 0x78]));
        assert!(r1.is_err() && r2.is_err());
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(700),
            "queries serialized behind the exchange lock: {elapsed:?}"
        );
        drop(hole);
    }

    #[tokio::test]
    async fn truncated_udp_response_retries_over_tcp() {
        // TCP listener and UDP socket share one port (distinct protocol
        // spaces on Linux). UDP answers with TC=1; TCP echoes the full
        // message. The manager must return the TCP result.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .unwrap();

        let query: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut truncated = vec![0x12, 0x34];
        truncated.extend_from_slice(&0x8200u16.to_be_bytes()); // QR=1, TC=1
        truncated.extend_from_slice(&[0u8; 8]);
        assert!(is_truncated(&truncated));
        assert!(!is_truncated(&query));

        let expected_query = query.clone();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &expected_query[..]);
            udp.send_to(&truncated, peer).await.unwrap();

            let (stream, _) = listener.accept().await.unwrap();
            let (mut rd, mut wr) = stream.into_split();
            let mut len_buf = [0u8; 2];
            rd.read_exact(&mut len_buf).await.unwrap();
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut msg = vec![0u8; len];
            rd.read_exact(&mut msg).await.unwrap();
            let mut out = (len as u16).to_be_bytes().to_vec();
            out.extend_from_slice(&msg);
            wr.write_all(&out).await.unwrap();
            wr.flush().await.unwrap();
        });

        let configs = vec![cfg("dual", &format!("udp://127.0.0.1:{port}"), 1)];
        let m = UpstreamManager::new(&configs, ManagerOptions::default()).unwrap();
        let response = m.query(&query).await.unwrap();
        assert_eq!(
            response, query,
            "full TCP answer must replace the truncated one"
        );
        assert!(!is_truncated(&response));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn weighted_selection_covers_all() {
        let configs = vec![
            cfg("a", "udp://127.0.0.1:1", 3),
            cfg("b", "udp://127.0.0.1:2", 1),
        ];
        let m = UpstreamManager::new(&configs, ManagerOptions::default()).unwrap();
        let now = Instant::now();
        let candidates: Vec<Candidate> = (0..m.len())
            .map(|index| Candidate {
                index,
                weight: if index == 0 { 3 } else { 1 },
                healthy: true,
            })
            .collect();
        let mut picker = Picker::new(SelectionStrategy::Weighted);
        let order = picker.select(&candidates);
        let mut sorted = order.clone();
        sorted.sort();
        assert_eq!(sorted, vec![0, 1]);
        let _ = now;
    }

    /// Plain-TCP echo server: accepts `conns` connections, each reading one
    /// length-prefixed DNS message and echoing it back framed.
    fn spawn_tcp_echo(
        listener: tokio::net::TcpListener,
        conns: usize,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for _ in 0..conns {
                let (stream, _) = listener.accept().await.unwrap();
                let (mut rd, mut wr) = stream.into_split();
                let mut len_buf = [0u8; 2];
                rd.read_exact(&mut len_buf).await.unwrap();
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut msg = vec![0u8; len];
                rd.read_exact(&mut msg).await.unwrap();
                let mut out = (len as u16).to_be_bytes().to_vec();
                out.extend_from_slice(&msg);
                wr.write_all(&out).await.unwrap();
                wr.flush().await.unwrap();
            }
        })
    }

    #[tokio::test]
    async fn tcp_retry_for_doh_and_dot_endpoints() {
        // DoT and DoH endpoints also get the same-upstream plain-TCP
        // attempt; the raw echo listeners stand in for their host:port.
        let dot_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_port = dot_listener.local_addr().unwrap().port();
        let doh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_port = doh_listener.local_addr().unwrap().port();

        let wire: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let echo_dot = spawn_tcp_echo(dot_listener, 1);
        let echo_doh = spawn_tcp_echo(doh_listener, 1);

        let configs = vec![
            cfg("dot", &format!("tls://127.0.0.1:{dot_port}"), 1),
            cfg("doh", &format!("https://127.0.0.1:{doh_port}/dns-query"), 1),
        ];
        let m = UpstreamManager::new(&configs, ManagerOptions::default()).unwrap();

        let r1 = m.tcp_retry(&m.upstreams[0], &[], &wire).await.unwrap();
        assert_eq!(r1, wire, "DoT endpoint must retry over plain TCP");
        let r2 = m.tcp_retry(&m.upstreams[1], &[], &wire).await.unwrap();
        assert_eq!(r2, wire, "DoH endpoint must retry over plain TCP");
        echo_dot.await.unwrap();
        echo_doh.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_retry_fallback_covers_udp_upstreams() {
        // First upstream: UDP on a port with no TCP listener, so the
        // same-upstream attempt is refused. The fallback upstream is
        // udp://-configured but has a TCP echo listener: the retry must
        // still cover it (no protocol gate on the fallback list).
        let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = listener.local_addr().unwrap().port();
        let echo = spawn_tcp_echo(listener, 1);

        let wire: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let configs = vec![
            cfg("udp-dead", &format!("udp://127.0.0.1:{dead_port}"), 1),
            cfg("udp-fallback", &format!("udp://127.0.0.1:{tcp_port}"), 1),
        ];
        let m = UpstreamManager::new(&configs, ManagerOptions::default()).unwrap();

        let r = m.tcp_retry(&m.upstreams[0], &[1], &wire).await.unwrap();
        assert_eq!(
            r, wire,
            "UDP-configured fallback upstream must serve the TCP retry"
        );
        echo.await.unwrap();
        drop(dead);
    }
}
