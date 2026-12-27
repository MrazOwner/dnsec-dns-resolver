//! Keep-alive connection pooling for the stream transports (TCP, DoT,
//! DoH, DoQ).
//!
//! Idle connections are stored LIFO and expire after `idle_timeout`; the
//! pool never exceeds `max_idle` entries. UDP is connectionless and does
//! not use the pool.

use std::time::{Duration, Instant};

use tracing::{debug, trace};

use crate::config::validate::Endpoint;
use crate::transport::DnsTransport;
use crate::transport::{DohTransport, DoqTransport, DotTransport, TcpTransport, TransportError};

/// Tuning knobs for a [`ConnectionPool`].
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Maximum number of idle connections kept per upstream.
    pub max_idle: usize,
    /// Idle connections older than this are discarded on take.
    pub idle_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_idle: 4,
            idle_timeout: Duration::from_secs(60),
        }
    }
}

/// A pooled stream connection, tagged by transport kind.
#[derive(Debug)]
pub enum PooledConn {
    Tcp(TcpTransport),
    Dot(Box<DotTransport>),
    Doh(DohTransport),
    Doq(Box<DoqTransport>),
}

impl PooledConn {
    /// Establish a fresh connection for `endpoint` using the shared timeout
    /// and optional certificate pin (stream transports only).
    pub async fn connect(
        endpoint: &Endpoint,
        pin: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Self, TransportError> {
        match endpoint.protocol {
            crate::config::validate::Protocol::Tcp => {
                let addr = resolve_single(&endpoint.host, endpoint.port, timeout).await?;
                Ok(PooledConn::Tcp(TcpTransport::connect(addr, timeout).await?))
            }
            crate::config::validate::Protocol::Tls => Ok(PooledConn::Dot(Box::new(
                DotTransport::connect(&endpoint.host, endpoint.port, pin, timeout).await?,
            ))),
            crate::config::validate::Protocol::Https => Ok(PooledConn::Doh(DohTransport::new(
                endpoint.host.clone(),
                endpoint.port,
                endpoint.path.clone(),
                pin.map(|p| p.to_vec()),
                timeout,
            ))),
            crate::config::validate::Protocol::Quic => Ok(PooledConn::Doq(Box::new(
                DoqTransport::connect(&endpoint.host, endpoint.port, pin, timeout).await?,
            ))),
            other => Err(TransportError::Unsupported(format!(
                "connection pooling does not support protocol '{}'",
                other.as_str()
            ))),
        }
    }

    /// Perform one query exchange on this connection.
    pub async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        match self {
            PooledConn::Tcp(t) => t.query(wire).await,
            PooledConn::Dot(t) => t.query(wire).await,
            // DoH lazily establishes its TLS session on first use.
            PooledConn::Doh(t) => t.query(wire).await,
            PooledConn::Doq(t) => t.query(wire).await,
        }
    }

    /// Transport kind name for logs.
    pub fn kind(&self) -> &'static str {
        match self {
            PooledConn::Tcp(_) => "tcp",
            PooledConn::Dot(_) => "tls",
            PooledConn::Doh(_) => "https",
            PooledConn::Doq(_) => "quic",
        }
    }

    /// Whether the connection is currently established (DoH connects
    /// lazily, so this is false until the first query).
    pub fn is_established(&self) -> bool {
        match self {
            PooledConn::Tcp(_) | PooledConn::Dot(_) => true,
            PooledConn::Doh(t) => t.has_connection(),
            PooledConn::Doq(t) => t.has_connection(),
        }
    }
}

/// Resolve a host:port to a single socket address (first result), bounded
/// by `timeout` so a slow resolve cannot stretch the connection budget.
pub(crate) async fn resolve_single(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<std::net::SocketAddr, TransportError> {
    let mut addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|_| TransportError::Resolve(host.to_string()))?;
    addrs
        .next()
        .ok_or_else(|| TransportError::Resolve(host.to_string()))
}

/// LIFO pool of idle keep-alive connections for one upstream.
#[derive(Debug)]
pub struct ConnectionPool {
    config: PoolConfig,
    /// (inserted_at, conn), most recently released last.
    idle: Vec<(Instant, PooledConn)>,
}

impl ConnectionPool {
    pub fn new(config: PoolConfig) -> Self {
        Self {
            config,
            idle: Vec::new(),
        }
    }

    /// Take an idle connection, discarding any that expired. Returns `None`
    /// when the pool is empty or everything expired.
    pub fn take(&mut self) -> Option<PooledConn> {
        let now = Instant::now();
        self.idle
            .retain(|(ts, _)| now.duration_since(*ts) < self.config.idle_timeout);
        self.idle.pop().map(|(_, conn)| conn)
    }

    /// Return a connection to the pool for reuse. Evicts the oldest entry
    /// when over `max_idle`.
    pub fn put(&mut self, conn: PooledConn) {
        if self.idle.len() >= self.config.max_idle {
            let evicted = self.idle.remove(0);
            debug!(
                kind = evicted.1.kind(),
                "evicting oldest pooled connection (pool full)"
            );
        }
        trace!(kind = conn.kind(), "connection returned to pool");
        self.idle.push((Instant::now(), conn));
    }

    /// Number of idle (possibly expired) connections held.
    pub fn len(&self) -> usize {
        self.idle.len()
    }

    pub fn is_empty(&self) -> bool {
        self.idle.is_empty()
    }

    /// Drop every idle connection (e.g. after repeated failures).
    pub fn clear(&mut self) {
        self.idle.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool_config() -> PoolConfig {
        PoolConfig {
            max_idle: 2,
            idle_timeout: Duration::from_millis(50),
        }
    }

    #[tokio::test]
    async fn doh_conn_is_lazy_and_reports_kind() {
        let endpoint = Endpoint::parse("https://dns.example/dns-query").unwrap();
        let conn = PooledConn::connect(&endpoint, None, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(conn.kind(), "https");
        assert!(!conn.is_established(), "DoH connects lazily");
    }

    #[tokio::test]
    async fn udp_is_not_poolable() {
        let endpoint = Endpoint::parse("udp://1.1.1.1:53").unwrap();
        let result = PooledConn::connect(&endpoint, None, Duration::from_secs(1)).await;
        assert!(matches!(result, Err(TransportError::Unsupported(_))));
    }

    #[tokio::test]
    async fn put_and_take_lifo() {
        let mut pool = ConnectionPool::new(pool_config());
        let endpoint = Endpoint::parse("https://dns.example/dns-query").unwrap();
        let c1 = PooledConn::connect(&endpoint, None, Duration::from_secs(1))
            .await
            .unwrap();
        let c2 = PooledConn::connect(&endpoint, None, Duration::from_secs(1))
            .await
            .unwrap();
        pool.put(c1);
        pool.put(c2);
        assert_eq!(pool.len(), 2);
        let taken = pool.take().unwrap();
        assert_eq!(taken.kind(), "https");
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test]
    async fn pool_respects_max_idle() {
        let mut pool = ConnectionPool::new(pool_config());
        let endpoint = Endpoint::parse("https://dns.example/dns-query").unwrap();
        for _ in 0..4 {
            let c = PooledConn::connect(&endpoint, None, Duration::from_secs(1))
                .await
                .unwrap();
            pool.put(c);
        }
        assert_eq!(pool.len(), 2, "max_idle enforced");
    }

    #[tokio::test]
    async fn idle_connections_expire() {
        let mut pool = ConnectionPool::new(pool_config());
        let endpoint = Endpoint::parse("https://dns.example/dns-query").unwrap();
        let c = PooledConn::connect(&endpoint, None, Duration::from_secs(1))
            .await
            .unwrap();
        pool.put(c);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(pool.take().is_none(), "expired connection discarded");
        assert!(pool.is_empty());
    }

    #[tokio::test]
    async fn resolve_single_is_bounded_by_timeout() {
        // Same contract as UdpTransport::query: the lookup must respect the
        // deadline instead of inheriting the resolver's retry budget.
        let start = Instant::now();
        let result = resolve_single(
            "dnsec-bounded-resolve-probe.invalid",
            53,
            Duration::from_millis(100),
        )
        .await;
        assert!(result.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "resolve_single took {:?}; timeout not applied",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn resolve_single_accepts_literal_addresses() {
        let addr = resolve_single("127.0.0.1", 53, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(addr.port(), 53);
        assert!(addr.ip().is_loopback());
    }

    #[tokio::test]
    async fn doq_pool_dispatch_via_local_server() {
        use crate::transport::doq::{test_server, DoqTransport};
        let (addr, server) = test_server::spawn(&[b"doq"], true);

        // Direct construction with a config trusting the test certificate:
        // PooledConn::Doq::query must round-trip over the local server.
        let mut conn = PooledConn::Doq(Box::new(
            DoqTransport::new(
                "127.0.0.1".into(),
                addr.port(),
                None,
                Duration::from_secs(2),
            )
            .with_client_config(test_server::client_config(&["doq"])),
        ));
        assert_eq!(conn.kind(), "quic");
        assert!(!conn.is_established(), "lazy until the first query");
        let query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let response = conn.query(&query).await.unwrap();
        assert_eq!(response, test_server::canned_response(&query));
        assert!(conn.is_established());

        // Protocol::Quic dispatch: PooledConn::connect must reach the DoQ
        // handshake (Quic error on the untrusted self-signed cert) instead
        // of the old Unsupported arm.
        let endpoint = Endpoint::parse(&format!("quic://127.0.0.1:{}", addr.port())).unwrap();
        let result = PooledConn::connect(&endpoint, None, Duration::from_secs(2)).await;
        assert!(
            matches!(result, Err(TransportError::Quic(_))),
            "expected Quic dispatch, got {result:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn tcp_poolable_via_loopback_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = Endpoint::parse(&format!("tcp://{}", addr)).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = stream;
            // Hold the connection open briefly so the client can query.
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let conn = PooledConn::connect(&endpoint, None, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(conn.kind(), "tcp");
        assert!(conn.is_established());
        server.await.unwrap();
    }
}
