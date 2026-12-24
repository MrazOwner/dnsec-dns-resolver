//! Connectionless UDP transport for DNS (RFC 7766 over UDP).
//!
//! Each query binds a fresh ephemeral local socket, so the OS picks a random
//! source port per exchange. This avoids response cross-talk between
//! concurrent queries and improves spoofing resistance. The remote host is
//! resolved per query so upstream DNS names can change without a restart.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tracing::{trace, warn};

use super::{DnsTransport, TransportError, DEFAULT_UDP_BUFFER_SIZE};

/// Sends raw DNS datagrams to a fixed remote endpoint.
#[derive(Debug, Clone)]
pub struct UdpTransport {
    host: String,
    port: u16,
    timeout: Duration,
    buffer_size: usize,
}

impl UdpTransport {
    /// Create a transport for `host:port` with the given per-query timeout.
    pub fn new(host: impl Into<String>, port: u16, timeout: Duration) -> Self {
        Self {
            host: host.into(),
            port,
            timeout,
            buffer_size: DEFAULT_UDP_BUFFER_SIZE,
        }
    }

    /// Override the receive buffer size (clamped to at least 512 bytes).
    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buffer_size = size.max(512);
        self
    }

    /// The configured remote endpoint as `(host, port)`.
    pub fn remote(&self) -> (String, u16) {
        (self.host.clone(), self.port)
    }

    /// Bind an ephemeral local socket, preferring the address family that
    /// matches the resolved remote. Port 0 lets the OS assign a random
    /// source port.
    async fn bind_socket(&self, remote: SocketAddr) -> Result<UdpSocket, TransportError> {
        let candidates: [&str; 2] = if remote.is_ipv6() {
            ["[::]:0", "0.0.0.0:0"]
        } else {
            ["0.0.0.0:0", "[::]:0"]
        };
        for candidate in candidates {
            match UdpSocket::bind(candidate).await {
                Ok(socket) => {
                    let local = socket
                        .local_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_default();
                    trace!(local, remote = %remote, "bound ephemeral udp source socket");
                    return Ok(socket);
                }
                Err(e) => {
                    trace!(candidate, error = %e, "udp bind candidate failed");
                }
            }
        }
        Err(TransportError::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "could not bind a local udp socket",
        )))
    }

    /// Send `wire` and wait for the response datagram.
    async fn exchange(
        &self,
        socket: &UdpSocket,
        remote: SocketAddr,
        wire: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        socket.send_to(wire, remote).await?;
        let mut buf = vec![0u8; self.buffer_size];
        let (received, peer) = socket.recv_from(&mut buf).await?;
        if peer != remote {
            warn!(expected = %remote, actual = %peer, "udp response from unexpected peer");
        }
        buf.truncate(received);
        if buf.is_empty() {
            return Err(TransportError::Framing("empty udp response".to_string()));
        }
        Ok(buf)
    }

    /// Resolve the remote host to its first socket address.
    async fn resolve(&self) -> Result<SocketAddr, TransportError> {
        let mut addrs = tokio::net::lookup_host((self.host.as_str(), self.port))
            .await
            .map_err(|_| TransportError::Resolve(self.host.clone()))?;
        addrs
            .next()
            .ok_or_else(|| TransportError::Resolve(self.host.clone()))
    }
}

impl UdpTransport {
    /// Send `wire` and wait for the response datagram, bounded by `timeout`.
    ///
    /// Each call binds a fresh ephemeral socket; `&self` is enough because
    /// nothing is shared between exchanges. Resolution, binding and the
    /// exchange all live inside ONE deadline, so a slow or hanging resolve
    /// (e.g. a nested NSS self-loop) cannot exceed `timeout`.
    pub async fn query(&self, wire: &[u8], timeout: Duration) -> Result<Vec<u8>, TransportError> {
        match tokio::time::timeout(timeout, self.query_inner(wire)).await {
            Ok(result) => result,
            Err(_elapsed) => {
                trace!(host = %self.host, port = self.port, "udp query timed out (resolve or exchange)");
                Err(TransportError::Timeout)
            }
        }
    }

    /// Resolve, bind and exchange as one unit of work (deadline-free).
    async fn query_inner(&self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        let remote = self.resolve().await?;
        let socket = self.bind_socket(remote).await?;
        self.exchange(&socket, remote, wire).await
    }
}

impl DnsTransport for UdpTransport {
    async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        let timeout = self.timeout;
        UdpTransport::query(self, wire, timeout).await
    }

    fn description(&self) -> String {
        format!("udp://{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    /// Minimal DNS query: id=0x1234, RD=1, one question for `a.example` A/IN.
    fn sample_query() -> Vec<u8> {
        vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 1, b'a', 7,
            b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00, 0x00, 0x01, 0x00, 0x01,
        ]
    }

    #[tokio::test]
    async fn roundtrip_via_local_echo_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            server.send_to(&buf[..n], peer).await.unwrap();
        });

        let t = UdpTransport::new("127.0.0.1", addr.port(), std::time::Duration::from_secs(2));
        let query = sample_query();
        let response = t
            .query(&query, std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(response, query);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn query_times_out_when_no_response() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let t = UdpTransport::new(
            "127.0.0.1",
            addr.port(),
            std::time::Duration::from_millis(150),
        );
        let result = t
            .query(&sample_query(), std::time::Duration::from_millis(150))
            .await;
        assert!(matches!(result, Err(TransportError::Timeout)));
    }

    #[tokio::test]
    async fn inherent_query_takes_explicit_timeout() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            server.send_to(&buf[..n], peer).await.unwrap();
        });

        // Immutable receiver: query(&self, wire, timeout) per the spec.
        let t = UdpTransport::new("127.0.0.1", addr.port(), Duration::from_secs(2));
        let query = sample_query();
        let response = t.query(&query, Duration::from_secs(2)).await.unwrap();
        assert_eq!(response, query);
        handle.await.unwrap();
    }

    #[test]
    fn description_includes_endpoint() {
        let t = UdpTransport::new("1.1.1.1", 53, std::time::Duration::from_secs(1));
        assert_eq!(t.description(), "udp://1.1.1.1:53");
    }

    #[tokio::test]
    async fn unresolvable_host_errors() {
        let t = UdpTransport::new(
            "this-host-does-not-exist.invalid",
            53,
            std::time::Duration::from_millis(500),
        );
        let result = t
            .query(&sample_query(), std::time::Duration::from_millis(500))
            .await;
        assert!(matches!(result, Err(TransportError::Resolve(_))));
    }

    #[tokio::test]
    async fn slow_or_hanging_resolve_is_bounded_by_timeout() {
        // Resolve now happens inside the query deadline: whatever the
        // resolver does (fast NXDOMAIN, slow search-domain walk, or a
        // ~12s nested NSS self-loop hang), the query must return an error
        // within the timeout plus a small scheduling slack -- never after
        // the resolver's own multi-second retry budget.
        let t = UdpTransport::new(
            "dnsec-bounded-resolve-probe.invalid",
            53,
            std::time::Duration::from_millis(100),
        );
        let start = std::time::Instant::now();
        let result = t
            .query(&sample_query(), std::time::Duration::from_millis(100))
            .await;
        assert!(result.is_err(), "bounded resolve must surface an error");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "query took {:?}; resolve was not bounded by the timeout",
            start.elapsed()
        );
    }
}
