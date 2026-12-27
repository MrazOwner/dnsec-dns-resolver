//! DNS over QUIC (DoQ, RFC 9250): length-prefixed DNS messages exchanged on
//! client-initiated bidirectional QUIC streams over one persistent
//! connection. ALPN is `doq` (§8.1); the default port is 853 (§4.1.1).
//!
//! Each query opens a fresh bidirectional stream (§4.2): the client writes
//! the 2-octet length-prefixed wire message, signals STREAM FIN, then reads
//! the length-prefixed response from the same stream. QUIC multiplexes all
//! streams over the single connection, which is reused across queries; a
//! failed exchange drops the connection so the next query reconnects.
//!
//! Responses are never truncated by the transport (stream framing carries
//! the full message), so no TC retry path is needed for DoQ.

pub mod framing;
pub mod tls;

#[cfg(test)]
pub mod test_server;

use std::net::SocketAddr;
use std::time::Duration;

use quinn::{Connection, Endpoint};
use tokio::net::lookup_host;
use tokio::time::timeout;
use tracing::{debug, trace};

use crate::transport::TransportError;

/// ALPN protocol identifier for DoQ (RFC 9250 §8.1).
pub const ALPN: &str = "doq";

/// Default UDP port reserved for DoQ (RFC 9250 §4.1.1, §8.2).
pub const DEFAULT_PORT: u16 = 853;

/// DoQ client bound to one upstream endpoint.
///
/// The quinn endpoint (and with it the UDP socket) is created on first use;
/// the connection is established on the first query and reused afterwards.
/// Each query runs on its own client-initiated bidirectional stream.
#[derive(Debug)]
pub struct DoqTransport {
    host: String,
    port: u16,
    pin: Option<Vec<u8>>,
    timeout: Duration,
    client_config: Option<quinn::ClientConfig>,
    endpoint: Option<Endpoint>,
    conn: Option<Connection>,
}

impl DoqTransport {
    /// Create a transport for `host:port`. No I/O happens until the first
    /// query (or [`connect`](Self::connect)).
    pub fn new(host: String, port: u16, pin: Option<Vec<u8>>, timeout: Duration) -> Self {
        Self {
            host,
            port,
            pin,
            timeout,
            client_config: None,
            endpoint: None,
            conn: None,
        }
    }

    /// Replace the default client configuration (bundled Mozilla roots +
    /// `doq` ALPN). Useful for custom trust stores, e.g. tests that trust a
    /// self-signed server certificate.
    pub fn with_client_config(mut self, config: quinn::ClientConfig) -> Self {
        self.client_config = Some(config);
        self
    }

    /// Establish the QUIC connection eagerly, bounded by `timeout`.
    ///
    /// `pin`, when present, is the raw 32-byte SHA-256 digest a certificate
    /// in the peer chain must match; a mismatch fails the connect.
    pub async fn connect(
        host: &str,
        port: u16,
        pin: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Self, TransportError> {
        let mut t = Self::new(host.to_string(), port, pin.map(|p| p.to_vec()), timeout);
        t.ensure_conn().await?;
        Ok(t)
    }

    /// The peer hostname this transport is bound to (also used as SNI).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The peer port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether a live QUIC connection is held.
    pub fn has_connection(&self) -> bool {
        self.conn.is_some()
    }

    /// Return the live connection, (re)establishing it when absent or dead.
    pub async fn ensure_conn(&mut self) -> Result<(), TransportError> {
        if let Some(conn) = &self.conn {
            if conn.close_reason().is_none() {
                return Ok(());
            }
            self.conn = None;
        }
        let conn = self.establish().await?;
        self.conn = Some(conn);
        Ok(())
    }

    /// Resolve the host, create/reuse the quinn endpoint and complete the
    /// QUIC handshake, verifying the certificate pin when configured.
    async fn establish(&mut self) -> Result<Connection, TransportError> {
        let addrs: Vec<SocketAddr> =
            timeout(self.timeout, lookup_host((self.host.as_str(), self.port)))
                .await
                .map_err(|_| TransportError::Timeout)?
                .map_err(|_| TransportError::Resolve(self.host.clone()))?
                .collect();
        if addrs.is_empty() {
            return Err(TransportError::Resolve(self.host.clone()));
        }

        // quinn endpoints are single-family: bind to match the first
        // resolved address and create the endpoint once, reusing it across
        // reconnects.
        let endpoint = match &self.endpoint {
            Some(e) => e.clone(),
            None => {
                let bind: SocketAddr = if addrs[0].is_ipv6() {
                    "[::]:0".parse().expect("valid ipv6 bind address")
                } else {
                    "0.0.0.0:0".parse().expect("valid ipv4 bind address")
                };
                let mut endpoint = Endpoint::client(bind).map_err(TransportError::Io)?;
                let config = match self.client_config.take() {
                    Some(c) => c,
                    None => tls::client_config(&[ALPN])?,
                };
                endpoint.set_default_client_config(config);
                self.endpoint = Some(endpoint.clone());
                endpoint
            }
        };

        let mut last_err: Option<TransportError> = None;
        for addr in addrs {
            let connecting = match endpoint.connect(addr, &self.host) {
                Ok(c) => c,
                Err(e) => {
                    // Address-family mismatch or endpoint-level problem:
                    // try the next resolved address.
                    debug!(host = %self.host, %addr, error = %e, "doq connect attempt rejected");
                    last_err = Some(tls::map_connect_error(e));
                    continue;
                }
            };
            match timeout(self.timeout, connecting).await {
                Err(_elapsed) => {
                    debug!(host = %self.host, %addr, "doq handshake timed out");
                    last_err = Some(TransportError::Timeout);
                }
                Ok(Err(e)) => {
                    debug!(host = %self.host, %addr, error = %e, "doq handshake failed");
                    last_err = Some(tls::map_connection_error(e));
                }
                Ok(Ok(conn)) => {
                    if let Some(pin) = self.pin.as_deref() {
                        tls::verify_conn_pin(&conn, &self.host, pin)?;
                    }
                    debug!(host = %self.host, %addr, "doq connection established");
                    return Ok(conn);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| TransportError::Resolve(self.host.clone())))
    }

    /// One query/response cycle on the current connection.
    async fn exchange(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        let conn = self
            .conn
            .as_ref()
            .ok_or_else(|| TransportError::Framing("doq connection not established".into()))?;
        trace!(host = %self.host, len = wire.len(), "doq query");
        let (mut send, mut recv) = conn.open_bi().await.map_err(tls::map_connection_error)?;
        framing::write_framed(&mut send, wire).await?;
        // RFC 9250 §4.2: the client signals STREAM FIN after the query.
        send.finish()
            .map_err(|e| TransportError::Quic(format!("doq stream finish: {e}")))?;
        framing::read_framed(&mut recv).await
    }

    /// One DoQ exchange with reconnect-once-on-error semantics (mirrors
    /// [`DohTransport`](crate::transport::DohTransport)). Timeouts are not
    /// retried: a silent upstream is unlikely to answer on a fresh
    /// connection either, and retrying would double the latency budget.
    async fn query_with_retry(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.ensure_conn().await?;
        match timeout(self.timeout, self.exchange(wire)).await {
            Err(_elapsed) => {
                trace!(host = %self.host, "doq query timed out");
                self.conn = None;
                Err(TransportError::Timeout)
            }
            Ok(Ok(response)) => {
                debug!(host = %self.host, len = response.len(), "doq response received");
                Ok(response)
            }
            Ok(Err(first)) => {
                if matches!(first, TransportError::PinMismatch { .. }) {
                    return Err(first);
                }
                debug!(host = %self.host, error = %first, "doq exchange failed; reconnecting");
                self.conn = None;
                self.ensure_conn().await?;
                timeout(self.timeout, self.exchange(wire))
                    .await
                    .map_err(|_| TransportError::Timeout)?
            }
        }
    }
}

impl crate::transport::DnsTransport for DoqTransport {
    async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.query_with_retry(wire).await
    }

    fn description(&self) -> String {
        format!("quic://{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate::{Endpoint, Protocol};
    use crate::transport::DnsTransport;
    use crate::wire::name::Name;
    use crate::wire::question::{qclass, qtype, Question};
    use crate::wire::Header;
    use std::time::Instant;

    fn sample_query_wire() -> Vec<u8> {
        let mut msg = Vec::new();
        Header {
            id: 0x1234,
            rd: true,
            qdcount: 1,
            ..Header::default()
        }
        .write(&mut msg);
        Question::new(
            Name::from_string("example.org").unwrap(),
            qtype::A,
            qclass::IN,
        )
        .write(&mut msg);
        msg
    }

    #[test]
    fn alpn_constant_is_doq() {
        assert_eq!(ALPN, "doq");
    }

    #[test]
    fn default_port_is_853() {
        assert_eq!(DEFAULT_PORT, 853);
        assert_eq!(Protocol::Quic.default_port(), DEFAULT_PORT);
    }

    #[test]
    fn endpoint_urls_parse_to_doq() {
        let e = Endpoint::parse("quic://9.9.9.9:853").unwrap();
        assert_eq!(e.protocol, Protocol::Quic);
        assert_eq!(e.host, "9.9.9.9");
        assert_eq!(e.port, 853);

        let implicit = Endpoint::parse("quic://9.9.9.9").unwrap();
        assert_eq!(implicit.port, DEFAULT_PORT);

        let h3 = Endpoint::parse("h3://dns.quad9.net").unwrap();
        assert_eq!(h3.protocol, Protocol::Quic);
        assert_eq!(h3.host, "dns.quad9.net");
        assert_eq!(h3.port, DEFAULT_PORT);
    }

    #[test]
    fn new_transport_is_lazy_and_describes_itself() {
        let t = DoqTransport::new("dns.example".into(), 853, None, Duration::from_secs(1));
        assert!(!t.has_connection());
        assert_eq!(t.host(), "dns.example");
        assert_eq!(t.port(), 853);
        assert_eq!(t.description(), "quic://dns.example:853");
    }

    #[test]
    fn client_config_builds() {
        assert!(tls::client_config(&[ALPN]).is_ok());
    }

    #[tokio::test]
    async fn connect_to_unresolvable_host_fails() {
        let result = DoqTransport::connect(
            "this-host-does-not-exist.invalid",
            DEFAULT_PORT,
            None,
            Duration::from_millis(500),
        )
        .await;
        assert!(matches!(result, Err(TransportError::Resolve(_))));
    }

    #[tokio::test]
    async fn roundtrip_with_local_doq_server() {
        let (addr, server) = test_server::spawn(&[ALPN.as_bytes()], true);
        let mut t = DoqTransport::new(
            "127.0.0.1".into(),
            addr.port(),
            None,
            Duration::from_secs(2),
        )
        .with_client_config(test_server::client_config(&[ALPN]));
        t.ensure_conn().await.unwrap();
        assert!(t.has_connection());

        let query = sample_query_wire();
        let expected = test_server::canned_response(&query);
        let response = t.query(&query).await.unwrap();
        assert_eq!(response, expected);

        // Connection reuse: a second query rides the same connection on a
        // fresh stream.
        let response2 = t.query(&query).await.unwrap();
        assert_eq!(response2, expected);
        server.abort();
    }

    #[tokio::test]
    async fn silent_server_times_out() {
        let (addr, server) = test_server::spawn(&[ALPN.as_bytes()], false);
        let mut t = DoqTransport::new(
            "127.0.0.1".into(),
            addr.port(),
            None,
            Duration::from_millis(300),
        )
        .with_client_config(test_server::client_config(&[ALPN]));
        t.ensure_conn().await.unwrap();
        let start = Instant::now();
        let err = t.query(&sample_query_wire()).await.unwrap_err();
        assert!(matches!(err, TransportError::Timeout), "expected Timeout, got {err:?}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timeout not bounded: {:?}",
            start.elapsed()
        );
        server.abort();
    }

    #[tokio::test]
    async fn alpn_mismatch_is_rejected() {
        // Server speaks a different ALPN: the handshake must fail and the
        // error must map to the Quic variant.
        let (addr, server) = test_server::spawn(&[b"h3"], true);
        let mut t = DoqTransport::new(
            "127.0.0.1".into(),
            addr.port(),
            None,
            Duration::from_secs(2),
        )
        .with_client_config(test_server::client_config(&[ALPN]));
        let result = t.ensure_conn().await;
        assert!(
            matches!(result, Err(TransportError::Quic(_))),
            "expected Quic error, got {result:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn pin_matching_succeeds() {
        let (addr, server) = test_server::spawn(&[ALPN.as_bytes()], true);
        let pin = test_server::cert_sha256();
        let mut t = DoqTransport::new(
            "127.0.0.1".into(),
            addr.port(),
            Some(pin.to_vec()),
            Duration::from_secs(2),
        )
        .with_client_config(test_server::client_config(&[ALPN]));
        t.ensure_conn().await.unwrap();
        let query = sample_query_wire();
        let expected = test_server::canned_response(&query);
        assert_eq!(t.query(&query).await.unwrap(), expected);
        server.abort();
    }

    #[tokio::test]
    async fn pin_mismatch_is_rejected() {
        let (addr, server) = test_server::spawn(&[ALPN.as_bytes()], true);
        let wrong = [0u8; 32];
        let mut t = DoqTransport::new(
            "127.0.0.1".into(),
            addr.port(),
            Some(wrong.to_vec()),
            Duration::from_secs(2),
        )
        .with_client_config(test_server::client_config(&[ALPN]));
        let result = t.ensure_conn().await;
        assert!(matches!(result, Err(TransportError::PinMismatch { .. })));
        server.abort();
    }

    #[tokio::test]
    async fn framing_rejects_oversized_message() {
        // Unit-level check of the framing helper without a server.
        let big = vec![0u8; 65536];
        let (addr, server) = test_server::spawn(&[ALPN.as_bytes()], true);
        let mut t = DoqTransport::new(
            "127.0.0.1".into(),
            addr.port(),
            None,
            Duration::from_secs(2),
        )
        .with_client_config(test_server::client_config(&[ALPN]));
        t.ensure_conn().await.unwrap();
        let err = t.query(&big).await.unwrap_err();
        assert!(matches!(err, TransportError::MessageTooLarge(_)));
        server.abort();
        let _ = addr;
    }
}
