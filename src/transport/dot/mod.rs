//! DNS over TLS (DoT, RFC 7858): length-prefixed DNS messages over a TLS
//! session, default port 853.

pub mod framing;
pub mod tls;

use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tracing::{debug, trace};

use crate::transport::TransportError;

pub use framing::{read_framed, write_framed};

/// DoT client: one TLS session carrying sequential framed queries.
#[derive(Debug)]
pub struct DotTransport {
    stream: TlsStream<TcpStream>,
    host: String,
    port: u16,
    timeout: Duration,
}

impl DotTransport {
    /// Establish a TLS session to `host:port` (port 853 by convention).
    ///
    /// `pin`, when present, is the raw 32-byte SHA-256 digest a certificate
    /// in the peer chain must match.
    pub async fn connect(
        host: &str,
        port: u16,
        pin: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Self, TransportError> {
        let stream = tls::connect_tls(host, port, &[], pin, timeout).await?;
        Ok(Self {
            stream,
            host: host.to_string(),
            port,
            timeout,
        })
    }

    /// The peer hostname (SNI) this transport is connected to.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The peer port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// One framed request/response exchange on the existing TLS session.
    async fn exchange(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        write_framed(&mut self.stream, wire).await?;
        read_framed(&mut self.stream).await
    }
}

impl crate::transport::DnsTransport for DotTransport {
    async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        trace!(host = %self.host, port = self.port, len = wire.len(), "dot query");
        match timeout(self.timeout, self.exchange(wire)).await {
            Ok(result) => {
                debug!(host = %self.host, port = self.port, "dot response received");
                result
            }
            Err(_elapsed) => {
                trace!(host = %self.host, "dot query timed out");
                Err(TransportError::Timeout)
            }
        }
    }

    fn description(&self) -> String {
        format!("tls://{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_to_closed_port_fails() {
        // Port 1 on loopback refuses connections quickly.
        let result =
            DotTransport::connect("127.0.0.1", 1, None, std::time::Duration::from_millis(500))
                .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn connect_to_unresolvable_host_fails() {
        let result = DotTransport::connect(
            "this-host-does-not-exist.invalid",
            853,
            None,
            std::time::Duration::from_millis(500),
        )
        .await;
        assert!(matches!(result, Err(TransportError::Resolve(_))));
    }
}
