//! Transport layer: concrete wire transports for upstream DNS exchanges.
//!
//! - [`UdpTransport`]: connectionless datagram exchange; the OS assigns a
//!   random ephemeral source port for every query.
//! - [`TcpTransport`]: RFC 7766 TCP with 2-byte length-prefix framing.
//! - [`DotTransport`]: DNS over TLS (RFC 7858), default port 853.
//! - [`DohTransport`]: DNS over HTTPS (RFC 8484) via HTTP/1.1 POST.
//! - [`DoqTransport`]: DNS over QUIC (RFC 9250), default port 853.
//!
//! Every transport implements [`DnsTransport`]; [`AnyTransport`] is the
//! enum-based wrapper used for dynamic dispatch by the upstream layer.

pub mod doh;
pub mod doq;
pub mod dot;
pub mod tcp;
pub mod udp;

pub use doh::DohTransport;
pub use doq::DoqTransport;
pub use dot::DotTransport;
pub use tcp::TcpTransport;
pub use udp::UdpTransport;

use thiserror::Error;

/// Default UDP receive buffer size (covers EDNS(0) up to 4096).
pub const DEFAULT_UDP_BUFFER_SIZE: usize = 4096;

/// Largest DNS message that fits the 2-byte length-prefix framing.
pub const MAX_FRAMED_LEN: usize = u16::MAX as usize;

/// Errors that can occur while talking to an upstream over the wire.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("tls error: {0}")]
    Tls(#[from] rustls::Error),

    #[error("timed out waiting for the upstream response")]
    Timeout,

    #[error("dns message of {0} bytes exceeds the {MAX_FRAMED_LEN}-byte framing limit")]
    MessageTooLarge(usize),

    #[error("invalid length-prefixed framing: {0}")]
    Framing(String),

    #[error("certificate pin verification failed for host '{host}'")]
    PinMismatch { host: String },

    #[error("could not resolve host '{0}'")]
    Resolve(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),

    #[error("dns wire error: {0}")]
    Wire(#[from] crate::wire::WireError),

    #[error("DoH response does not match the query: {0}")]
    QueryMismatch(String),

    #[error("http/2 protocol error: {0}")]
    Http2(String),

    #[error("quic error: {0}")]
    Quic(String),
}

/// Uniform interface implemented by every upstream transport.
///
/// `query` sends one DNS message and returns the raw response bytes.
/// Transports that own a persistent connection (TCP, DoT, DoH) take
/// `&mut self` so the stream state can be advanced between exchanges.
#[allow(async_fn_in_trait)]
pub trait DnsTransport {
    /// Send one DNS query and return the raw response bytes.
    async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError>;

    /// Short human-readable description used in logs, e.g. `udp://1.1.1.1:53`.
    fn description(&self) -> String;
}

/// Tagged union of all concrete transports.
///
/// Avoids `dyn` + async-fn complexity while still allowing the upstream
/// manager to dispatch on transport kind at runtime.
#[derive(Debug)]
pub enum AnyTransport {
    Udp(UdpTransport),
    Tcp(TcpTransport),
    Dot(Box<DotTransport>),
    Doh(DohTransport),
    Doq(DoqTransport),
}

impl AnyTransport {
    pub async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        match self {
            AnyTransport::Udp(t) => t.query(wire).await,
            AnyTransport::Tcp(t) => t.query(wire).await,
            AnyTransport::Dot(t) => t.query(wire).await,
            AnyTransport::Doh(t) => t.query(wire).await,
            AnyTransport::Doq(t) => t.query(wire).await,
        }
    }

    /// Transport kind name: `udp`, `tcp`, `tls`, `https` or `quic`.
    pub fn kind(&self) -> &'static str {
        match self {
            AnyTransport::Udp(_) => "udp",
            AnyTransport::Tcp(_) => "tcp",
            AnyTransport::Dot(_) => "tls",
            AnyTransport::Doh(_) => "https",
            AnyTransport::Doq(_) => "quic",
        }
    }
}

impl DnsTransport for AnyTransport {
    async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        AnyTransport::query(self, wire).await
    }

    fn description(&self) -> String {
        match self {
            AnyTransport::Udp(t) => t.description(),
            AnyTransport::Tcp(t) => t.description(),
            AnyTransport::Dot(t) => t.description(),
            AnyTransport::Doh(t) => t.description(),
            AnyTransport::Doq(t) => t.description(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_limit_is_u16_max() {
        assert_eq!(MAX_FRAMED_LEN, 65535);
    }

    #[tokio::test]
    async fn udp_query_to_dead_port_times_out_or_errors() {
        // Port 1 on loopback: nothing listens, so the query must fail
        // (connection refused or timeout) rather than panic.
        let t = UdpTransport::new("127.0.0.1", 1, std::time::Duration::from_millis(200));
        let wire = vec![0u8; 12];
        let result = t.query(&wire, std::time::Duration::from_millis(200)).await;
        assert!(result.is_err());
    }
}
