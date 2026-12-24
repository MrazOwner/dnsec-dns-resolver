//! TLS setup for DoH: rustls client config offering ALPN `h2` and
//! `http/1.1`, plus connection establishment with optional pinning.
//!
//! The negotiated ALPN protocol decides whether the exchange runs over
//! [`super::http1`] or [`super::http2`].

use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::transport::dot::tls as dot_tls;
use crate::transport::TransportError;

/// ALPN protocols offered during the TLS handshake, preferred first.
pub const DOH_ALPN: &[&str] = &["h2", "http/1.1"];

/// rustls [`ClientConfig`] trusting the bundled Mozilla root set with the
/// DoH ALPN list configured.
pub fn build_client_config() -> Arc<ClientConfig> {
    dot_tls::build_client_config(DOH_ALPN)
}

/// Resolve `host:port`, connect TCP and complete the TLS handshake.
///
/// When `pin` is `Some`, at least one certificate in the peer chain must
/// hash (SHA-256) to those bytes.
pub async fn connect(
    host: &str,
    port: u16,
    pin: Option<&[u8]>,
    connect_timeout: Duration,
) -> Result<TlsStream<TcpStream>, TransportError> {
    dot_tls::connect_tls(host, port, DOH_ALPN, pin, connect_timeout).await
}

/// The ALPN protocol negotiated during the handshake, if any.
pub fn negotiated_alpn(stream: &TlsStream<TcpStream>) -> Option<String> {
    stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned())
}

/// True when the server selected HTTP/2 via ALPN.
pub fn is_http2(stream: &TlsStream<TcpStream>) -> bool {
    negotiated_alpn(stream).as_deref() == Some("h2")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::debug;

    #[test]
    fn alpn_order_prefers_h2() {
        assert_eq!(DOH_ALPN, &["h2", "http/1.1"]);
    }

    #[test]
    fn client_config_carries_doh_alpn() {
        let config = build_client_config();
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn debug_log_helper_compiles() {
        // Smoke test that tracing usage stays valid.
        debug!(alpn = ?negotiated_alpn_dummy(), "test");
    }

    fn negotiated_alpn_dummy() -> Option<String> {
        None
    }
}
