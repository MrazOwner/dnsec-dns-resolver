//! QUIC/TLS setup for DoQ: rustls client configuration with the bundled
//! Mozilla roots and the `doq` ALPN, plus peer-certificate pin verification
//! and quinn error mapping.

use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use rustls::RootCertStore;

use crate::transport::TransportError;

/// Build the quinn client configuration trusting the bundled Mozilla root
/// set and offering `alpn_protocols` (DoQ offers `"doq"`, RFC 9250 §8.1).
// The ring provider is deprecated upstream (no post-quantum support), but
// aws-lc-rs is not available in this offline environment; ring is used.
#[allow(deprecated)]
pub fn client_config(
    alpn_protocols: &[&'static str],
) -> Result<quinn::ClientConfig, TransportError> {
    let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe default protocol versions are valid")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    let quic = QuicClientConfig::try_from(config)
        .map_err(|e| TransportError::Unsupported(format!("quic client config: {e}")))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
}

/// Verify the peer certificate chain of an established QUIC connection
/// against a raw 32-byte SHA-256 pin (same semantics as DoT/DoH).
pub fn verify_conn_pin(
    conn: &quinn::Connection,
    host: &str,
    pin: &[u8],
) -> Result<(), TransportError> {
    let certs: Option<Vec<rustls_pki_types::CertificateDer<'static>>> = conn
        .peer_identity()
        .and_then(|id| {
            id.downcast::<Vec<rustls_pki_types::CertificateDer<'static>>>()
                .ok()
        })
        .map(|boxed| *boxed);
    crate::transport::dot::tls::verify_chain_pin(host, certs.as_deref(), pin)
}

/// Map a quinn endpoint-level error (bad address, missing config, ...) to a
/// [`TransportError`].
pub fn map_connect_error(e: quinn::ConnectError) -> TransportError {
    TransportError::Quic(e.to_string())
}

/// Map a quinn connection-level error (handshake failure, peer close, ...)
/// to a [`TransportError`].
pub fn map_connection_error(e: quinn::ConnectionError) -> TransportError {
    TransportError::Quic(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_builds_with_doq_alpn() {
        let config = client_config(&["doq"]).unwrap();
        // quinn::ClientConfig hides the inner rustls config; building it
        // successfully is the assertion (ring provider + TLS 1.3 + roots).
        let _ = config;
    }

    #[test]
    fn quinn_errors_map_to_quic_variant() {
        let e = quinn::ConnectError::NoDefaultClientConfig;
        assert!(matches!(map_connect_error(e), TransportError::Quic(_)));
        let e = quinn::ConnectionError::TimedOut;
        assert!(matches!(map_connection_error(e), TransportError::Quic(_)));
    }
}
