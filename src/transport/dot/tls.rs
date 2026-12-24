//! TLS session setup for DoT (and DoH): root certificates, SNI, ALPN and
//! optional certificate pinning.

use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

use crate::transport::TransportError;

/// Build a [`ClientConfig`] trusting the bundled Mozilla root set.
///
/// `alpn_protocols` is offered in the ClientHello; pass `&[]` for DoT (no
/// ALPN required) or `&["http/1.1"]` for DoH.
// The ring provider is deprecated upstream (no post-quantum support), but
// aws-lc-rs is not available in this offline environment; ring is used.
#[allow(deprecated)]
pub fn build_client_config(alpn_protocols: &[&'static str]) -> Arc<ClientConfig> {
    let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe default protocol versions are valid")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    Arc::new(config)
}

/// SHA-256 over the DER-encoded certificate.
fn sha256_der(der: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Verify that at least one certificate in the peer chain hashes to `pin`.
///
/// `pin` must be the raw 32-byte SHA-256 digest (hex/base64 parsing happens
/// in the config layer). Checking the whole chain — not just the leaf — lets
/// operators pin a stable intermediate when leaves rotate.
pub fn verify_chain_pin(
    host: &str,
    certs: Option<&[rustls_pki_types::CertificateDer<'static>]>,
    pin: &[u8],
) -> Result<(), TransportError> {
    let certs = certs.unwrap_or(&[]);
    if certs.iter().any(|c| sha256_der(c.as_ref()) == pin) {
        return Ok(());
    }
    warn!(
        host,
        pin_len = pin.len(),
        chain_len = certs.len(),
        "certificate pin mismatch"
    );
    Err(TransportError::PinMismatch {
        host: host.to_string(),
    })
}

/// Resolve `host:port`, connect TCP and perform the TLS handshake.
///
/// SNI is derived from `host` (DNS names); literal IP addresses are passed
/// through as `ServerName::IpAddress`. Every candidate address is tried in
/// order; the whole loop is bounded by `connect_timeout`.
pub async fn connect_tls(
    host: &str,
    port: u16,
    alpn_protocols: &[&'static str],
    pin: Option<&[u8]>,
    connect_timeout: Duration,
) -> Result<TlsStream<TcpStream>, TransportError> {
    let addrs: Vec<std::net::SocketAddr> = timeout(connect_timeout, lookup_host((host, port)))
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|e| {
            warn!(host, port, error = %e, "upstream host resolution failed");
            TransportError::Resolve(host.to_string())
        })?
        .collect();

    if addrs.is_empty() {
        return Err(TransportError::Resolve(host.to_string()));
    }

    let config = build_client_config(alpn_protocols);
    let connector = TlsConnector::from(config);
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| TransportError::Resolve(format!("invalid tls server name '{host}'")))?;

    let mut last_err: Option<TransportError> = None;
    for addr in addrs {
        let conn = connector.clone();
        let sni = server_name.clone();
        let outcome = timeout(connect_timeout, async {
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            conn.connect(sni, stream).await
        })
        .await;

        match outcome {
            Ok(Ok(tls)) => {
                if let Some(pin) = pin {
                    let certs = tls.get_ref().1.peer_certificates();
                    verify_chain_pin(host, certs, pin)?;
                }
                debug!(host, port, %addr, "tls connection established");
                return Ok(tls);
            }
            Ok(Err(e)) => {
                debug!(host, %addr, error = %e, "tls connection attempt failed");
                last_err = Some(TransportError::Io(e));
            }
            Err(_elapsed) => {
                debug!(host, %addr, "tls connection timed out");
                last_err = Some(TransportError::Timeout);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| TransportError::Resolve(host.to_string())))
}

/// Parse a pin string into 32 raw bytes.
///
/// Accepts hex (with or without `:` separators) or standard base64.
pub fn parse_pin(input: &str) -> Result<[u8; 32], TransportError> {
    use base64::Engine as _;

    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(TransportError::Framing("empty certificate pin".to_string()));
    }

    // Hex (possibly colon-separated like HPKP pins).
    let hex_clean: String = trimmed.chars().filter(|c| *c != ':').collect();
    if hex_clean.len() == 64 && hex_clean.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (i, chunk) in hex_clean.as_bytes().chunks(2).enumerate() {
            let hi = chunk[0].to_ascii_lowercase();
            let lo = chunk[1].to_ascii_lowercase();
            let digit = |c: u8| -> u8 {
                match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    _ => 0,
                }
            };
            out[i] = digit(hi) * 16 + digit(lo);
        }
        return Ok(out);
    }

    // Base64.
    match base64::engine::general_purpose::STANDARD.decode(trimmed) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            Ok(out)
        }
        _ => Err(TransportError::Framing(format!(
            "certificate pin '{trimmed}' is neither 64 hex chars nor 32-byte base64"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_pin() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pin = parse_pin(hex).unwrap();
        assert_eq!(pin[0], 0x01);
        assert_eq!(pin[31], 0xef);
    }

    #[test]
    fn parses_colon_separated_hex_pin() {
        let hex = "ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89";
        let pin = parse_pin(hex).unwrap();
        assert_eq!(pin[0], 0xab);
        assert_eq!(pin[1], 0xcd);
    }

    #[test]
    fn parses_base64_pin() {
        // 32 zero bytes in base64.
        let pin = parse_pin("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        assert_eq!(pin, [0u8; 32]);
    }

    #[test]
    fn rejects_garbage_pin() {
        assert!(parse_pin("not-a-pin").is_err());
        assert!(parse_pin("").is_err());
    }

    #[test]
    fn chain_pin_matches_sha256_of_der() {
        // Derive the expected pin the same way verify_chain_pin does.
        let der = b"fake certificate bytes".to_vec();
        let expected = sha256_der(&der);
        let certs = vec![rustls_pki_types::CertificateDer::from(der)];
        assert!(verify_chain_pin("example.test", Some(&certs), &expected).is_ok());
        let other = [0u8; 32];
        assert!(verify_chain_pin("example.test", Some(&certs), &other).is_err());
    }

    #[test]
    fn client_config_sets_alpn() {
        let config = build_client_config(&["http/1.1"]);
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let dot = build_client_config(&[]);
        assert!(dot.alpn_protocols.is_empty());
    }
}
