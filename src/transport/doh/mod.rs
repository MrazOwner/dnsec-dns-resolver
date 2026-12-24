//! DNS over HTTPS (DoH, RFC 8484).
//!
//! The TLS handshake offers ALPN `h2` and `http/1.1`; the negotiated
//! protocol selects the exchange engine:
//!
//! - [`http1`]: manual HTTP/1.1 with keep-alive connection reuse.
//! - [`http2`]: multiplexed HTTP/2 over a single connection (`h2` crate).
//!
//! Requests are POSTed with `Content-Type: application/dns-message`
//! ([`request::build_post`]); GET with a `?dns=` base64url parameter is
//! available for servers that prefer it. Responses are checked for status
//! 200, the DNS media type, the 64 KiB body cap and — as an anti-hijack
//! measure — that the DNS header ID and question echo the query
//! ([`response::anti_hijack_check`]).

pub mod http1;
pub mod http2;
pub mod request;
pub mod response;
pub mod tls;
pub mod uri;

pub use http2::{Http2Response, Http2Session};
pub use uri::{DohUri, UriError, DEFAULT_PORT, WELL_KNOWN_PATH};

use std::time::Duration;

use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tracing::{debug, trace};

use crate::transport::TransportError;

/// Live HTTP session attached to a [`DohTransport`].
enum Session {
    Http1(Box<TlsStream<TcpStream>>),
    Http2(Http2Session),
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Session::Http1(_) => f.write_str("Session::Http1"),
            Session::Http2(_) => f.write_str("Session::Http2"),
        }
    }
}

/// DoH client bound to one upstream endpoint.
///
/// The TLS connection (and, for HTTP/2, the multiplexed session) is
/// established lazily on the first query and kept alive across queries.
#[derive(Debug)]
pub struct DohTransport {
    uri: DohUri,
    pin: Option<Vec<u8>>,
    timeout: Duration,
    session: Option<Session>,
}

impl DohTransport {
    /// Create a transport for `https://host[:port]/path`. No I/O happens
    /// until the first query.
    pub fn new(
        host: String,
        port: u16,
        path: String,
        pin: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Self {
        Self {
            uri: DohUri::from_parts(host, port, path),
            pin,
            timeout,
            session: None,
        }
    }

    /// Create a transport from a pre-parsed [`DohUri`].
    pub fn from_uri(uri: DohUri, pin: Option<Vec<u8>>, timeout: Duration) -> Self {
        Self {
            uri,
            pin,
            timeout,
            session: None,
        }
    }

    /// The upstream host name (also used for SNI and the Host header).
    pub fn host(&self) -> &str {
        &self.uri.host
    }

    /// The request path, e.g. `/dns-query` or `/.well-known/dns-query`.
    pub fn path(&self) -> &str {
        &self.uri.path
    }

    /// The parsed endpoint URI.
    pub fn uri(&self) -> &DohUri {
        &self.uri
    }

    /// Whether a session (TLS connection, possibly upgraded to h2) is held.
    pub fn has_connection(&self) -> bool {
        match &self.session {
            Some(Session::Http1(_)) => true,
            Some(Session::Http2(s)) => !s.is_closed(),
            None => false,
        }
    }

    /// Establish (or re-establish) the TLS session and pick the HTTP
    /// engine from the negotiated ALPN protocol.
    async fn ensure_session(&mut self) -> Result<(), TransportError> {
        if self.has_connection() {
            return Ok(());
        }
        trace!(host = %self.uri.host, "establishing doh tls connection");
        let stream = tls::connect(
            &self.uri.host,
            self.uri.port,
            self.pin.as_deref(),
            self.timeout,
        )
        .await?;
        if tls::is_http2(&stream) {
            debug!(host = %self.uri.host, "negotiated h2; upgrading to http/2 session");
            let session = Http2Session::handshake(stream).await?;
            self.session = Some(Session::Http2(session));
        } else {
            self.session = Some(Session::Http1(Box::new(stream)));
        }
        Ok(())
    }

    /// One DoH exchange. On failure the session is dropped and retried
    /// once with a fresh TLS connection (handles servers that silently
    /// close idle keep-alive connections or die mid-flight).
    async fn query_with_retry(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.ensure_session().await?;
        match self.exchange(wire).await {
            Ok(body) => Ok(body),
            Err(first) => {
                if matches!(first, TransportError::PinMismatch { .. }) {
                    return Err(first);
                }
                debug!(host = %self.uri.host, error = %first, "doh exchange failed; reconnecting");
                self.session = None;
                self.ensure_session().await?;
                self.exchange(wire).await
            }
        }
    }

    /// Run one request/response cycle on the current session and validate
    /// the reply (status, content type, body cap, anti-hijack echo).
    async fn exchange(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| TransportError::Framing("doh session not established".into()))?;

        let (status, content_type, body) = match session {
            Session::Http1(conn) => {
                let request = request::build_post(&self.uri, wire);
                let response = tokio::time::timeout(self.timeout, http1::exchange(conn, &request))
                    .await
                    .map_err(|_| TransportError::Timeout)??;
                if !response.keep_alive {
                    // Server wants the connection torn down; drop it so the
                    // next query (or the retry path) reconnects.
                    self.session = None;
                }
                (
                    response.status,
                    response.header("content-type").map(str::to_string),
                    response.body,
                )
            }
            Session::Http2(session) => {
                let request = request::build_h2(&self.uri, wire, true);
                let body_bytes = request.body().clone();
                let (parts, _) = request.into_parts();
                let request = http::Request::from_parts(parts, ());
                let response =
                    tokio::time::timeout(self.timeout, session.exchange(request, body_bytes, true))
                        .await
                        .map_err(|_| TransportError::Timeout)??;
                (
                    response.status,
                    response.header("content-type").map(str::to_string),
                    response.body,
                )
            }
        };

        response::check_status(status)?;
        response::check_content_type(content_type.as_deref())?;
        response::check_body_len(body.len())?;
        if body.is_empty() {
            return Err(TransportError::Framing(
                "doh response body is empty".to_string(),
            ));
        }
        response::anti_hijack_check(wire, &body)?;
        Ok(body)
    }
}

impl crate::transport::DnsTransport for DohTransport {
    async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.query_with_retry(wire).await
    }

    fn description(&self) -> String {
        format!("https://{}{}", self.uri.authority(), self.uri.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::DnsTransport;
    use crate::wire::name::Name;
    use crate::wire::question::{qclass, qtype, Question};
    use crate::wire::{Header, Message};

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

    fn matching_response_wire(query_wire: &[u8]) -> Vec<u8> {
        let query = Message::parse(query_wire).unwrap();
        let mut resp = crate::wire::response_for(&query);
        resp.header.id = query.header.id;
        resp.to_bytes()
    }

    #[test]
    fn new_defaults_path_to_well_known() {
        let t = DohTransport::new(
            "dns.example".into(),
            443,
            String::new(),
            None,
            Duration::from_secs(1),
        );
        assert_eq!(t.path(), WELL_KNOWN_PATH);
        assert_eq!(t.host(), "dns.example");
        assert!(!t.has_connection());
    }

    #[test]
    fn explicit_path_is_kept() {
        let t = DohTransport::new(
            "dns.example".into(),
            8443,
            "/dns-query".into(),
            None,
            Duration::from_secs(1),
        );
        assert_eq!(t.path(), "/dns-query");
        assert_eq!(t.description(), "https://dns.example:8443/dns-query");
    }

    #[test]
    fn from_uri_keeps_query() {
        let uri =
            DohUri::parse("https://dns.example/dns-query?ct=application%2Fdns-message").unwrap();
        let t = DohTransport::from_uri(uri, None, Duration::from_secs(1));
        assert_eq!(
            t.uri().query.as_deref(),
            Some("ct=application%2Fdns-message")
        );
    }

    #[tokio::test]
    async fn query_to_dead_endpoint_fails_without_panic() {
        // Port 1 on loopback: nothing listens (connection refused).
        let mut t = DohTransport::new(
            "127.0.0.1".into(),
            1,
            "/dns-query".into(),
            None,
            Duration::from_millis(200),
        );
        let wire = sample_query_wire();
        assert!(t.query(&wire).await.is_err());
    }

    #[test]
    fn anti_hijack_integration_on_sample_messages() {
        let query_wire = sample_query_wire();
        let resp_wire = matching_response_wire(&query_wire);
        assert!(response::anti_hijack_check(&query_wire, &resp_wire).is_ok());
    }
}
