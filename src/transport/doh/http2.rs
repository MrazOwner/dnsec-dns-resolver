//! HTTP/2 multiplexing over a single TLS connection via the `h2` crate.
//!
//! A driver task owns the [`h2::client::Connection`] and keeps it pumped
//! (window updates, pings, GOAWAY) for the lifetime of the TLS stream,
//! while [`Http2Session::exchange`] issues requests through the cloned
//! [`h2::client::SendRequest`] handle. Concurrent queries multiplex on
//! independent streams of one connection.

use bytes::Bytes;
use h2::client::{self, SendRequest};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tracing::debug;

use crate::transport::TransportError;

use super::response::{check_body_len, MAX_BODY};

/// One HTTP/2 request/response exchange result.
#[derive(Debug)]
pub struct Http2Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Http2Response {
    /// First value of a header, compared case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// An HTTP/2 session bound to one TLS connection.
pub struct Http2Session {
    sender: SendRequest<Bytes>,
    driver: JoinHandle<()>,
}

impl Http2Session {
    /// Complete the h2 handshake on an established TLS stream.
    pub async fn handshake(stream: TlsStream<TcpStream>) -> Result<Self, TransportError> {
        Self::handshake_with_io(stream).await
    }

    /// Complete the h2 handshake over any async IO (used by tests with
    /// duplex streams; production passes a [`TlsStream`]).
    pub async fn handshake_with_io<S>(stream: S) -> Result<Self, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, connection) = client::handshake(stream)
            .await
            .map_err(|e| TransportError::Http2(e.to_string()))?;
        let driver = tokio::spawn(async move {
            if let Err(e) = connection.await {
                debug!(error = %e, "h2 connection driver finished");
            }
        });
        Ok(Self { sender, driver })
    }

    /// Issue one request. When `post`, `body` is sent as DATA frames;
    /// otherwise the request must carry no body.
    pub async fn exchange(
        &mut self,
        request: http::Request<()>,
        body: Vec<u8>,
        post: bool,
    ) -> Result<Http2Response, TransportError> {
        let mut sender = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(|e| TransportError::Http2(e.to_string()))?;

        let (response, mut send_stream) = sender
            .send_request(request, !post)
            .map_err(|e| TransportError::Http2(e.to_string()))?;
        if post {
            send_stream
                .send_data(Bytes::from(body), true)
                .map_err(|e| TransportError::Http2(e.to_string()))?;
        }

        let response = response
            .await
            .map_err(|e| TransportError::Http2(e.to_string()))?;
        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_ascii_lowercase(),
                    v.to_str().unwrap_or("").to_string(),
                )
            })
            .collect();

        let mut recv = response.into_body();
        let mut body_out = Vec::new();
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.map_err(|e| TransportError::Http2(e.to_string()))?;
            if body_out.len() + chunk.len() > MAX_BODY {
                return Err(TransportError::MessageTooLarge(
                    body_out.len() + chunk.len(),
                ));
            }
            body_out.extend_from_slice(&chunk);
            let _ = recv.flow_control().release_capacity(chunk.len());
        }
        let _ = recv.trailers().await;

        check_body_len(body_out.len())?;
        debug!(status, len = body_out.len(), "doh http/2 response parsed");
        Ok(Http2Response {
            status,
            headers,
            body: body_out,
        })
    }

    /// True once the driver task finished (connection closed or errored).
    pub fn is_closed(&self) -> bool {
        self.driver.is_finished()
    }
}

/// Dropping the session aborts the driver task and releases the stream.
impl Drop for Http2Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request as H2Request;
    use tokio::io::AsyncReadExt as _;
    use tokio::io::AsyncWriteExt as _;

    /// Spawn a minimal h2 server over one half of a duplex stream that
    /// answers every request with a fixed body.
    fn spawn_echo_server(io: tokio::io::DuplexStream, payload: Vec<u8>) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut conn = match h2::server::handshake(io).await {
                Ok(c) => c,
                Err(_) => return,
            };
            while let Some(result) = conn.accept().await {
                let (request, mut respond) = match result {
                    Ok(pair) => pair,
                    Err(_) => return,
                };
                let _ = request;
                let mut send = match respond.send_response(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/dns-message")
                        .body(())
                        .unwrap(),
                    false,
                ) {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let payload = payload.clone();
                let _ = send.send_data(Bytes::from(payload), true);
            }
        })
    }

    #[tokio::test]
    async fn get_roundtrip_over_h2() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = spawn_echo_server(server_io, b"dns-bytes".to_vec());

        let mut session = Http2Session::handshake_with_io(client_io).await.unwrap();
        let request = H2Request::get("https://dns.example/dns-query")
            .body(())
            .unwrap();
        let response = session.exchange(request, Vec::new(), false).await.unwrap();

        assert_eq!(response.status, 200);
        assert_eq!(
            response.header("content-type"),
            Some("application/dns-message")
        );
        assert_eq!(response.body, b"dns-bytes");
        server.abort();
    }

    #[tokio::test]
    async fn post_roundtrip_over_h2() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = spawn_echo_server(server_io, vec![7u8; 32]);

        let mut session = Http2Session::handshake_with_io(client_io).await.unwrap();
        let request = H2Request::post("https://dns.example/.well-known/dns-query")
            .body(())
            .unwrap();
        let response = session
            .exchange(request, vec![1, 2, 3], true)
            .await
            .unwrap();

        assert_eq!(response.status, 200);
        assert_eq!(response.body.len(), 32);
        server.abort();
    }

    #[tokio::test]
    async fn multiplexes_two_requests_on_one_connection() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = spawn_echo_server(server_io, b"shared".to_vec());

        let mut session = Http2Session::handshake_with_io(client_io).await.unwrap();
        let r1 = {
            let request = H2Request::get("https://dns.example/dns-query")
                .body(())
                .unwrap();
            session.exchange(request, Vec::new(), false).await.unwrap()
        };
        let r2 = {
            let request = H2Request::get("https://dns.example/dns-query")
                .body(())
                .unwrap();
            session.exchange(request, Vec::new(), false).await.unwrap()
        };
        assert_eq!(r1.body, b"shared");
        assert_eq!(r2.body, b"shared");
        server.abort();
    }

    #[tokio::test]
    async fn oversized_body_is_rejected() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let server = spawn_echo_server(server_io, vec![0xAB; MAX_BODY + 1]);

        let mut session = Http2Session::handshake_with_io(client_io).await.unwrap();
        let request = H2Request::get("https://dns.example/dns-query")
            .body(())
            .unwrap();
        let result = session.exchange(request, Vec::new(), false).await;
        assert!(matches!(result, Err(TransportError::MessageTooLarge(_))));
        server.abort();
    }

    #[tokio::test]
    async fn write_helper_smoke() {
        let (mut client_io, mut server_io) = tokio::io::duplex(1024);
        server_io.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        client_io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"x");
    }
}
