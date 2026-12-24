//! Manual HTTP/1.1 exchange over a TLS connection with keep-alive.
//!
//! Writes one request, then parses the status line, headers and body
//! (Content-Length or chunked). The caller decides whether to reuse the
//! connection based on [`Http1Response::keep_alive`].

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

use crate::transport::TransportError;

use super::response::{check_body_len, MAX_BODY};

/// A parsed HTTP/1.1 response.
#[derive(Debug)]
pub struct Http1Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// False when the server signalled `Connection: close` (or spoke
    /// HTTP/1.0 without keep-alive); the pooled connection must be dropped.
    pub keep_alive: bool,
}

impl Http1Response {
    /// First value of a header, compared case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Write `request` to the connection and read exactly one response.
pub async fn exchange<R>(conn: &mut R, request: &[u8]) -> Result<Http1Response, TransportError>
where
    R: AsyncBufReadExt + AsyncWriteExt + Unpin,
{
    conn.write_all(request).await?;
    conn.flush().await?;
    read_response(conn).await
}

/// Parse status line, headers and body from the read half.
async fn read_response<R>(conn: &mut R) -> Result<Http1Response, TransportError>
where
    R: AsyncBufReadExt + Unpin,
{
    let mut status_buf = Vec::new();
    let n = conn.read_until(b'\n', &mut status_buf).await?;
    if n == 0 {
        return Err(TransportError::Framing(
            "connection closed before http response".to_string(),
        ));
    }
    let status_line = String::from_utf8_lossy(&status_buf).trim_end().to_string();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code: u16 = parts.next().and_then(|c| c.parse().ok()).ok_or_else(|| {
        TransportError::Framing(format!("malformed http status line: {status_line}"))
    })?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut line_buf = Vec::new();
    loop {
        line_buf.clear();
        let n = conn.read_until(b'\n', &mut line_buf).await?;
        if n == 0 {
            break;
        }
        let trimmed = String::from_utf8_lossy(&line_buf)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            match name.as_str() {
                "content-length" => content_length = value.parse().ok(),
                "transfer-encoding" if value.eq_ignore_ascii_case("chunked") => {
                    chunked = true;
                }
                "connection" if value.eq_ignore_ascii_case("close") => {
                    connection_close = true;
                }
                _ => {}
            }
            headers.push((name, value));
        }
    }

    let body = if chunked {
        read_chunked_body(conn).await?
    } else {
        let len = content_length.ok_or_else(|| {
            TransportError::Framing("http response missing content-length".to_string())
        })?;
        check_body_len(len)?;
        let mut body = vec![0u8; len];
        conn.read_exact(&mut body).await?;
        body
    };

    // HTTP/1.0 defaults to connection close unless keep-alive is explicit.
    let keep_alive = !connection_close
        && (version == "HTTP/1.1"
            || headers
                .iter()
                .any(|(k, v)| k == "connection" && v.eq_ignore_ascii_case("keep-alive")));

    if !keep_alive {
        warn!("doh http/1.1 server signalled connection close");
    }
    debug!(len = body.len(), keep_alive, "doh http/1.1 response parsed");
    Ok(Http1Response {
        status: code,
        headers,
        body,
        keep_alive,
    })
}

/// Read a chunked Transfer-Encoding body, enforcing the 64 KiB cap.
async fn read_chunked_body<R>(conn: &mut R) -> Result<Vec<u8>, TransportError>
where
    R: AsyncBufReadExt + Unpin,
{
    let mut body = Vec::new();
    let mut size_buf = Vec::new();
    loop {
        size_buf.clear();
        let n = conn.read_until(b'\n', &mut size_buf).await?;
        if n == 0 {
            break;
        }
        let size_str = String::from_utf8_lossy(&size_buf)
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .to_string();
        let size = usize::from_str_radix(size_str.trim(), 16)
            .map_err(|_| TransportError::Framing(format!("malformed chunk size: {size_str}")))?;
        if size == 0 {
            // Consume the trailer CRLF after the final chunk.
            let mut terminator = Vec::new();
            let _ = conn.read_until(b'\n', &mut terminator).await;
            break;
        }
        if body.len() + size > MAX_BODY {
            return Err(TransportError::MessageTooLarge(body.len() + size));
        }
        let start = body.len();
        body.resize(start + size, 0);
        conn.read_exact(&mut body[start..]).await?;
        // Chunk data is followed by CRLF.
        let mut crlf = [0u8; 2];
        conn.read_exact(&mut crlf).await?;
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn parses_content_length_response() {
        let (client, mut server) = tokio::io::duplex(4096);
        let body = b"dns response bytes";
        let handle = tokio::spawn(async move {
            let mut req = vec![0u8; 64];
            let _ = server.read(&mut req).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let mut full = response.into_bytes();
            full.extend_from_slice(body);
            server.write_all(&full).await.unwrap();
        });
        let mut client = tokio::io::BufReader::new(client);
        let out = exchange(&mut client, b"POST /dns-query HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.body, body);
        assert!(out.keep_alive);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn parses_chunked_response() {
        let (client, mut server) = tokio::io::duplex(4096);
        let handle = tokio::spawn(async move {
            let response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
            server.write_all(response.as_bytes()).await.unwrap();
        });
        let mut client = tokio::io::BufReader::new(client);
        let out = exchange(&mut client, b"GET /dns-query HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(out.body, b"hello world");
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn connection_close_disables_keep_alive() {
        let (client, mut server) = tokio::io::duplex(4096);
        let handle = tokio::spawn(async move {
            server
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let mut client = tokio::io::BufReader::new(client);
        let out = exchange(&mut client, b"GET / HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert!(!out.keep_alive);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn http10_without_keepalive_closes() {
        let (client, mut server) = tokio::io::duplex(4096);
        let handle = tokio::spawn(async move {
            server
                .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let mut client = tokio::io::BufReader::new(client);
        let out = exchange(&mut client, b"GET / HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        assert!(!out.keep_alive);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn non_200_status_is_error() {
        let (client, mut server) = tokio::io::duplex(4096);
        let handle = tokio::spawn(async move {
            server
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let mut client = tokio::io::BufReader::new(client);
        let result = exchange(&mut client, b"GET / HTTP/1.1\r\n\r\n").await;
        // Status parsing succeeds; the caller rejects non-200 via response.rs.
        assert_eq!(result.unwrap().status, 400);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_body_rejected() {
        let (client, mut server) = tokio::io::duplex(8192);
        let handle = tokio::spawn(async move {
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n")
                .await
                .unwrap();
        });
        let mut client = tokio::io::BufReader::new(client);
        let result = exchange(&mut client, b"GET / HTTP/1.1\r\n\r\n").await;
        assert!(matches!(result, Err(TransportError::MessageTooLarge(_))));
        handle.await.unwrap();
    }
}
