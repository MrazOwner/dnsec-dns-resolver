//! Lightweight sync and async clients for the `dnsec` daemon.
//!
//! Both clients speak the NDJSON protocol defined in [`proto`] over a Unix
//! domain socket. A fresh connection is used per round trip, which keeps
//! the API trivially safe to share across threads (relevant for the NSS
//! module, where glibc may call from any thread).

pub mod proto;

pub use proto::{
    DnsQuery, DnsResponse, FlushRequest, FlushResponse, Request, Response, StatsRequest,
};

use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use thiserror::Error;
use tokio::net::UnixStream as AsyncUnixStream;

/// Default daemon socket path (matches the `server.uds` config convention).
pub const DEFAULT_SOCKET: &str = "/run/dnsec/dnsec.sock";

/// Default per-operation timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors surfaced by the client.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Socket-level failure (connect, read, write).
    #[error("daemon I/O error: {0}")]
    Io(#[from] io::Error),
    /// The daemon's reply could not be decoded or did not match the request.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The operation exceeded its timeout.
    #[error("daemon timed out after {0:?}")]
    Timeout(Duration),
}

pub type Result<T> = std::result::Result<T, ClientError>;

fn protocol(msg: impl Into<String>) -> ClientError {
    ClientError::Protocol(msg.into())
}

/// Synchronous client over a Unix domain socket.
#[derive(Debug)]
pub struct Client {
    path: String,
    timeout: Duration,
}

impl Client {
    /// Create a client pointed at `path` with the default timeout.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Client {
            path: path.as_ref().display().to_string(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Create a client pointed at [`DEFAULT_SOCKET`].
    pub fn connect_default() -> Self {
        Client::new(DEFAULT_SOCKET)
    }

    /// Override the per-operation timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Resolve `name` of type `qtype` (class IN, no DO bit), returning the
    /// raw DNS response bytes.
    pub fn query(&mut self, name: &str, qtype: u16) -> Result<Vec<u8>> {
        self.query_opts(name, qtype, 1, false)
    }

    /// Resolve with explicit qclass and DNSSEC OK bit.
    pub fn query_opts(
        &mut self,
        name: &str,
        qtype: u16,
        qclass: u16,
        do_bit: bool,
    ) -> Result<Vec<u8>> {
        let req = Request::Query(DnsQuery {
            name: name.to_string(),
            qtype,
            qclass,
            do_bit,
        });
        match self.round_trip(req)? {
            Response::Query(r) => Ok(r.wire),
            other => Err(protocol(format!("expected DNS response, got {other:?}"))),
        }
    }

    /// Fetch the daemon metrics snapshot (`metrics::counters`) as JSON.
    pub fn stats(&mut self) -> Result<serde_json::Value> {
        match self.round_trip(Request::Stats(StatsRequest { stats: true }))? {
            Response::Stats(counters) => Ok(counters),
            other => Err(protocol(format!("expected stats response, got {other:?}"))),
        }
    }

    /// Flush the cache; returns the number of entries cleared.
    pub fn flush(&mut self) -> Result<usize> {
        match self.round_trip(Request::Flush(FlushRequest { flush: true }))? {
            Response::Flush(f) => Ok(f.flushed),
            other => Err(protocol(format!("expected flush response, got {other:?}"))),
        }
    }

    fn round_trip(&mut self, req: Request) -> Result<Response> {
        let mut stream = UnixStream::connect(&self.path).map_err(|e| {
            ClientError::Io(io::Error::new(
                e.kind(),
                format!("connect to {}: {e}", self.path),
            ))
        })?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        proto::write_line(&mut stream, &req)?;
        let line = proto::read_line(&mut stream)?;
        Self::decode(line)
    }

    fn decode(line: Vec<u8>) -> Result<Response> {
        proto::decode_response(&line).map_err(|e| protocol(format!("malformed response: {e}")))
    }
}

/// Async (tokio) client over a Unix domain socket.
#[derive(Debug)]
pub struct AsyncClient {
    path: String,
    timeout: Duration,
}

impl AsyncClient {
    /// Create a client pointed at `path` with the default timeout.
    pub fn new(path: impl AsRef<Path>) -> Self {
        AsyncClient {
            path: path.as_ref().display().to_string(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Create a client pointed at [`DEFAULT_SOCKET`].
    pub fn connect_default() -> Self {
        AsyncClient::new(DEFAULT_SOCKET)
    }

    /// Override the per-operation timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Resolve `name` of type `qtype` (class IN, no DO bit), returning the
    /// raw DNS response bytes.
    pub async fn query(&self, name: &str, qtype: u16) -> Result<Vec<u8>> {
        self.query_opts(name, qtype, 1, false).await
    }

    /// Resolve with explicit qclass and DNSSEC OK bit.
    pub async fn query_opts(
        &self,
        name: &str,
        qtype: u16,
        qclass: u16,
        do_bit: bool,
    ) -> Result<Vec<u8>> {
        let req = Request::Query(DnsQuery {
            name: name.to_string(),
            qtype,
            qclass,
            do_bit,
        });
        match self.round_trip(req).await? {
            Response::Query(r) => Ok(r.wire),
            other => Err(protocol(format!("expected DNS response, got {other:?}"))),
        }
    }

    /// Fetch the daemon metrics snapshot (`metrics::counters`) as JSON.
    pub async fn stats(&self) -> Result<serde_json::Value> {
        match self
            .round_trip(Request::Stats(StatsRequest { stats: true }))
            .await?
        {
            Response::Stats(counters) => Ok(counters),
            other => Err(protocol(format!("expected stats response, got {other:?}"))),
        }
    }

    /// Flush the cache; returns the number of entries cleared.
    pub async fn flush(&self) -> Result<usize> {
        match self
            .round_trip(Request::Flush(FlushRequest { flush: true }))
            .await?
        {
            Response::Flush(f) => Ok(f.flushed),
            other => Err(protocol(format!("expected flush response, got {other:?}"))),
        }
    }

    async fn round_trip(&self, req: Request) -> Result<Response> {
        let stream = AsyncUnixStream::connect(&self.path).await.map_err(|e| {
            ClientError::Io(io::Error::new(
                e.kind(),
                format!("connect to {}: {e}", self.path),
            ))
        })?;
        let (rd, mut wr) = stream.into_split();
        let mut rd = tokio::io::BufReader::new(rd);
        let write_fut = proto::write_line_async(&mut wr, &req);
        let read_fut = proto::read_line_async(&mut rd);
        let line = tokio::time::timeout(self.timeout, async {
            write_fut.await?;
            read_fut.await
        })
        .await
        .map_err(|_| ClientError::Timeout(self.timeout))??;
        Client::decode(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_construction() {
        let c = Client::connect_default();
        assert_eq!(c.path, DEFAULT_SOCKET);
        let a = AsyncClient::new("/tmp/x.sock").with_timeout(Duration::from_secs(1));
        assert_eq!(a.path, "/tmp/x.sock");
    }

    #[test]
    fn connection_refused_maps_to_io_error() {
        let mut c = Client::new("/nonexistent/dnsec.sock");
        let err = c.query("example.com", 1).unwrap_err();
        assert!(matches!(err, ClientError::Io(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn async_connection_refused_maps_to_io_error() {
        let c = AsyncClient::new("/nonexistent/dnsec.sock");
        let err = c.query("example.com", 1).await.unwrap_err();
        assert!(matches!(err, ClientError::Io(_)), "got {err:?}");
    }
}
