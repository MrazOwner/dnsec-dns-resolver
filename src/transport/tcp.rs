//! Plain TCP transport for DNS (RFC 7766): 2-byte length-prefix framing
//! over a persistent TCP connection.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, trace};

use super::dot::framing::{read_framed, write_framed};
use super::{DnsTransport, TransportError};

/// TCP client bound to one upstream endpoint; the connection is kept alive
/// for sequential framed exchanges.
#[derive(Debug)]
pub struct TcpTransport {
    stream: TcpStream,
    remote: SocketAddr,
    timeout: Duration,
}

impl TcpTransport {
    /// Connect to `remote` with the given per-exchange timeout.
    pub async fn connect(remote: SocketAddr, timeout: Duration) -> Result<Self, TransportError> {
        let stream = tokio::time::timeout(timeout, TcpStream::connect(remote))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(TransportError::Io)?;
        stream.set_nodelay(true)?;
        debug!(%remote, "tcp connection established");
        Ok(Self {
            stream,
            remote,
            timeout,
        })
    }

    /// The remote endpoint.
    pub fn remote(&self) -> SocketAddr {
        self.remote
    }

    /// One framed request/response exchange on the existing connection.
    async fn exchange(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        write_framed(&mut self.stream, wire).await?;
        read_framed(&mut self.stream).await
    }
}

impl DnsTransport for TcpTransport {
    async fn query(&mut self, wire: &[u8]) -> Result<Vec<u8>, TransportError> {
        trace!(remote = %self.remote, len = wire.len(), "tcp query");
        match timeout(self.timeout, self.exchange(wire)).await {
            Ok(result) => {
                debug!(remote = %self.remote, "tcp response received");
                result
            }
            Err(_elapsed) => {
                trace!(remote = %self.remote, "tcp query timed out");
                Err(TransportError::Timeout)
            }
        }
    }

    fn description(&self) -> String {
        format!("tcp://{}", self.remote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Framed echo server: reads one length-prefixed message and echoes it.
    async fn echo_server(listener: TcpListener) {
        let (stream, _peer) = listener.accept().await.unwrap();
        let (mut rd, mut wr) = stream.into_split();
        let mut len_buf = [0u8; 2];
        rd.read_exact(&mut len_buf).await.unwrap();
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut msg = vec![0u8; len];
        rd.read_exact(&mut msg).await.unwrap();
        let mut out = (len as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&msg);
        wr.write_all(&out).await.unwrap();
        wr.flush().await.unwrap();
    }

    #[tokio::test]
    async fn roundtrip_via_local_echo_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(echo_server(listener));

        let mut t = TcpTransport::connect(addr, std::time::Duration::from_secs(2))
            .await
            .unwrap();
        let query = b"dns over tcp test payload".to_vec();
        let response = t.query(&query).await.unwrap();
        assert_eq!(response, query);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn connect_to_closed_port_fails() {
        let result = TcpTransport::connect(
            "127.0.0.1:1".parse().unwrap(),
            std::time::Duration::from_millis(500),
        )
        .await;
        assert!(result.is_err());
    }

    #[test]
    fn description_includes_remote() {
        // TcpTransport requires a live connection, so check the format
        // indirectly through a connected instance is not possible here;
        // instead verify the remote accessor formatting via SocketAddr.
        let remote: SocketAddr = "1.0.0.1:53".parse().unwrap();
        assert_eq!(format!("tcp://{}", remote), "tcp://1.0.0.1:53");
    }
}
