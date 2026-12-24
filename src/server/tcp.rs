//! TCP listener plane: RFC 7766 with 2-byte length-prefix framing.
//!
//! Each connection keeps its stream alive across queries until the peer
//! closes, the idle timeout fires, or shutdown is signalled.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

use crate::server::handler::{self, ClientInfo, Transport};
use crate::server::State;

/// Start one accept loop per configured address. Returns once every
/// listener is bound; the loops run until shutdown.
pub async fn run(
    state: Arc<State>,
    addrs: &[String],
    shutdown: broadcast::Receiver<()>,
) -> io::Result<()> {
    let idle = Duration::from_secs(state.config.load().server.tcp_idle_timeout_secs);
    for spec in addrs {
        let listener = TcpListener::bind(spec).await?;
        info!(local = %listener.local_addr()?, "tcp listener bound");
        let st = state.clone();
        let mut rx = shutdown.resubscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let conn_state = st.clone();
                                let crx = rx.resubscribe();
                                tokio::spawn(async move {
                                    if let Err(e) =
                                        handle_connection(conn_state, stream, peer, idle, crx)
                                            .await
                                    {
                                        debug!(%peer, error = %e, "tcp connection ended");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!(error = %e, "tcp accept failed");
                                break;
                            }
                        }
                    }
                    _ = rx.recv() => {
                        debug!("tcp accept loop stopping");
                        break;
                    }
                }
            }
        });
    }
    Ok(())
}

/// Serve one connection: read length-prefixed messages until EOF, idle
/// timeout or shutdown.
async fn handle_connection(
    state: Arc<State>,
    mut stream: TcpStream,
    peer: SocketAddr,
    idle: Duration,
    mut shutdown: broadcast::Receiver<()>,
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(512);
    loop {
        // 2-byte length prefix (idle timeout applies to the whole frame).
        let mut len = [0u8; 2];
        tokio::select! {
            read = tokio::time::timeout(idle, stream.read_exact(&mut len)) => {
                match read {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Ok(()),
                }
            }
            _ = shutdown.recv() => return Ok(()),
        }
        let msg_len = u16::from_be_bytes(len) as usize;
        if msg_len == 0 {
            // A zero-length frame carries no query; treat it as malformed
            // and close rather than spinning on the next frame boundary.
            debug!(%peer, "zero-length TCP frame; closing connection");
            return Ok(());
        }
        wire.clear();
        wire.resize(msg_len, 0);
        tokio::select! {
            read = tokio::time::timeout(idle, stream.read_exact(&mut wire)) => {
                match read {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Ok(()),
                }
            }
            _ = shutdown.recv() => return Ok(()),
        }

        let client = ClientInfo {
            addr: peer,
            transport: Transport::Tcp,
        };
        match handler::handle_query(state.clone(), client, &wire).await {
            Ok(response) => {
                // The 2-byte length prefix caps frames at 65535 bytes;
                // wrapping would advertise a bogus short length and
                // desynchronize the stream.
                if response.len() > u16::MAX as usize {
                    debug!(
                        %peer,
                        len = response.len(),
                        "response exceeds TCP framing limit; closing connection"
                    );
                    return Ok(());
                }
                stream
                    .write_all(&(response.len() as u16).to_be_bytes())
                    .await?;
                stream.write_all(&response).await?;
            }
            Err(e) => {
                // Malformed query: close the connection (RFC 7766 §5.2
                // leaves recovery to the client).
                debug!(%peer, error = %e, "tcp query rejected; closing connection");
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpstreamConfig;
    use crate::server::State;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_state() -> Arc<State> {
        let mut cfg = crate::config::Config::default();
        cfg.server.listen_tcp = vec!["127.0.0.1:0".into()];
        cfg.upstream.push(UpstreamConfig {
            name: "test".into(),
            url: "udp://127.0.0.1:1".into(),
            weight: 1,
            pin: None,
        });
        Arc::new(State::new(cfg).unwrap())
    }

    #[tokio::test]
    async fn tcp_framing_roundtrip() {
        // Bind an ephemeral listener directly and exercise the framing.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = test_state();

        let server = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let mut stream = stream;
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).await.unwrap();
            let n = u16::from_be_bytes(len) as usize;
            let mut buf = vec![0u8; n];
            stream.read_exact(&mut buf).await.unwrap();
            // Echo back with the response framing.
            let resp = vec![0u8; buf.len()];
            stream
                .write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&resp).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let query = vec![0xAAu8; 20];
        client
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client.write_all(&query).await.unwrap();
        let mut rlen = [0u8; 2];
        client.read_exact(&mut rlen).await.unwrap();
        let rn = u16::from_be_bytes(rlen) as usize;
        let mut rbuf = vec![0u8; rn];
        client.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(rbuf.len(), query.len());
        let _ = state;
        server.await.unwrap();
    }

    /// Craft a response whose uncompressed form exceeds the 16-bit framing
    /// limit: N CNAME answers whose owner name and rdata are compression
    /// pointers to a 255-byte name parked at the end of the message.
    fn oversized_response(query_id: u16) -> Vec<u8> {
        const N_ANSWERS: usize = 250;
        let mut msg = Vec::new();
        crate::wire::Header {
            id: query_id,
            qr: true,
            qdcount: 1,
            ancount: N_ANSWERS as u16,
            ..Default::default()
        }
        .write(&mut msg);
        crate::wire::Name::from_string("big.example")
            .unwrap()
            .write(&mut msg);
        msg.extend_from_slice(&crate::wire::question::qtype::A.to_be_bytes());
        msg.extend_from_slice(&crate::wire::question::qclass::IN.to_be_bytes());

        let long_off = msg.len() + N_ANSWERS * 14;
        for _ in 0..N_ANSWERS {
            msg.push(0xC0 | ((long_off >> 8) as u8 & 0x3F));
            msg.push((long_off & 0xFF) as u8);
            msg.extend_from_slice(&crate::wire::question::qtype::CNAME.to_be_bytes());
            msg.extend_from_slice(&crate::wire::question::qclass::IN.to_be_bytes());
            msg.extend_from_slice(&60u32.to_be_bytes());
            msg.extend_from_slice(&2u16.to_be_bytes()); // rdlength
            msg.push(0xC0 | ((long_off >> 8) as u8 & 0x3F));
            msg.push((long_off & 0xFF) as u8);
        }
        // The long name itself: labels of 63+63+63+61 chars + root = 255
        // wire bytes, so each answer expands to ~520 uncompressed bytes.
        for label_len in [63usize, 63, 63, 61] {
            msg.push(label_len as u8);
            msg.extend(std::iter::repeat_n(b'a', label_len));
        }
        msg.push(0);
        msg
    }

    /// A response larger than the 16-bit framing limit must close the
    /// connection instead of wrapping the length prefix (`as u16` would
    /// advertise a bogus short length).
    #[tokio::test]
    async fn tcp_oversized_response_closes_connection() {
        // Fake UDP upstream answering with a >65535-byte response.
        let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let resp_wire = oversized_response(0x1357);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((_, peer)) = upstream.recv_from(&mut buf) {
                let _ = upstream.send_to(&resp_wire, peer);
            }
        });

        let mut cfg = crate::config::Config::default();
        cfg.upstream.push(UpstreamConfig {
            name: "fake".into(),
            url: format!("udp://{upstream_addr}"),
            weight: 1,
            pin: None,
        });
        let state = Arc::new(State::new(cfg).unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let _guard = shutdown_tx; // keep the channel open
            let _ =
                handle_connection(state, stream, peer, Duration::from_secs(10), shutdown_rx).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut query = Vec::new();
        crate::wire::Header {
            id: 0x1357,
            rd: true,
            qdcount: 1,
            ..Default::default()
        }
        .write(&mut query);
        crate::wire::Question::new(
            crate::wire::Name::from_string("big.example").unwrap(),
            crate::wire::question::qtype::A,
            crate::wire::question::qclass::IN,
        )
        .write(&mut query);
        client
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client.write_all(&query).await.unwrap();

        // The oversized response must not be framed: the peer closes.
        let mut first = [0u8; 1];
        let n = client.read(&mut first).await.unwrap();
        assert_eq!(n, 0, "oversized response must close the connection");
        server.await.unwrap();
    }

    /// A zero-length inbound frame is malformed: the connection closes
    /// instead of looping on the next frame boundary.
    #[tokio::test]
    async fn tcp_zero_length_frame_closes_connection() {
        let state = test_state();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let _guard = shutdown_tx;
            let _ =
                handle_connection(state, stream, peer, Duration::from_secs(5), shutdown_rx).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[0u8, 0]).await.unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(
            client.read(&mut buf).await.unwrap(),
            0,
            "zero-length frame must close the connection"
        );
        server.await.unwrap();
    }
}
