//! Unix domain socket listener plane (stream mode, local API).
//!
//! One JSON object per line per connection: a [`Request`] (DNS query or
//! `{"stats":true}` control message) in, a [`Response`] out.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

use crate::server::handler::{self, ClientInfo};
use crate::server::protocol::{DnsResponse, Request, Response};
use crate::server::State;

/// Accept UDS connections until shutdown.
pub async fn run(
    state: Arc<State>,
    path: &str,
    mut shutdown: broadcast::Receiver<()>,
) -> io::Result<()> {
    // A stale socket file from a previous crash would block bind().
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    // connect() requires write access on the socket file, but the umask
    // default (0755) grants it only to the owner. The NSS module runs as
    // the querying user, so every local account must be able to connect.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777))?;
    info!(path, "uds listener bound");

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let st = state.clone();
                        let crx = shutdown.resubscribe();
                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(st, stream, crx).await {
                                debug!(error = %e, "uds connection ended");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "uds accept failed");
                        break;
                    }
                }
            }
            _ = shutdown.recv() => {
                debug!("uds listener stopping");
                break;
            }
        }
    }

    let _ = std::fs::remove_file(path);
    Ok(())
}

/// Serve one connection: read JSON lines, dispatch, write JSON lines.
async fn handle_connection(
    state: Arc<State>,
    stream: UnixStream,
    mut shutdown: broadcast::Receiver<()>,
) -> io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    loop {
        let line = tokio::select! {
            next = lines.next_line() => next?,
            _ = shutdown.recv() => return Ok(()),
        };
        let Some(line) = line else {
            return Ok(()); // EOF
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match serde_json::from_str::<Request>(trimmed) {
            Ok(Request::Query(query)) => {
                let wire = match query.build_message() {
                    Ok(msg) => msg.to_bytes(),
                    Err(e) => {
                        write_line(&mut writer, &error_json(format!("invalid query: {e}"))).await?;
                        continue;
                    }
                };
                match handler::handle_query(state.clone(), ClientInfo::local(), &wire).await {
                    Ok(bytes) => {
                        let resp = Response::Query(DnsResponse { wire: bytes });
                        write_line(
                            &mut writer,
                            &serde_json::to_string(&resp).unwrap_or_default(),
                        )
                        .await?;
                    }
                    Err(e) => {
                        write_line(&mut writer, &error_json(e.to_string())).await?;
                    }
                }
            }
            Ok(Request::Stats(_)) => {
                let resp = Response::Stats(state.metrics.snapshot());
                match serde_json::to_string(&resp) {
                    Ok(json) => write_line(&mut writer, &json).await?,
                    Err(e) => {
                        write_line(&mut writer, &error_json(e.to_string())).await?;
                    }
                }
            }
            Ok(Request::Flush(_)) => {
                let cleared = state.cache.len();
                state.cache.clear();
                let resp = Response::Flushed { flushed: cleared };
                match serde_json::to_string(&resp) {
                    Ok(json) => write_line(&mut writer, &json).await?,
                    Err(e) => {
                        write_line(&mut writer, &error_json(e.to_string())).await?;
                    }
                }
            }
            Err(e) => {
                write_line(&mut writer, &error_json(e.to_string())).await?;
            }
        }
    }
}

async fn write_line<W: AsyncWriteExt + Unpin>(writer: &mut W, json: &str) -> io::Result<()> {
    writer.write_all(json.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    Ok(())
}

fn error_json(message: String) -> String {
    serde_json::to_string(&serde_json::json!({ "error": message }))
        .unwrap_or_else(|_| format!("{{\"error\": \"{}\"}}", message.replace('"', "'")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpstreamConfig;
    use crate::server::protocol::DnsQuery;
    use crate::wire::question::{qclass, qtype};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    /// Spawn a tiny UDP responder that echoes queries with QR=1 so the
    /// handler's anti-spoof checks pass and a response is produced.
    fn spawn_fake_upstream() -> std::net::SocketAddr {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf) {
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80; // set QR bit
                let _ = socket.send_to(&resp, peer);
            }
        });
        addr
    }

    #[tokio::test]
    async fn uds_query_and_stats_roundtrip() {
        let upstream_addr = spawn_fake_upstream();

        let dir = std::env::temp_dir().join("dnsec-uds-test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!("test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let mut cfg = crate::config::Config::default();
        cfg.upstream.push(UpstreamConfig {
            name: "test".into(),
            url: format!("udp://{upstream_addr}"),
            weight: 1,
            pin: None,
        });
        let state = Arc::new(State::new(cfg).unwrap());

        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let run_state = state.clone();
        let run_path = path.clone();
        let server = tokio::spawn(async move {
            let _ = run(run_state, run_path.to_str().unwrap(), shutdown_rx).await;
        });

        // Wait for the socket to appear.
        let stream = loop {
            match UnixStream::connect(&path).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            }
        };
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();

        // DNS query through the full pipeline.
        let query = DnsQuery {
            name: "example.com".into(),
            qtype: qtype::A,
            qclass: qclass::IN,
            do_bit: false,
        };
        writer
            .write_all(serde_json::to_string(&query).unwrap().as_bytes())
            .await
            .unwrap();
        writer.write_all(b"\n").await.unwrap();
        let resp_line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
            .await
            .expect("query response timed out")
            .unwrap()
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&resp_line).unwrap();
        assert!(
            value.get("wire").is_some(),
            "expected wire response, got: {resp_line}"
        );

        // Stats control request.
        writer.write_all(b"{\"stats\":true}\n").await.unwrap();
        let stats_line = tokio::time::timeout(std::time::Duration::from_secs(5), lines.next_line())
            .await
            .expect("stats response timed out")
            .unwrap()
            .unwrap();
        assert!(stats_line.contains("queries_total"), "got: {stats_line}");

        // Flush control request.
        writer.write_all(b"{\"flush\":true}\n").await.unwrap();
        let flush_line = tokio::time::timeout(std::time::Duration::from_secs(5), lines.next_line())
            .await
            .expect("flush response timed out")
            .unwrap()
            .unwrap();
        assert!(flush_line.contains("flushed"), "got: {flush_line}");

        let _ = shutdown_tx.send(());
        let _ = server.await;
        let _ = std::fs::remove_file(&path);
    }

    /// The socket file must end up world-accessible (0777): connect() needs
    /// write permission, and the NSS module runs as the querying user, not
    /// as the daemon owner.
    #[tokio::test]
    async fn uds_socket_is_world_accessible() {
        let dir = std::env::temp_dir().join("dnsec-uds-mode-test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!("mode-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let mut cfg = crate::config::Config::default();
        cfg.upstream.push(UpstreamConfig {
            name: "test".into(),
            url: "udp://127.0.0.1:1".into(),
            weight: 1,
            pin: None,
        });
        let state = Arc::new(State::new(cfg).unwrap());

        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let run_state = state.clone();
        let run_path = path.clone();
        let server = tokio::spawn(async move {
            let _ = run(run_state, run_path.to_str().unwrap(), shutdown_rx).await;
        });

        // bind() and chmod() are separate steps; poll through the window
        // where the socket exists but the mode is not yet applied.
        #[cfg(unix)]
        let mode = loop {
            let m = std::fs::metadata(&path)
                .map(|meta| meta.permissions().mode() & 0o777)
                .unwrap_or(u32::MAX);
            if m == 0o777 {
                break m;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };

        #[cfg(unix)]
        assert_eq!(
            mode, 0o777,
            "uds socket must be connectable by every local user"
        );

        let _ = shutdown_tx.send(());
        let _ = server.await;
        let _ = std::fs::remove_file(&path);
    }
}
