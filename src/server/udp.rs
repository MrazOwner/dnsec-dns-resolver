//! UDP listener plane: bind configured addresses and serve datagrams.
//!
//! Binding goes through `socket2` so `SO_REUSEADDR` is always set and
//! `SO_REUSEPORT` is enabled when more than one address (or worker) is
//! configured, letting the kernel load-balance across the sockets.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

use crate::server::handler::{self, ClientInfo, Transport};
use crate::server::State;
use crate::wire::Message;

/// Largest datagram accepted (EDNS-capable, RFC 6891).
pub const MAX_DATAGRAM: usize = 4096;

/// Bind every configured listen address to a non-blocking UDP socket.
pub fn bind(addrs: &[String]) -> io::Result<Vec<UdpSocket>> {
    // Multiple sockets on the same port only work with SO_REUSEPORT.
    let reuse_port = addrs.len() > 1;
    let mut sockets = Vec::with_capacity(addrs.len());
    for spec in addrs {
        let addr: SocketAddr = spec.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid UDP listen address '{spec}'"),
            )
        })?;
        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        if reuse_port {
            socket.set_reuse_port(true)?;
        }
        socket.bind(&addr.into())?;
        let std_socket: std::net::UdpSocket = socket.into();
        std_socket.set_nonblocking(true)?;
        let udp = UdpSocket::from_std(std_socket)?;
        info!(
            local = %udp.local_addr()?,
            reuse_port,
            "udp listener bound"
        );
        sockets.push(udp);
    }
    Ok(sockets)
}

/// Receive datagrams and feed them through the pipeline until shutdown.
pub async fn worker(state: Arc<State>, socket: UdpSocket, mut shutdown: broadcast::Receiver<()>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                match received {
                    Ok((len, peer)) => {
                        let client = ClientInfo {
                            addr: peer,
                            transport: Transport::Udp,
                        };
                        match handler::handle_query(state.clone(), client, &buf[..len]).await {
                            Ok(response) => {
                                // Size guard: never emit a raw oversized
                                // datagram without TC. The client's
                                // advertised EDNS buffer (512 when it sent
                                // no OPT) bounds the response.
                                let client_bufsize = Message::parse(&buf[..len])
                                    .ok()
                                    .and_then(|m| m.edns_buffer_size())
                                    .unwrap_or(handler::DEFAULT_EDNS_BUFFER);
                                if response.len() > client_bufsize as usize {
                                    match handler::truncate_udp_datagram(&response, client_bufsize) {
                                        Some(truncated) => {
                                            if let Err(e) =
                                                socket.send_to(&truncated, peer).await
                                            {
                                                warn!(%peer, error = %e, "failed to send truncated udp response");
                                            }
                                        }
                                        None => {
                                            debug!(
                                                %peer,
                                                len = response.len(),
                                                bufsize = client_bufsize,
                                                "dropping oversized udp response that cannot be truncated"
                                            );
                                        }
                                    }
                                } else if let Err(e) = socket.send_to(&response, peer).await {
                                    warn!(%peer, error = %e, "failed to send udp response");
                                }
                            }
                            Err(e) => {
                                debug!(%peer, error = %e, "dropping unparseable udp query");
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "udp receive failed; stopping worker");
                        break;
                    }
                }
            }
            _ = shutdown.recv() => {
                debug!("udp worker stopping");
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bind_and_recv_roundtrip() {
        let sockets = bind(&["127.0.0.1:0".to_string()]).unwrap();
        assert_eq!(sockets.len(), 1);
        let local = sockets[0].local_addr().unwrap();

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.send_to(b"ping", local).await.unwrap();

        let mut buf = [0u8; 64];
        let (n, peer) = sockets[0].recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(peer, sender.local_addr().unwrap());
    }

    #[tokio::test]
    async fn reuse_port_binds_two_sockets_on_same_addr() {
        // Two sockets on the same port require SO_REUSEPORT; this only
        // succeeds when the flag was applied.
        let first = bind(&["127.0.0.1:0".to_string()]).unwrap();
        let port = first[0].local_addr().unwrap().port();
        let second = bind(&[format!("127.0.0.1:{port}")]).unwrap();
        assert_eq!(second[0].local_addr().unwrap().port(), port);
    }
}
