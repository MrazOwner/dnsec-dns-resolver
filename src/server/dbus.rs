//! Optional D-Bus plane (cargo feature `dbus`).
//!
//! Exposes a systemd-resolved-compatible `org.freedesktop.resolve1` object
//! with a `ResolveHostname` method and `DomainName` / `CurrentDNSServer`
//! properties, routed through the same handler pipeline as UDP/TCP/UDS.

use std::sync::Arc;

use tracing::info;

use crate::server::handler::{self, ClientInfo};
use crate::server::protocol::DnsQuery;
use crate::server::State;
use crate::wire::question::{qclass, qtype};
use crate::wire::Message;

/// Object path of the exported interface.
const OBJECT_PATH: &str = "/org/freedesktop/resolve1";

/// Whether the D-Bus plane should be started.
///
/// The plane is compiled in only under the `dbus` feature; when enabled it
/// always starts (system bus preferred, session bus fallback).
pub fn enabled() -> bool {
    true
}

/// Resolve1 interface implementation backed by the shared resolver state.
pub struct Resolve1 {
    state: Arc<State>,
}

#[zbus::interface(name = "org.freedesktop.resolve1")]
impl Resolve1 {
    /// Resolve `name` to an address record.
    ///
    /// `family` follows the address family constants: `2` (AF_INET) maps to
    /// qtype A, `10` (AF_INET6) maps to qtype AAAA. Returns the DNS rcode
    /// and the full response wire bytes.
    #[zbus(name = "ResolveHostname")]
    async fn resolve_hostname(&self, name: String, family: u32) -> (u32, Vec<u8>) {
        let qtype = match family {
            10 => qtype::AAAA,
            _ => qtype::A,
        };
        let query = DnsQuery {
            name,
            qtype,
            qclass: qclass::IN,
            do_bit: false,
        };
        let msg = match query.build_message() {
            Ok(m) => m,
            Err(_) => return (1, Vec::new()), // FORMERR on unparsable name
        };
        let wire =
            match handler::handle_query(self.state.clone(), ClientInfo::local(), &msg.to_bytes())
                .await
            {
                Ok(bytes) => bytes,
                Err(_) => return (2, Vec::new()), // SERVFAIL
            };
        match Message::parse(&wire) {
            Ok(resp) => (resp.header.rcode as u32, wire),
            Err(_) => (2, wire),
        }
    }

    /// Search domain; the config schema carries none, so always empty.
    #[zbus(property)]
    async fn domain_name(&self) -> String {
        String::new()
    }

    /// Name of the first configured upstream.
    #[zbus(name = "CurrentDNSServer")]
    #[zbus(property)]
    async fn current_dns_server(&self) -> String {
        let manager = self.state.upstreams.load_full();
        manager
            .names()
            .first()
            .map(|s| s.to_string())
            .unwrap_or_default()
    }
}

/// Connect to D-Bus and export the interface until shutdown is signalled.
pub async fn run(
    state: Arc<State>,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let conn = match zbus::Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "system bus unavailable; falling back to session bus");
            zbus::Connection::session().await?
        }
    };

    conn.object_server()
        .at(OBJECT_PATH, Resolve1 { state })
        .await?;
    info!(path = OBJECT_PATH, "dbus resolve1 interface exported");

    // Keep the connection alive until the server signals shutdown.
    let _ = shutdown.recv().await;
    Ok(())
}
