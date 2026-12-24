//! `dnsec flush` — clear the daemon's response cache.

use std::process::ExitCode;

use client::Client;

/// Run `dnsec flush` against the daemon socket.
pub fn run(socket: &str) -> ExitCode {
    let mut client = Client::new(socket);
    match client.flush() {
        Ok(cleared) => {
            println!("cleared {cleared} cache entries");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("dnsec: flush failed: {e}");
            ExitCode::from(1)
        }
    }
}
