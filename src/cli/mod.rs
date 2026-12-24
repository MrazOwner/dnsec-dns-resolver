//! Operator-facing CLI commands that talk to a running `dnsec` daemon
//! over its Unix domain socket.

pub mod flush;
pub mod query;
pub mod stats;
