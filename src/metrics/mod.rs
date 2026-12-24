//! Runtime metrics: atomic counters exposed by the `dnsec stats` CLI
//! command (fetched from a running server over its UDS control API).

pub mod counters;

pub use counters::{Metrics, Snapshot};
