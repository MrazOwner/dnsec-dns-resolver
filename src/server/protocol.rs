//! JSON protocol spoken over the Unix domain socket (and reused by the
//! D-Bus bridge).
//!
//! Each UDS connection carries one JSON object per line. A line is either a
//! [`DnsQuery`] (resolved through the normal pipeline) or a
//! [`StatsRequest`] control message (answered with a metrics snapshot).

use std::sync::atomic::{AtomicU16, Ordering};

use serde::{Deserialize, Serialize};

use crate::metrics::Snapshot;
use crate::wire::rdata::{rtype, Edns, RData};
use crate::wire::WireError;
use crate::wire::{Header, Message, Name, Question, Record};

/// Default EDNS buffer size advertised on synthesized UDS queries.
pub const DEFAULT_EDNS_BUFFER_SIZE: u16 = 1232;

/// Seed for the synthetic query-ID counter (time-derived, avoids 0).
fn id_seed() -> u16 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u16)
        .unwrap_or(0x1234);
    nanos | 0x0001
}

static NEXT_ID: AtomicU16 = AtomicU16::new(0);

fn next_query_id() -> u16 {
    let seed = NEXT_ID.load(Ordering::Relaxed);
    if seed == 0 {
        NEXT_ID.store(id_seed(), Ordering::Relaxed);
    }
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// A DNS resolution request: name, type, class and the DNSSEC OK bit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsQuery {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    #[serde(default)]
    pub do_bit: bool,
}

impl DnsQuery {
    /// Serialize the request as a DNS query message, including an OPT
    /// pseudo-record when `do_bit` is set (the DO bit lives in the OPT TTL
    /// field per RFC 6891 §6.1.3).
    pub fn build_message(&self) -> Result<Message, WireError> {
        let name = Name::from_string(&self.name)?;
        let mut msg = Message {
            header: Header {
                id: next_query_id(),
                rd: true,
                qdcount: 1,
                ..Header::default()
            },
            questions: vec![Question::new(name, self.qtype, self.qclass)],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
        };
        if self.do_bit {
            let opt = Record::new(
                Name::root(),
                rtype::OPT,
                DEFAULT_EDNS_BUFFER_SIZE,
                0x8000, // DO bit in the TTL field
                RData::Opt(Edns::default()),
            );
            msg.additional.push(opt);
        }
        Ok(msg)
    }
}

/// A DNS resolution response: the raw serialized wire message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResponse {
    pub wire: Vec<u8>,
}

impl DnsResponse {
    /// Wrap a parsed response message as its wire bytes.
    pub fn from_message(msg: &Message) -> Self {
        DnsResponse {
            wire: msg.to_bytes(),
        }
    }

    /// The response code from the wire header (1 = SERVFAIL fallback when
    /// the bytes are unparseable).
    pub fn rcode(&self) -> u8 {
        Header::parse(&self.wire).map(|(h, _)| h.rcode).unwrap_or(2)
    }
}

/// Control request asking for the runtime metrics snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatsRequest {
    pub stats: bool,
}

/// Control request asking the daemon to clear its response cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlushRequest {
    pub flush: bool,
}

/// One UDS request line: a DNS query or a control message.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Request {
    Query(DnsQuery),
    Stats(StatsRequest),
    Flush(FlushRequest),
}

/// One UDS response line: a DNS response, a metrics snapshot or a flush
/// acknowledgement.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum Response {
    Query(DnsResponse),
    Stats(Snapshot),
    Flushed { flushed: usize },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::question::{qclass, qtype};

    #[test]
    fn query_builds_message_with_do_bit() {
        let q = DnsQuery {
            name: "Example.COM".into(),
            qtype: qtype::A,
            qclass: qclass::IN,
            do_bit: true,
        };
        let msg = q.build_message().unwrap();
        assert_eq!(msg.query_name_lower().unwrap(), "example.com");
        assert!(msg.do_bit());
        assert_eq!(msg.edns_buffer_size(), Some(DEFAULT_EDNS_BUFFER_SIZE));
    }

    #[test]
    fn query_without_do_bit() {
        let q = DnsQuery {
            name: "example.com".into(),
            qtype: qtype::AAAA,
            qclass: qclass::IN,
            do_bit: false,
        };
        let msg = q.build_message().unwrap();
        assert!(!msg.do_bit());
        assert!(msg.opt_record().is_none());
    }

    #[test]
    fn request_dispatch() {
        let line = r#"{"name":"a.example","qtype":1,"qclass":1,"do_bit":true}"#;
        assert!(matches!(
            serde_json::from_str::<Request>(line),
            Ok(Request::Query(_))
        ));
        let stats = r#"{"stats":true}"#;
        assert!(matches!(
            serde_json::from_str::<Request>(stats),
            Ok(Request::Stats(_))
        ));
        let flush = r#"{"flush":true}"#;
        assert!(matches!(
            serde_json::from_str::<Request>(flush),
            Ok(Request::Flush(_))
        ));
    }

    #[test]
    fn response_roundtrip() {
        let q = DnsQuery {
            name: "example.com".into(),
            qtype: qtype::A,
            qclass: qclass::IN,
            do_bit: false,
        };
        let msg = q.build_message().unwrap();
        let resp = DnsResponse::from_message(&msg);
        let json = serde_json::to_string(&Response::Query(resp.clone())).unwrap();
        assert!(json.contains("wire"));
        assert_eq!(resp.rcode(), 0);
    }
}
