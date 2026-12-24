//! Wire protocol shared with the `dnsec` daemon over a Unix domain socket.
//!
//! Mirrors `src/server/protocol.rs`: each UDS connection carries one JSON
//! object per line (NDJSON). Requests are untagged — a DNS query carries
//! `name`/`qtype`/`qclass`(/`do_bit`), a stats request is `{"stats":true}`,
//! and a cache flush is `{"flush":true}`. Responses are untagged too: a DNS
//! answer carries `wire` (the raw message as a JSON byte array), stats
//! answers carry the metrics snapshot object, and a flush answers with
//! `{"flushed":N}`.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

/// Largest accepted single line before the connection is rejected.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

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
    pub fn new(name: impl Into<String>, qtype: u16) -> Self {
        DnsQuery {
            name: name.into(),
            qtype,
            qclass: 1, // IN
            do_bit: false,
        }
    }
}

/// Control request asking for the runtime metrics snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatsRequest {
    pub stats: bool,
}

/// Control request asking the daemon to drop all cached entries.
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

/// A DNS resolution response: the raw serialized wire message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResponse {
    pub wire: Vec<u8>,
}

/// Cache flush outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlushResponse {
    pub flushed: usize,
}

/// One UDS response line: a DNS response, a metrics snapshot, or a flush
/// ack. Metrics snapshots are kept as arbitrary JSON so new counters do not
/// require a client update.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Response {
    Query(DnsResponse),
    Flush(FlushResponse),
    Stats(serde_json::Value),
}

impl Response {
    /// Unwrap a successful DNS response into raw wire bytes.
    pub fn into_wire(self) -> Result<Vec<u8>, Response> {
        match self {
            Response::Query(r) => Ok(r.wire),
            other => Err(other),
        }
    }
}

/// Serialize `value` as one NDJSON line (with trailing newline).
pub fn encode_line<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let mut out =
        serde_json::to_vec(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    out.push(b'\n');
    Ok(out)
}

/// Write one framed line to a sync stream.
pub fn write_line<W: Write>(w: &mut W, value: &impl Serialize) -> io::Result<()> {
    w.write_all(&encode_line(value)?)?;
    w.flush()
}

/// Read one `\n`-terminated line from a sync stream.
pub fn read_line<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) => {
                if out.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed before a complete line",
                    ));
                }
                return Ok(out);
            }
            Ok(_) => {
                out.push(byte[0]);
                if byte[0] == b'\n' {
                    out.pop();
                    if out.len() > MAX_LINE_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("line exceeds cap of {MAX_LINE_BYTES} bytes"),
                        ));
                    }
                    return Ok(out);
                }
                if out.len() > MAX_LINE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("line exceeds cap of {MAX_LINE_BYTES} bytes"),
                    ));
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Write one framed line to an async stream.
pub async fn write_line_async<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    value: &impl Serialize,
) -> io::Result<()> {
    w.write_all(&encode_line(value)?).await?;
    w.flush().await
}

/// Read one `\n`-terminated line from an async stream.
pub async fn read_line_async<R: AsyncBufReadExt + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let n = r.read_until(b'\n', &mut line).await?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed before a complete line",
        ));
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.len() > MAX_LINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("line exceeds cap of {MAX_LINE_BYTES} bytes"),
        ));
    }
    Ok(line)
}

/// Parse a response line.
pub fn decode_response(line: &[u8]) -> Result<Response, serde_json::Error> {
    serde_json::from_slice(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_line_roundtrip() {
        let req = Request::Query(DnsQuery::new("example.com", 1));
        let line = encode_line(&req).unwrap();
        let mut cursor = std::io::Cursor::new(line.clone());
        let back = read_line(&mut cursor).unwrap();
        let decoded: Request = serde_json::from_slice(&back).unwrap();
        match decoded {
            Request::Query(q) => {
                assert_eq!(q.name, "example.com");
                assert_eq!(q.qtype, 1);
                assert_eq!(q.qclass, 1);
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn stats_and_flush_requests_serialize() {
        let s = encode_line(&Request::Stats(StatsRequest { stats: true })).unwrap();
        assert_eq!(s, b"{\"stats\":true}\n");
        let f = encode_line(&Request::Flush(FlushRequest { flush: true })).unwrap();
        assert_eq!(f, b"{\"flush\":true}\n");
    }

    #[test]
    fn response_shapes_parse() {
        let q: Response = serde_json::from_str(r#"{"wire":[1,2,3]}"#).unwrap();
        assert_eq!(q.into_wire().unwrap(), vec![1, 2, 3]);
        let s: Response = serde_json::from_str(r#"{"queries_total":5,"cache_hits":1}"#).unwrap();
        assert!(matches!(s, Response::Stats(_)));
        let f: Response = serde_json::from_str(r#"{"flushed":7}"#).unwrap();
        assert!(matches!(f, Response::Flush(_)));
    }

    #[tokio::test]
    async fn async_line_roundtrip() {
        let (mut a, b) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            write_line_async(&mut a, &Request::Flush(FlushRequest { flush: true }))
                .await
                .unwrap();
        });
        let mut b = tokio::io::BufReader::new(b);
        let line = read_line_async(&mut b).await.unwrap();
        let decoded: Request = serde_json::from_slice(&line).unwrap();
        assert!(matches!(decoded, Request::Flush(_)));
    }
}
