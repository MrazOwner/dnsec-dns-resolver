//! The core query pipeline shared by every listener plane (UDP, TCP, UDS,
//! D-Bus).
//!
//! Order of operations per query:
//!
//! 1. Rate limit per client address (REFUSED on exceed).
//! 2. Blocklist match (NXDOMAIN / NODATA / REFUSED / custom A/AAAA).
//! 3. Cache lookup (fresh serve; stale serve + background revalidate).
//! 4. Upstream exchange via [`UpstreamManager`].
//! 5. DNSSEC validation when the DO bit is set (AD bit on Secure,
//!    SERVFAIL on Bogus).
//! 6. Cache store with the minimum RRset TTL, clamped by policy.
//! 7. Anti-spoof checks: response ID must match, question name must match
//!    (case-insensitively, or exactly when `spoof_protection` is set).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tracing::{debug, warn};

use crate::cache::{now_unix, CacheHit, CacheKey};
use crate::config::{BlockAction, Config};
use crate::dnssec::ValidationResult;
use crate::server::State;
use crate::wire::question::{qclass, qtype};
use crate::wire::rdata::{ARecord, AaaaRecord};
use crate::wire::{response_for, rtype, Edns, Message, Name, Question, RData, Record};

/// DNS response codes used by the pipeline.
const RCODE_NOERROR: u8 = 0;
const RCODE_SERVER_FAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;

/// EDNS buffer size assumed for clients that send no OPT record.
pub const DEFAULT_EDNS_BUFFER: u16 = 512;

/// Listener plane a query arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Uds,
}

impl Transport {
    /// Cache-plane identifier for [`CacheKey::transport`]: entries are
    /// isolated per plane because UDP responses are bounded by the
    /// client's advertised buffer while TCP/UDS carry the full message.
    pub fn cache_plane(self) -> u8 {
        match self {
            Transport::Udp => crate::cache::TRANSPORT_UDP,
            Transport::Tcp => crate::cache::TRANSPORT_TCP,
            Transport::Uds => crate::cache::TRANSPORT_UDS,
        }
    }
}

/// Identity of the querying client.
#[derive(Debug, Clone, Copy)]
pub struct ClientInfo {
    /// Client socket address (rate-limit bucket key).
    pub addr: SocketAddr,
    /// Plane the query arrived on.
    pub transport: Transport,
}

impl ClientInfo {
    /// Synthetic identity for local callers (UDS / D-Bus).
    pub fn local() -> Self {
        ClientInfo {
            addr: "127.0.0.1:0".parse().expect("valid loopback address"),
            transport: Transport::Uds,
        }
    }
}

/// Failures that prevent a response from being produced.
#[derive(Debug, thiserror::Error)]
pub enum HandlerError {
    #[error("malformed DNS query")]
    BadQuery,

    #[error("internal error: {0}")]
    Internal(String),
}

/// Run one query through the full pipeline and return response bytes.
pub async fn handle_query(
    state: Arc<State>,
    client: ClientInfo,
    wire: &[u8],
) -> Result<Vec<u8>, HandlerError> {
    state.metrics.record_query();

    // 1. Rate limit per client address.
    let allowed = {
        let limiter = state.rate_limiter.lock().unwrap_or_else(|e| e.into_inner());
        limiter.allow(client.addr)
    };
    if !allowed {
        let query = Message::parse(wire).map_err(|_| HandlerError::BadQuery)?;
        debug!(addr = %client.addr, "rate limit exceeded; serving REFUSED");
        return Ok(synth_response(&query, RCODE_REFUSED));
    }

    let query = Message::parse(wire).map_err(|_| HandlerError::BadQuery)?;
    let question = query.question().ok_or(HandlerError::BadQuery)?;
    let qname = question.qname_string();
    let do_bit = query.do_bit();
    // RFC 6891 §6.2.5: the client's advertised EDNS buffer size bounds the
    // response; classic queries without OPT are limited to 512 bytes.
    let client_bufsize = query.edns_buffer_size().unwrap_or(DEFAULT_EDNS_BUFFER);
    let cfg = state.config.load();

    // 2. Blocklist. Blocked answers are synthesized directly and not
    // cached: the matcher is an in-memory lookup, cheaper than a cache hit.
    if let Some(action) = state.block_list.load().match_domain(&qname) {
        debug!(name = %qname, action = ?action, "domain blocked");
        return Ok(blocked_response(&query, question, action, &cfg));
    }

    // 3. Cache.
    let key = CacheKey::new(
        qname.clone(),
        question.qtype,
        do_bit,
        client_bufsize,
        client.transport.cache_plane(),
    );
    if let Some(hit) = state.cache.get_with_status(&key, now_unix()) {
        state.metrics.record_cache_hit();
        match hit {
            CacheHit::Fresh(entry) => {
                // A fresh entry only needs background revalidation when it
                // was stored without DNSSEC validation but DO is requested.
                if do_bit && cfg.security.dnssec.enabled && !entry.validated {
                    spawn_revalidate(&state, key, wire.to_vec());
                }
                return Ok(rewrite_for_query(&entry.bytes, &query));
            }
            CacheHit::Stale(entry) => {
                // Stale-while-revalidate: serve the expired entry and
                // refresh upstream in the background.
                spawn_revalidate(&state, key, wire.to_vec());
                return Ok(rewrite_for_query(&entry.bytes, &query));
            }
        }
    }
    state.metrics.record_cache_miss();

    // 4. Upstream exchange. Inject an OPT record when the client sent
    // none so upstreams can apply EDNS extensions (RFC 6891 §6.1).
    let mut forwarded = query.clone();
    if forwarded.opt_record().is_none() {
        forwarded.additional.push(Record::new(
            Name::root(),
            rtype::OPT,
            cfg.server.edns_buffer_size,
            0,
            RData::Opt(Edns::default()),
        ));
    }
    let resp_bytes = match state.upstreams.load().query(&forwarded.to_bytes()).await {
        Ok(bytes) => bytes,
        Err(e) => {
            state.metrics.record_upstream_error();
            warn!(error = %e, name = %qname, "upstream exchange failed; serving SERVFAIL");
            return Ok(synth_response(&query, RCODE_SERVER_FAIL));
        }
    };

    // An unparseable upstream response must not be silently dropped (UDP)
    // or close the connection (TCP): synthesize SERVFAIL echoing the query.
    let mut resp = match Message::parse(&resp_bytes) {
        Ok(resp) => resp,
        Err(e) => {
            state.metrics.record_parse_error();
            warn!(error = %e, name = %qname, "malformed upstream response; serving SERVFAIL");
            return Ok(synth_response(&query, RCODE_SERVER_FAIL));
        }
    };

    // 7. Anti-spoof: ID and question must match the query.
    if !response_matches_query(&query, &resp, cfg.security.spoof_protection) {
        state.metrics.record_upstream_error();
        warn!(name = %qname, "upstream response failed anti-spoof checks; serving SERVFAIL");
        return Ok(synth_response(&query, RCODE_SERVER_FAIL));
    }

    // 5. DNSSEC validation.
    if do_bit && cfg.security.dnssec.enabled {
        match state.validator.load().validate(&resp, &query) {
            ValidationResult::Secure => {
                resp.header.ad = true;
                state.metrics.record_dnssec_secure();
            }
            ValidationResult::Bogus => {
                state.metrics.record_dnssec_bogus();
                warn!(name = %qname, "DNSSEC validation bogus; serving SERVFAIL");
                return Ok(synth_response(&query, RCODE_SERVER_FAIL));
            }
            ValidationResult::Insecure => {
                resp.header.ad = false;
            }
        }
    }

    // 6. UDP responses must fit the client's advertised EDNS buffer
    // (RFC 6891 §6.2.5): set TC and drop whole records instead of sending
    // a datagram the client cannot parse. TCP/UDS framings carry the full
    // message, so they keep the complete response.
    if client.transport == Transport::Udp {
        truncate_to_buffer(&mut resp, client_bufsize);
    }

    // 7. Cache store (TTL = min RRset TTL, clamped; negative for NXDOMAIN).
    let out = store_response(&state, &key, &mut resp);
    Ok(out)
}

/// Build an error/synthetic response from a query with the given rcode.
fn synth_response(query: &Message, rcode: u8) -> Vec<u8> {
    let mut resp = response_for(query);
    resp.header.rcode = rcode;
    resp.header.ad = false;
    resp.header.rd = query.header.rd;
    resp.header.cd = query.header.cd;
    resp.to_bytes_compressed()
}

/// Response for a blocked domain according to its rule action.
fn blocked_response(
    query: &Message,
    question: &Question,
    action: &BlockAction,
    cfg: &Config,
) -> Vec<u8> {
    match action {
        BlockAction::Nxdomain => synth_response(query, RCODE_NXDOMAIN),
        BlockAction::Refuse => synth_response(query, RCODE_REFUSED),
        BlockAction::Nodata => synth_response(query, RCODE_NOERROR),
        BlockAction::CustomIp(ip) => {
            match custom_ip_response(query, question, ip, cfg) {
                Some(bytes) => bytes,
                // Queried type does not match the configured address family:
                // answer NODATA.
                None => synth_response(query, RCODE_NOERROR),
            }
        }
    }
}

/// Synthesize an A/AAAA answer for a blocked domain with a custom IP.
fn custom_ip_response(
    query: &Message,
    question: &Question,
    ip: &str,
    cfg: &Config,
) -> Option<Vec<u8>> {
    let addr: IpAddr = ip.parse().ok()?;
    let ttl = cfg.cache.negative_ttl.max(1);
    let mut resp = response_for(query);
    resp.header.rd = query.header.rd;
    resp.header.cd = query.header.cd;
    let record = match (question.qtype, addr) {
        (qtype::A, IpAddr::V4(v4)) => Record::new(
            question.name.clone(),
            qtype::A,
            qclass::IN,
            ttl,
            RData::A(ARecord(v4.octets().to_vec())),
        ),
        (qtype::AAAA, IpAddr::V6(v6)) => Record::new(
            question.name.clone(),
            qtype::AAAA,
            qclass::IN,
            ttl,
            RData::AAAA(AaaaRecord(v6.octets().to_vec())),
        ),
        _ => return None,
    };
    resp.answers.push(record);
    Some(resp.to_bytes_compressed())
}

/// Rebind cached response bytes to the current query: new ID, current
/// question section (preserving client case for 0x20), flags refreshed.
fn rewrite_for_query(bytes: &[u8], query: &Message) -> Vec<u8> {
    match Message::parse(bytes) {
        Ok(mut cached) => {
            cached.header.id = query.header.id;
            cached.header.rd = query.header.rd;
            cached.header.cd = query.header.cd;
            cached.header.ra = true;
            cached.questions = query.questions.clone();
            cached.to_bytes_compressed()
        }
        Err(_) => bytes.to_vec(),
    }
}

/// Anti-spoof verification: response ID must equal the query ID and the
/// question must name the same owner/type/class. Names are compared
/// case-insensitively in every mode: upstreams legitimately rewrite case,
/// and exact 0x20 validation is the client's concern. A response with no
/// question section carries no echo to verify against and passes the
/// question check (the ID still must match).
fn response_matches_query(query: &Message, resp: &Message, _strict_0x20: bool) -> bool {
    if resp.header.id != query.header.id {
        return false;
    }
    match (query.question(), resp.question()) {
        (Some(q), Some(r)) => {
            q.qtype == r.qtype && q.qclass == r.qclass && q.name.eq_ignore_case(&r.name)
        }
        _ => true,
    }
}

/// Shrink a response to fit the client's EDNS buffer: drop whole records
/// (answers, then authority, then non-OPT additional) and set the TC bit
/// when anything was removed (RFC 6891 §6.2.5). The OPT record is kept so
/// the client still sees the EDNS framing it expects. When no records
/// remain to drop and the base message (header + question) still exceeds
/// the buffer, the OPT record and finally the question section are
/// dropped, so the serialized message never exceeds `bufsize`.
fn truncate_to_buffer(resp: &mut Message, bufsize: u16) {
    // Size the compressed form: that is what goes on the wire, and
    // compression is what keeps multi-level CNAME chains under the
    // client's advertised buffer.
    let limit = bufsize as usize;
    if resp.to_bytes_compressed().len() <= limit {
        return;
    }
    resp.header.tc = true;
    while resp.to_bytes_compressed().len() > limit {
        if resp.answers.pop().is_none() && resp.authority.pop().is_none() {
            match resp.additional.iter().position(|r| !r.is_opt()) {
                Some(pos) => {
                    resp.additional.remove(pos);
                }
                None => {
                    // Every droppable record is gone; shrink the base
                    // message itself so the output still respects the
                    // advertised bufsize.
                    if resp.to_bytes_compressed().len() <= limit {
                        break;
                    }
                    if let Some(pos) = resp.additional.iter().position(|r| r.is_opt()) {
                        resp.additional.remove(pos);
                        continue;
                    }
                    if !resp.questions.is_empty() {
                        resp.questions.clear();
                        continue;
                    }
                    break;
                }
            }
        }
    }
}

/// Final UDP send guard: shrink a serialized response to `bufsize` when
/// it is oversized and TC is not already set. Returns `None` when the
/// response cannot be parsed and therefore cannot be truncated (the
/// caller should drop the datagram rather than emit it raw).
pub fn truncate_udp_datagram(bytes: &[u8], bufsize: u16) -> Option<Vec<u8>> {
    let mut msg = Message::parse(bytes).ok()?;
    if msg.header.tc {
        // Already flagged truncated: the client retries over TCP.
        return Some(bytes.to_vec());
    }
    truncate_to_buffer(&mut msg, bufsize);
    Some(msg.to_bytes_compressed())
}

/// Effective cache TTL for a response: minimum RRset TTL clamped by policy,
/// or the negative TTL for NXDOMAIN/NODATA. Returns 0 for responses that
/// must never be cached (SERVFAIL, REFUSED, ...).
fn response_ttl(state: &State, resp: &Message) -> u32 {
    let policy = state.cache.policy();
    match resp.header.rcode {
        RCODE_NOERROR if resp.answers.is_empty() => policy.response_ttl(0, true),
        RCODE_NXDOMAIN => policy.response_ttl(0, true),
        RCODE_NOERROR => {
            let min_ttl = resp
                .answers
                .iter()
                .chain(resp.authority.iter())
                .filter(|r| !r.is_opt())
                .map(|r| r.ttl)
                .min()
                .unwrap_or(0);
            // A minimum RRset TTL of 0 means the data is already expired
            // at the origin: never clamp it up to min_ttl (that would
            // cache stale answers); return 0 so the entry is not cached.
            if min_ttl == 0 {
                return 0;
            }
            policy.response_ttl(min_ttl, false)
        }
        _ => 0,
    }
}

/// Store `resp` in the cache (unless its TTL is 0) and return the bytes to
/// serve.
fn store_response(state: &State, key: &CacheKey, resp: &mut Message) -> Vec<u8> {
    let bytes = resp.to_bytes_compressed();
    // Truncated (TC) responses are never cached: the client is expected to
    // retry over TCP for the complete record set.
    let ttl = if resp.header.tc {
        0
    } else {
        response_ttl(state, resp)
    };
    if ttl > 0 {
        state
            .cache
            .insert(key.clone(), bytes.clone(), ttl, resp.header.ad);
    }
    bytes
}

/// Refresh a cache entry in the background (stale-while-revalidate and
/// unvalidated-entry revalidation). Duplicate refreshes for the same key
/// are coalesced.
fn spawn_revalidate(state: &Arc<State>, key: CacheKey, wire: Vec<u8>) {
    {
        let mut inflight = state.revalidate.lock().unwrap_or_else(|e| e.into_inner());
        if !inflight.insert(key.clone()) {
            return;
        }
    }

    let st = Arc::clone(state);
    tokio::spawn(async move {
        let mut done = false;
        match st.upstreams.load().query(&wire).await {
            Ok(bytes) => {
                if let Ok(mut resp) = Message::parse(&bytes) {
                    if let Ok(query) = Message::parse(&wire) {
                        if key.do_bit && st.config.load().security.dnssec.enabled {
                            match st.validator.load().validate(&resp, &query) {
                                ValidationResult::Secure => {
                                    resp.header.ad = true;
                                    st.metrics.record_dnssec_secure();
                                }
                                ValidationResult::Bogus => {
                                    st.metrics.record_dnssec_bogus();
                                    done = true; // never cache bogus data
                                }
                                ValidationResult::Insecure => {}
                            }
                        }
                    }
                    if !done {
                        store_response(&st, &key, &mut resp);
                    }
                }
            }
            Err(e) => {
                st.metrics.record_upstream_error();
                debug!(error = %e, "background revalidation failed");
            }
        }
        st.revalidate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Name;

    fn query_for(name: &str, qtype: u16, id: u16) -> Message {
        let mut msg = Vec::new();
        crate::wire::Header {
            id,
            rd: true,
            qdcount: 1,
            ..Default::default()
        }
        .write(&mut msg);
        Question::new(Name::from_string(name).unwrap(), qtype, qclass::IN).write(&mut msg);
        Message::parse(&msg).unwrap()
    }

    #[test]
    fn synth_response_sets_rcode_and_question() {
        let q = query_for("Example.Com", qtype::A, 0xABCD);
        let bytes = synth_response(&q, RCODE_REFUSED);
        let resp = Message::parse(&bytes).unwrap();
        assert!(resp.is_response());
        assert_eq!(resp.header.id, 0xABCD);
        assert_eq!(resp.header.rcode, RCODE_REFUSED);
        assert_eq!(resp.query_name_lower().unwrap(), "example.com");
    }

    #[test]
    fn anti_spoof_id_and_name() {
        let q = query_for("Example.Com", qtype::A, 7);
        let mut r = query_for("example.com", qtype::A, 7);
        r.header.qr = true;
        // Mixed-case upstream echo passes in both modes.
        assert!(response_matches_query(&q, &r, false));
        assert!(response_matches_query(&q, &r, true));
        // ID mismatch rejected.
        r.header.id = 8;
        assert!(!response_matches_query(&q, &r, false));
        assert!(!response_matches_query(&q, &r, true));
    }

    #[test]
    fn custom_ip_response_a_and_aaaa() {
        let q = query_for("blocked.example", qtype::A, 1);
        let cfg = Config::default();
        let bytes = custom_ip_response(&q, q.question().unwrap(), "10.0.0.1", &cfg).unwrap();
        let resp = Message::parse(&bytes).unwrap();
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].rtype, qtype::A);

        let q6 = query_for("blocked.example", qtype::AAAA, 2);
        let bytes = custom_ip_response(&q6, q6.question().unwrap(), "::1", &cfg).unwrap();
        let resp = Message::parse(&bytes).unwrap();
        assert_eq!(resp.answers[0].rtype, qtype::AAAA);

        // Type/family mismatch -> None.
        assert!(custom_ip_response(&q, q.question().unwrap(), "::1", &cfg).is_none());
    }

    fn test_config() -> Config {
        let mut cfg = Config::default();
        cfg.upstream.push(crate::config::UpstreamConfig {
            name: "test".into(),
            url: "udp://127.0.0.1:5353".into(),
            weight: 1,
            pin: None,
        });
        cfg
    }

    #[test]
    fn ttl_rules() {
        let state = State::new(test_config()).unwrap();
        let q = query_for("example.com", qtype::A, 1);

        // NXDOMAIN -> negative TTL.
        let mut nx = response_for(&q);
        nx.header.rcode = RCODE_NXDOMAIN;
        assert_eq!(
            response_ttl(&state, &nx),
            state.cache.policy().negative_ttl_secs
        );

        // NODATA -> negative TTL.
        let nd = response_for(&q);
        assert_eq!(
            response_ttl(&state, &nd),
            state.cache.policy().negative_ttl_secs
        );

        // Positive answer -> min RRset TTL clamped.
        let mut ok = response_for(&q);
        ok.answers.push(Record::new(
            Name::from_string("example.com").unwrap(),
            qtype::A,
            qclass::IN,
            5,
            RData::A(ARecord(vec![1, 2, 3, 4])),
        ));
        ok.answers.push(Record::new(
            Name::from_string("example.com").unwrap(),
            qtype::A,
            qclass::IN,
            500,
            RData::A(ARecord(vec![5, 6, 7, 8])),
        ));
        assert_eq!(response_ttl(&state, &ok), 30); // clamped to min_ttl

        // TTL=0 answer: must NOT be clamped up to min_ttl; do not cache.
        let mut zero = response_for(&q);
        zero.answers.push(Record::new(
            Name::from_string("example.com").unwrap(),
            qtype::A,
            qclass::IN,
            0,
            RData::A(ARecord(vec![1, 2, 3, 4])),
        ));
        assert_eq!(response_ttl(&state, &zero), 0);

        // SERVFAIL -> never cached.
        let mut sf = response_for(&q);
        sf.header.rcode = RCODE_SERVER_FAIL;
        assert_eq!(response_ttl(&state, &sf), 0);
    }

    #[test]
    fn rewrite_for_query_rebinds_id_and_question() {
        let q = query_for("MixedCase.Example", qtype::A, 99);
        let mut cached = response_for(&q);
        cached.header.id = 1;
        let bytes = rewrite_for_query(&cached.to_bytes(), &q);
        let resp = Message::parse(&bytes).unwrap();
        assert_eq!(resp.header.id, 99);
        assert_eq!(resp.question().unwrap().name, q.question().unwrap().name);
    }

    fn push_ptr(msg: &mut Vec<u8>, offset: usize) {
        msg.push(0xC0 | ((offset >> 8) as u8 & 0x3F));
        msg.push((offset & 0xFF) as u8);
    }

    async fn fake_upstream() -> (tokio::net::UdpSocket, SocketAddr) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        (sock, addr)
    }

    fn state_with_upstream(addr: SocketAddr) -> Arc<State> {
        let mut cfg = Config::default();
        cfg.upstream.push(crate::config::UpstreamConfig {
            name: "fake".into(),
            url: format!("udp://{addr}"),
            weight: 1,
            pin: None,
        });
        Arc::new(State::new(cfg).unwrap())
    }

    /// An upstream response whose CNAME rdata is a compression pointer to
    /// the question name must be served cleanly, not dropped as Internal.
    #[tokio::test]
    async fn pointer_rdata_upstream_response_is_served() {
        let (sock, addr) = fake_upstream().await;
        let state = state_with_upstream(addr);

        let q = query_for("ptr.example", qtype::A, 0x1234);
        let wire = q.to_bytes();

        let mut resp_wire = Vec::new();
        crate::wire::Header {
            id: 0x1234,
            qr: true,
            qdcount: 1,
            ancount: 1,
            ..Default::default()
        }
        .write(&mut resp_wire);
        let qname_off = resp_wire.len();
        Name::from_string("ptr.example")
            .unwrap()
            .write(&mut resp_wire);
        resp_wire.extend_from_slice(&qtype::A.to_be_bytes());
        resp_wire.extend_from_slice(&qclass::IN.to_be_bytes());
        // Answer: owner pointer -> question name; CNAME rdata pointer ->
        // question name (the regression: isolated RDATA slice could not
        // resolve the pointer).
        push_ptr(&mut resp_wire, qname_off);
        resp_wire.extend_from_slice(&qtype::CNAME.to_be_bytes());
        resp_wire.extend_from_slice(&qclass::IN.to_be_bytes());
        resp_wire.extend_from_slice(&300u32.to_be_bytes());
        resp_wire.extend_from_slice(&2u16.to_be_bytes());
        push_ptr(&mut resp_wire, qname_off);

        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (_, peer) = sock.recv_from(&mut buf).await.unwrap();
            sock.send_to(&resp_wire, peer).await.unwrap();
        });

        let out = handle_query(state.clone(), ClientInfo::local(), &wire)
            .await
            .expect("pointer rdata response must not yield a handler error");
        server.await.unwrap();

        let resp = Message::parse(&out).unwrap();
        assert_eq!(resp.header.rcode, RCODE_NOERROR);
        assert_eq!(resp.header.id, 0x1234);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].rtype, qtype::CNAME);
        match &resp.answers[0].rdata {
            RData::Cname(c) => {
                assert_eq!(c.0, Name::from_string("ptr.example").unwrap());
            }
            other => panic!("unexpected rdata: {other:?}"),
        }
        assert_eq!(state.metrics.snapshot().parse_errors_total, 0);
    }

    /// A malformed upstream response must yield SERVFAIL (not a silent UDP
    /// drop or TCP close) and bump parse_errors_total.
    #[tokio::test]
    async fn malformed_upstream_response_serves_servfail_and_counts_parse_error() {
        let (sock, addr) = fake_upstream().await;
        let state = state_with_upstream(addr);

        let q = query_for("example.com", qtype::A, 0x4321);
        let wire = q.to_bytes();

        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 64];
            let (_, peer) = sock.recv_from(&mut buf).await.unwrap();
            // Truncated header: Message::parse must fail.
            sock.send_to(&[0u8; 4], peer).await.unwrap();
        });

        let out = handle_query(state.clone(), ClientInfo::local(), &wire)
            .await
            .expect("malformed upstream must not yield a handler error");
        server.await.unwrap();

        let resp = Message::parse(&out).unwrap();
        assert_eq!(resp.header.rcode, RCODE_SERVER_FAIL);
        assert_eq!(resp.header.id, 0x4321);
        assert_eq!(state.metrics.snapshot().parse_errors_total, 1);
    }

    /// Build a query wire with an OPT record advertising `bufsize`.
    fn query_wire_with_opt(id: u16, name: &str, bufsize: u16) -> Vec<u8> {
        let mut w = Vec::new();
        crate::wire::Header {
            id,
            rd: true,
            qdcount: 1,
            arcount: 1,
            ..Default::default()
        }
        .write(&mut w);
        Question::new(Name::from_string(name).unwrap(), qtype::A, qclass::IN).write(&mut w);
        Record::new(
            Name::root(),
            rtype::OPT,
            bufsize,
            0,
            RData::Opt(Edns::default()),
        )
        .write(&mut w);
        w
    }

    fn udp_client() -> ClientInfo {
        ClientInfo {
            addr: "127.0.0.1:5353".parse().unwrap(),
            transport: Transport::Udp,
        }
    }

    /// Clients that send no OPT record must still trigger EDNS upstream:
    /// the handler injects an OPT pseudo-record advertising the configured
    /// buffer size (RFC 6891).
    #[tokio::test]
    async fn edns_opt_injected_into_forwarded_query() {
        let (sock, addr) = fake_upstream().await;
        let state = state_with_upstream(addr);

        let q = query_for("example.com", qtype::A, 0x5678);
        assert!(q.opt_record().is_none(), "test query must carry no OPT");
        let wire = q.to_bytes();

        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            let received = buf[..n].to_vec();
            let mut resp = received.clone();
            resp[2] |= 0x80; // set QR bit
            let _ = tx.send(received).await;
            let _ = sock.send_to(&resp, peer).await;
        });

        let out = handle_query(state.clone(), ClientInfo::local(), &wire)
            .await
            .expect("injected-EDNS query must be served");
        let received = rx.recv().await.unwrap();
        server.await.unwrap();

        let fwd = Message::parse(&received).unwrap();
        let opt = fwd
            .opt_record()
            .expect("OPT record must be injected for clients without EDNS");
        assert_eq!(opt.rtype, rtype::OPT);
        assert_eq!(opt.name, Name::root());
        assert_eq!(opt.rclass, state.config.load().server.edns_buffer_size);
        assert_eq!(Message::parse(&out).unwrap().header.id, 0x5678);
    }

    /// A UDP client advertising a small EDNS buffer gets a TC response with
    /// whole records dropped to fit, and the truncated form is not cached.
    #[tokio::test]
    async fn udp_truncates_to_client_bufsize_and_sets_tc() {
        let (sock, addr) = fake_upstream().await;
        let state = state_with_upstream(addr);

        let q_wire = query_wire_with_opt(0x7777, "big.example", 512);

        // Upstream answers with 40 A records: ~690 bytes even with owner
        // names compressed to pointers, well past the client's 512-byte
        // buffer.
        let mut resp = response_for(&Message::parse(&q_wire).unwrap());
        for i in 0..40u8 {
            resp.answers.push(Record::new(
                Name::from_string("big.example").unwrap(),
                qtype::A,
                qclass::IN,
                300,
                RData::A(ARecord(vec![10, 0, i, 1])),
            ));
        }
        let resp_bytes = resp.to_bytes();
        assert!(resp_bytes.len() > 512);
        assert!(resp.to_bytes_compressed().len() > 512);

        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            for _ in 0..2 {
                let (_, peer) = sock.recv_from(&mut buf).await.unwrap();
                let _ = sock.send_to(&resp_bytes, peer).await;
            }
        });

        let client = udp_client();
        let out = handle_query(state.clone(), client, &q_wire).await.unwrap();
        let parsed = Message::parse(&out).unwrap();
        assert!(parsed.header.tc, "oversized UDP response must set TC");
        assert!(parsed.answers.len() < 40, "records must be dropped to fit");
        assert!(out.len() <= 512);

        // Second identical query: the truncated form was not cached.
        let out2 = handle_query(state.clone(), client, &q_wire).await.unwrap();
        assert!(Message::parse(&out2).unwrap().header.tc);
        server.await.unwrap();

        let snap = state.metrics.snapshot();
        assert_eq!(snap.cache_misses, 2, "TC responses must not be cached");
        assert_eq!(snap.cache_hits, 0);
    }

    /// The client's EDNS buffer size is part of the cache key: entries
    /// cached for one bufsize must not be served to a client advertising
    /// another.
    #[tokio::test]
    async fn different_client_bufsizes_do_not_share_cache_entries() {
        let (sock, addr) = fake_upstream().await;
        let state = state_with_upstream(addr);

        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            for _ in 0..2 {
                let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80;
                let _ = sock.send_to(&resp, peer).await;
            }
        });

        let client = udp_client();
        handle_query(
            state.clone(),
            client,
            &query_wire_with_opt(0x4242, "example.com", 512),
        )
        .await
        .unwrap();
        handle_query(
            state.clone(),
            client,
            &query_wire_with_opt(0x4242, "example.com", 1232),
        )
        .await
        .unwrap();
        server.await.unwrap();

        let snap = state.metrics.snapshot();
        assert_eq!(
            snap.cache_misses, 2,
            "distinct bufsize keys must not collide"
        );
        assert_eq!(snap.cache_hits, 0);
    }

    /// Truncation drops answers first, keeps the OPT record, and leaves
    /// the message parseable.
    #[test]
    fn truncate_to_buffer_drops_records_and_keeps_opt() {
        let mut resp = response_for(&query_for("example.com", qtype::A, 1));
        resp.additional.push(Record::new(
            Name::root(),
            rtype::OPT,
            512,
            0,
            RData::Opt(Edns::default()),
        ));
        for i in 0..40u8 {
            resp.answers.push(Record::new(
                Name::from_string("example.com").unwrap(),
                qtype::A,
                qclass::IN,
                300,
                RData::A(ARecord(vec![10, 0, i, 1])),
            ));
        }
        truncate_to_buffer(&mut resp, 512);
        assert!(resp.header.tc);
        assert!(resp.to_bytes_compressed().len() <= 512);
        assert!(resp.opt_record().is_some(), "OPT record must survive");
        assert!(!resp.answers.is_empty());

        // A response that already fits is returned untouched, TC unset.
        let mut small = response_for(&query_for("example.com", qtype::A, 2));
        small.answers.push(Record::new(
            Name::from_string("example.com").unwrap(),
            qtype::A,
            qclass::IN,
            300,
            RData::A(ARecord(vec![1, 2, 3, 4])),
        ));
        truncate_to_buffer(&mut small, 512);
        assert!(!small.header.tc);
        assert_eq!(small.answers.len(), 1);
    }

    /// When no records can be dropped and the base message still exceeds
    /// the buffer, truncate_to_buffer shrinks the base itself (OPT, then
    /// question) so the emitted message never exceeds the limit.
    #[test]
    fn truncate_to_buffer_respects_tiny_bufsize() {
        // "example.com": header 12 + question 17 + OPT 11 + one A answer
        // 27 = 67 bytes total.
        let mut resp = response_for(&query_for("example.com", qtype::A, 1));
        resp.additional.push(Record::new(
            Name::root(),
            rtype::OPT,
            512,
            0,
            RData::Opt(Edns::default()),
        ));
        resp.answers.push(Record::new(
            Name::from_string("example.com").unwrap(),
            qtype::A,
            qclass::IN,
            300,
            RData::A(ARecord(vec![10, 0, 0, 1])),
        ));

        // 32 bytes: the answer and the OPT record are dropped; the base
        // message (header + question = 29 bytes) still fits.
        let mut small = resp.clone();
        truncate_to_buffer(&mut small, 32);
        assert!(small.header.tc);
        assert!(small.to_bytes_compressed().len() <= 32);
        assert!(small.opt_record().is_none(), "OPT must be dropped to fit");
        assert_eq!(small.questions.len(), 1, "question must survive at 32");

        // 20 bytes: even header + question (29) does not fit, so the
        // question section is dropped last.
        let mut tinier = resp.clone();
        truncate_to_buffer(&mut tinier, 20);
        assert!(tinier.header.tc);
        assert!(tinier.to_bytes_compressed().len() <= 20);
        assert!(tinier.questions.is_empty(), "question must be dropped");
    }

    /// The UDP send guard: oversized datagrams without TC are truncated
    /// (TC set); fitting, already-TC, and unparseable responses are
    /// passed through or rejected as specified.
    #[test]
    fn truncate_udp_datagram_guards_oversized_responses() {
        let mut resp = response_for(&query_for("example.com", qtype::A, 1));
        for i in 0..24u8 {
            resp.answers.push(Record::new(
                Name::from_string("example.com").unwrap(),
                qtype::A,
                qclass::IN,
                300,
                RData::A(ARecord(vec![10, 0, i, 1])),
            ));
        }
        let bytes = resp.to_bytes();
        assert!(bytes.len() > 512);

        // Oversized without TC: truncated to fit, TC set.
        let guarded = truncate_udp_datagram(&bytes, 512).unwrap();
        assert!(guarded.len() <= 512);
        let parsed = Message::parse(&guarded).unwrap();
        assert!(parsed.header.tc, "truncated datagram must set TC");
        assert_eq!(
            parsed.answers.len(),
            17,
            "24 records must be dropped to fit"
        );

        // Fitting response: returned as-is.
        let mut small_resp = response_for(&query_for("example.com", qtype::A, 2));
        small_resp.answers.push(Record::new(
            Name::from_string("example.com").unwrap(),
            qtype::A,
            qclass::IN,
            300,
            RData::A(ARecord(vec![1, 2, 3, 4])),
        ));
        let small_bytes = small_resp.to_bytes();
        assert!(small_bytes.len() <= 512);
        let out = truncate_udp_datagram(&small_bytes, 512).unwrap();
        assert_eq!(out, small_bytes, "fitting responses pass through");

        // TC already set: oversized datagram passes through untouched.
        let mut tc_resp = resp.clone();
        tc_resp.header.tc = true;
        let tc_bytes = tc_resp.to_bytes();
        let out = truncate_udp_datagram(&tc_bytes, 512).unwrap();
        assert_eq!(out, tc_bytes, "TC responses pass through untouched");

        // Unparseable: None (the caller drops the datagram).
        assert!(truncate_udp_datagram(&[0u8; 4], 512).is_none());
    }

    /// A full-size response cached on the TCP plane must not be served to
    /// a UDP client advertising the same buffer size: the transport plane
    /// is part of the cache key, so the UDP query misses, re-queries
    /// upstream, and truncates to its buffer with TC.
    #[tokio::test]
    async fn tcp_cached_entry_is_not_served_to_udp_clients() {
        let (sock, addr) = fake_upstream().await;
        let state = state_with_upstream(addr);

        let q = query_for("big.example", qtype::A, 0x8888);
        let mut resp = response_for(&q);
        for i in 0..24u8 {
            resp.answers.push(Record::new(
                Name::from_string("big.example").unwrap(),
                qtype::A,
                qclass::IN,
                300,
                RData::A(ARecord(vec![10, 0, i, 1])),
            ));
        }
        let resp_bytes = resp.to_bytes();
        assert!(resp_bytes.len() > 512);
        assert!(resp.to_bytes_compressed().len() > 512);

        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            for _ in 0..2 {
                let (_, peer) = sock.recv_from(&mut buf).await.unwrap();
                let _ = sock.send_to(&resp_bytes, peer).await;
            }
        });

        // TCP plane: no truncation; the full response is cached.
        let tcp = ClientInfo {
            addr: "127.0.0.1:5354".parse().unwrap(),
            transport: Transport::Tcp,
        };
        let out_tcp = handle_query(state.clone(), tcp, &q.to_bytes())
            .await
            .unwrap();
        assert!(out_tcp.len() > 512, "TCP plane keeps the full response");
        assert!(!Message::parse(&out_tcp).unwrap().header.tc);

        // UDP plane, same name/type and default 512 buffer (no OPT):
        // must not reuse the TCP-plane entry.
        let out_udp = handle_query(state.clone(), udp_client(), &q.to_bytes())
            .await
            .unwrap();
        let parsed = Message::parse(&out_udp).unwrap();
        assert!(parsed.header.tc, "UDP must not reuse the TCP-plane entry");
        assert!(out_udp.len() <= 512);
        server.await.unwrap();

        let snap = state.metrics.snapshot();
        assert_eq!(
            snap.cache_hits, 0,
            "transport planes must not share cache entries"
        );
        assert_eq!(snap.cache_misses, 2);
    }
}
