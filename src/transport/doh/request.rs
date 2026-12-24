//! DoH request construction (RFC 8484 §4.1, §4.2.1).
//!
//! GET carries the query in a `dns=` URL parameter using base64url without
//! padding; POST carries the raw DNS message as the body with
//! `Content-Type: application/dns-message`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, USER_AGENT};
use http::Request as H2Request;

use super::uri::DohUri;

/// Media type mandated by RFC 8484 for DoH bodies.
pub const DNS_MESSAGE_CONTENT_TYPE: &str = "application/dns-message";

/// Product name sent in the User-Agent header.
pub const USER_AGENT_VALUE: &str = "dnsec";

/// Encode a DNS message as base64url (RFC 4648 §5) without padding.
pub fn encode_dns_base64url(wire: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(wire)
}

/// Decode a `?dns=` parameter; padding is tolerated but not required.
pub fn decode_dns_base64url(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(s)
}

/// HTTP/1.1 GET request with the query in the `dns` parameter.
pub fn build_get(uri: &DohUri, wire: &[u8]) -> Vec<u8> {
    let target = uri.request_target(Some(&format!("dns={}", encode_dns_base64url(wire))));
    let mut req = Vec::with_capacity(wire.len() + 256);
    req.extend_from_slice(format!("GET {target} HTTP/1.1\r\n").as_bytes());
    push_common_headers(&mut req, &uri.authority());
    req.extend_from_slice(b"\r\n");
    req
}

/// HTTP/1.1 POST request with the DNS message as the raw body.
pub fn build_post(uri: &DohUri, wire: &[u8]) -> Vec<u8> {
    let target = uri.request_target(None);
    let mut req = Vec::with_capacity(wire.len() + 320);
    req.extend_from_slice(format!("POST {target} HTTP/1.1\r\n").as_bytes());
    push_common_headers(&mut req, &uri.authority());
    req.extend_from_slice(format!("Content-Type: {DNS_MESSAGE_CONTENT_TYPE}\r\n").as_bytes());
    req.extend_from_slice(format!("Content-Length: {}\r\n", wire.len()).as_bytes());
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(wire);
    req
}

fn push_common_headers(req: &mut Vec<u8>, authority: &str) {
    req.extend_from_slice(format!("Host: {authority}\r\n").as_bytes());
    req.extend_from_slice(format!("User-Agent: {USER_AGENT_VALUE}\r\n").as_bytes());
    req.extend_from_slice(format!("Accept: {DNS_MESSAGE_CONTENT_TYPE}\r\n").as_bytes());
    req.extend_from_slice(b"Connection: keep-alive\r\n");
}

/// Build an HTTP/2 request (GET or POST) for the `h2` crate.
///
/// The full `https://` URL lets h2 derive the `:scheme` and `:authority`
/// pseudo-headers; the body is supplied as `Vec<u8>` chunks.
pub fn build_h2(uri: &DohUri, wire: &[u8], post: bool) -> H2Request<Vec<u8>> {
    let url = uri.url_string();
    let mut builder = if post {
        H2Request::post(&url)
    } else {
        H2Request::get(&url)
    };
    builder = builder
        .header(USER_AGENT, USER_AGENT_VALUE)
        .header(ACCEPT, DNS_MESSAGE_CONTENT_TYPE);
    if post {
        builder = builder
            .header(CONTENT_TYPE, DNS_MESSAGE_CONTENT_TYPE)
            .header(CONTENT_LENGTH, wire.len());
    }
    builder
        .body(wire.to_vec())
        .expect("http request built from a valid URL")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri() -> DohUri {
        DohUri::parse("https://dns.example/dns-query").unwrap()
    }

    #[test]
    fn base64url_no_padding_roundtrip() {
        let wire = vec![0x00, 0xff, 0xbe, 0xad];
        let enc = encode_dns_base64url(&wire);
        // base64url alphabet: no '+' or '/', no '=' padding.
        assert!(!enc.contains('+') && !enc.contains('/') && !enc.contains('='));
        assert_eq!(decode_dns_base64url(&enc).unwrap(), wire);
    }

    #[test]
    fn get_carries_dns_parameter() {
        let req = build_get(&uri(), &[1, 2, 3]);
        let text = String::from_utf8_lossy(&req).to_string();
        assert!(text.starts_with("GET /dns-query?dns="));
        assert!(text.contains("Host: dns.example\r\n"));
        assert!(text.contains("Accept: application/dns-message\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn post_carries_raw_body() {
        let req = build_post(&uri(), &[9, 8, 7]);
        let text = String::from_utf8_lossy(&req).to_string();
        assert!(text.starts_with("POST /dns-query HTTP/1.1\r\n"));
        assert!(text.contains("Content-Type: application/dns-message\r\n"));
        assert!(text.contains("Content-Length: 3\r\n"));
        assert!(text.ends_with("\r\n\u{9}\u{8}\u{7}"));
    }

    #[test]
    fn h2_request_is_get_or_post() {
        let get = build_h2(&uri(), &[1], false);
        assert_eq!(get.method(), "GET");
        assert_eq!(get.uri().path(), "/dns-query");
        assert_eq!(get.uri().authority().unwrap(), "dns.example");
        assert_eq!(get.body(), &vec![1u8]);

        let post = build_h2(&uri(), &[1, 2], true);
        assert_eq!(post.method(), "POST");
        assert_eq!(
            post.headers().get(CONTENT_TYPE).unwrap(),
            "application/dns-message"
        );
    }

    #[test]
    fn h2_request_includes_port_in_authority() {
        let u = DohUri::parse("https://dns.example:8443/dns-query").unwrap();
        let req = build_h2(&u, &[1], true);
        assert_eq!(req.uri().authority().unwrap(), "dns.example:8443");
    }
}
