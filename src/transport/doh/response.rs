//! DoH response validation (RFC 8484 §4.2): status, content type, body
//! limit and the anti-hijack cross-check against the outgoing query.

use crate::transport::TransportError;
use crate::wire::Message;

/// Hard cap on a DoH response body (64 KiB, RFC 8484 §4.2 sanity limit).
pub const MAX_BODY: usize = 64 * 1024;

/// Verify the HTTP status is 200 OK.
pub fn check_status(status: u16) -> Result<(), TransportError> {
    if status == 200 {
        Ok(())
    } else {
        Err(TransportError::Framing(format!(
            "doh server returned http status {status}"
        )))
    }
}

/// Verify `Content-Type` is `application/dns-message` (parameters ignored,
/// comparison case-insensitive per RFC 2045 §5.1).
pub fn check_content_type(content_type: Option<&str>) -> Result<(), TransportError> {
    let value = content_type
        .ok_or_else(|| TransportError::Framing("doh response missing content-type".into()))?;
    let mime = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime == "application/dns-message" {
        Ok(())
    } else {
        Err(TransportError::Framing(format!(
            "doh response content-type '{mime}' is not application/dns-message"
        )))
    }
}

/// Enforce the 64 KiB body limit.
pub fn check_body_len(len: usize) -> Result<(), TransportError> {
    if len > MAX_BODY {
        Err(TransportError::MessageTooLarge(len))
    } else {
        Ok(())
    }
}

/// Anti-hijack check: the response must echo the query's DNS header ID and
/// question section (name compared case-insensitively, type and class
/// exact). A mismatch means the body is not the answer to this query.
pub fn anti_hijack_check(request_wire: &[u8], response_bytes: &[u8]) -> Result<(), TransportError> {
    let request = Message::parse(request_wire)?;
    let response = Message::parse(response_bytes)?;

    if request.header.id != response.header.id {
        return Err(TransportError::QueryMismatch(format!(
            "header id {} != query id {}",
            response.header.id, request.header.id
        )));
    }

    let req_q = request
        .question()
        .ok_or_else(|| TransportError::QueryMismatch("query has no question".into()))?;
    let resp_q = response
        .question()
        .ok_or_else(|| TransportError::QueryMismatch("response has no question".into()))?;

    if !req_q.name.eq_ignore_case(&resp_q.name)
        || req_q.qtype != resp_q.qtype
        || req_q.qclass != resp_q.qclass
    {
        return Err(TransportError::QueryMismatch(format!(
            "question {} {} != {} {}",
            resp_q.name, resp_q.qtype, resp_q.qclass, req_q.qtype
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::name::Name;
    use crate::wire::question::{qclass, qtype, Question};
    use crate::wire::{response_for, Header};

    fn sample_query() -> Message {
        let mut msg = Vec::new();
        Header {
            id: 0xABCD,
            rd: true,
            qdcount: 1,
            ..Header::default()
        }
        .write(&mut msg);
        Question::new(
            Name::from_string("Example.ORG").unwrap(),
            qtype::A,
            qclass::IN,
        )
        .write(&mut msg);
        Message::parse(&msg).unwrap()
    }

    #[test]
    fn status_200_ok_other_rejected() {
        assert!(check_status(200).is_ok());
        assert!(check_status(400).is_err());
        assert!(check_status(503).is_err());
    }

    #[test]
    fn content_type_checked_case_insensitively() {
        assert!(check_content_type(Some("application/dns-message")).is_ok());
        assert!(check_content_type(Some("Application/DNS-Message")).is_ok());
        assert!(check_content_type(Some("application/dns-message; charset=utf-8")).is_ok());
        assert!(check_content_type(Some("text/plain")).is_err());
        assert!(check_content_type(None).is_err());
    }

    #[test]
    fn body_limit_is_64k() {
        assert!(check_body_len(64 * 1024).is_ok());
        assert!(matches!(
            check_body_len(64 * 1024 + 1),
            Err(TransportError::MessageTooLarge(_))
        ));
    }

    #[test]
    fn anti_hijack_accepts_matching_response() {
        let query = sample_query();
        let query_wire = query.to_bytes();
        let mut resp = response_for(&query);
        resp.header.id = 0xABCD;
        // Question preserved by response_for; compare against original bytes.
        let resp_wire = resp.to_bytes();
        assert!(anti_hijack_check(&query_wire, &resp_wire).is_ok());
    }

    #[test]
    fn anti_hijack_rejects_wrong_id() {
        let query = sample_query();
        let query_wire = query.to_bytes();
        let mut resp = response_for(&query);
        resp.header.id = 0x1234;
        assert!(matches!(
            anti_hijack_check(&query_wire, &resp.to_bytes()),
            Err(TransportError::QueryMismatch(_))
        ));
    }

    #[test]
    fn anti_hijack_rejects_wrong_question() {
        let query = sample_query();
        let query_wire = query.to_bytes();
        let mut resp = response_for(&query);
        resp.questions[0].name = Name::from_string("evil.com").unwrap();
        assert!(matches!(
            anti_hijack_check(&query_wire, &resp.to_bytes()),
            Err(TransportError::QueryMismatch(_))
        ));
    }

    #[test]
    fn anti_hijack_case_insensitive_name() {
        let query = sample_query();
        let query_wire = query.to_bytes();
        let mut resp = response_for(&query);
        resp.questions[0].name = Name::from_string("example.org").unwrap();
        assert!(anti_hijack_check(&query_wire, &resp.to_bytes()).is_ok());
    }
}
