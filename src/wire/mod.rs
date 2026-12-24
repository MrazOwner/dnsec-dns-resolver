//! DNS wire format: message parsing and serialization.
//!
//! [`Message::parse`] accepts a full UDP/TCP payload (without the TCP
//! length prefix) and enforces safe compression handling: pointer jumps
//! are capped and every referenced offset is bounds-checked.

pub mod error;
pub mod header;
pub mod name;
pub mod question;
pub mod rdata;
mod reader;
pub mod record;

pub use error::WireError;
pub use header::Header;
pub use name::Name;
pub use question::{qclass, qtype, Question};
pub use rdata::{
    option_code, rtype, Edns, EdnsOption, RData, SvcFieldData, SvcParam, SvcParamValue,
    SVC_PARAM_ALIAS,
};
pub use record::{CompressMap, Record};

use self::reader::Reader;

/// Upper bound on parsed records per section before bailing out.
const MAX_SECTION_COUNT: u16 = 65535;
/// Sanity cap on total records in one message (guards against huge counts).
const MAX_TOTAL_RECORDS: usize = 4096;

/// A full DNS message: header plus the four sections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    /// Parse a DNS message from its wire bytes.
    pub fn parse(data: &[u8]) -> Result<Message, WireError> {
        let (header, hdr_len) = Header::parse(data).ok_or(WireError::TruncatedHeader)?;
        let mut reader = Reader::new(data);
        reader.set_position(hdr_len);

        let total = header.qdcount as usize
            + header.ancount as usize
            + header.nscount as usize
            + header.arcount as usize;
        if total > MAX_TOTAL_RECORDS {
            return Err(WireError::SectionCountOverflow);
        }
        if header.qdcount as usize + header.ancount as usize > MAX_SECTION_COUNT as usize {
            return Err(WireError::SectionCountOverflow);
        }

        let mut questions = Vec::with_capacity(header.qdcount as usize);
        for _ in 0..header.qdcount {
            questions.push(Question::parse(&mut reader).ok_or(WireError::TruncatedMessage)?);
        }

        let mut answers = Vec::with_capacity(header.ancount as usize);
        for _ in 0..header.ancount {
            answers.push(Record::parse(&mut reader).ok_or(WireError::TruncatedMessage)?);
        }

        let mut authority = Vec::with_capacity(header.nscount as usize);
        for _ in 0..header.nscount {
            authority.push(Record::parse(&mut reader).ok_or(WireError::TruncatedMessage)?);
        }

        let mut additional = Vec::with_capacity(header.arcount as usize);
        for _ in 0..header.arcount {
            additional.push(Record::parse(&mut reader).ok_or(WireError::TruncatedMessage)?);
        }

        Ok(Message {
            header,
            questions,
            answers,
            authority,
            additional,
        })
    }

    /// Serialize the message without name compression.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        self.write_into(&mut out, false);
        out
    }

    /// Serialize the message with DNS name compression enabled.
    pub fn to_bytes_compressed(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        self.write_into(&mut out, true);
        out
    }

    fn write_into(&self, out: &mut Vec<u8>, compress: bool) {
        let mut header = self.header.clone();
        header.qdcount = self.questions.len() as u16;
        header.ancount = self.answers.len() as u16;
        header.nscount = self.authority.len() as u16;
        header.arcount = self.additional.len() as u16;
        header.write(out);

        if compress {
            let mut map = CompressMap::default();
            // Question names are always written sequentially, so register
            // them up front: answer owner/target names sharing a question
            // suffix then compress to a pointer.
            for q in &self.questions {
                let qname_off = out.len();
                q.write(out);
                map.register(&q.name, qname_off);
            }
            for r in self
                .answers
                .iter()
                .chain(&self.authority)
                .chain(&self.additional)
            {
                r.write_compressed(out, &mut map);
            }
        } else {
            for q in &self.questions {
                q.write(out);
            }
            for r in self
                .answers
                .iter()
                .chain(&self.authority)
                .chain(&self.additional)
            {
                r.write(out);
            }
        }
    }

    /// The single question, if present.
    pub fn question(&self) -> Option<&Question> {
        self.questions.first()
    }

    /// Find the OPT (EDNS) pseudo-record in the additional section.
    pub fn opt_record(&self) -> Option<&Record> {
        self.additional.iter().find(|r| r.rtype == rtype::OPT)
    }

    /// EDNS options from the OPT record, if any.
    pub fn edns(&self) -> Option<&Edns> {
        self.opt_record().and_then(|r| match &r.rdata {
            RData::Opt(e) => Some(e),
            _ => None,
        })
    }

    /// True when the client set the DNSSEC OK (DO) bit on the OPT record.
    pub fn do_bit(&self) -> bool {
        match self.opt_record() {
            Some(r) => {
                // Per RFC 6891 §6.1.3 the DO bit is bit 15 of the
                // OPT TTL field (0x8000).
                (r.ttl & 0x8000) != 0
            }
            None => false,
        }
    }

    /// Extract the client's EDNS buffer size from the OPT record class.
    pub fn edns_buffer_size(&self) -> Option<u16> {
        self.opt_record().map(|r| r.rclass)
    }

    /// True when the message is a standard query.
    pub fn is_query(&self) -> bool {
        self.header.is_query()
    }

    /// True when the message is a response.
    pub fn is_response(&self) -> bool {
        self.header.qr
    }

    /// Lowercased query name for cache/block matching.
    pub fn query_name_lower(&self) -> Option<String> {
        self.question().map(|q| q.name.to_lower().as_string())
    }
}

/// Build a response message from a query, copying the question section.
pub fn response_for(query: &Message) -> Message {
    let mut resp = Message {
        header: Header {
            id: query.header.id,
            qr: true,
            ra: true,
            ..Header::default()
        },
        questions: query.questions.clone(),
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
    };
    // Propagate EDNS if the client asked for it.
    if let Some(opt) = query.opt_record() {
        let mut r = opt.clone();
        r.ttl = 0; // clear flags for the response skeleton
        resp.additional.push(r);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::rdata::ARecord;

    fn sample_query() -> Message {
        let mut msg = Vec::new();
        let h = Header {
            id: 0xABCD,
            rd: true,
            qdcount: 1,
            ..Header::default()
        };
        h.write(&mut msg);
        Question::new(
            Name::from_string("www.example.com").unwrap(),
            qtype::A,
            qclass::IN,
        )
        .write(&mut msg);
        Message::parse(&msg).unwrap()
    }

    #[test]
    fn parse_query_roundtrip() {
        let q = sample_query();
        assert!(q.is_query());
        assert_eq!(q.header.id, 0xABCD);
        assert_eq!(q.query_name_lower().unwrap(), "www.example.com");
        let bytes = q.to_bytes();
        let parsed = Message::parse(&bytes).unwrap();
        assert_eq!(parsed.header, q.header);
        assert_eq!(parsed.questions, q.questions);
    }

    #[test]
    fn parse_response_with_compression() {
        let mut msg = Vec::new();
        let h = Header {
            id: 1,
            qr: true,
            qdcount: 1,
            ancount: 1,
            ..Header::default()
        };
        h.write(&mut msg);
        Question::new(
            Name::from_string("example.com").unwrap(),
            qtype::A,
            qclass::IN,
        )
        .write(&mut msg);
        // Answer name: pointer back to the question name at offset 12.
        msg.push(0xC0);
        msg.push(0x0C);
        msg.extend_from_slice(&qtype::A.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[93, 184, 216, 34]);

        let m = Message::parse(&msg).unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].name, Name::from_string("example.com").unwrap());
    }

    #[test]
    fn truncated_message_rejected() {
        let bytes = vec![0u8; 6];
        assert!(Message::parse(&bytes).is_err());
    }

    #[test]
    fn response_builder_keeps_question() {
        let q = sample_query();
        let r = response_for(&q);
        assert!(r.is_response());
        assert_eq!(r.questions.len(), 1);
        assert_eq!(r.header.id, q.header.id);
    }

    #[test]
    fn compressed_serialization_roundtrip() {
        let q = sample_query();
        let mut resp = response_for(&q);
        resp.answers.push(Record::new(
            Name::from_string("www.example.com").unwrap(),
            qtype::A,
            qclass::IN,
            300,
            RData::A(ARecord(vec![1, 2, 3, 4])),
        ));
        let bytes = resp.to_bytes_compressed();
        let parsed = Message::parse(&bytes).unwrap();
        assert_eq!(
            parsed.answers[0].name,
            Name::from_string("www.example.com").unwrap()
        );
        assert_eq!(parsed.answers[0].ttl, 300);
    }

    /// Append a two-byte compression pointer to `offset`.
    fn push_ptr(out: &mut Vec<u8>, offset: usize) {
        out.push(0xC0 | ((offset >> 8) as u8 & 0x3F));
        out.push((offset & 0xFF) as u8);
    }

    #[test]
    fn cname_rdata_pointer_to_question_name() {
        let mut msg = Vec::new();
        Header {
            id: 0x1111,
            qr: true,
            qdcount: 1,
            ancount: 1,
            ..Header::default()
        }
        .write(&mut msg);
        let qname_off = msg.len();
        Name::from_string("www.roblox.com").unwrap().write(&mut msg);
        msg.extend_from_slice(&qtype::A.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        // Answer owner name: pointer to the question name.
        push_ptr(&mut msg, qname_off);
        msg.extend_from_slice(&qtype::CNAME.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        msg.extend_from_slice(&2u16.to_be_bytes()); // rdlength
                                                    // RDATA: pointer back to the question-section name.
        push_ptr(&mut msg, qname_off);

        let m = Message::parse(&msg).unwrap();
        assert_eq!(m.answers.len(), 1);
        assert_eq!(
            m.answers[0].name,
            Name::from_string("www.roblox.com").unwrap()
        );
        match &m.answers[0].rdata {
            RData::Cname(c) => {
                assert_eq!(c.0, Name::from_string("www.roblox.com").unwrap());
            }
            other => panic!("unexpected rdata: {other:?}"),
        }
    }

    #[test]
    fn ns_mx_soa_ptr_pointers_to_earlier_records_and_question() {
        let mut msg = Vec::new();
        Header {
            id: 0x2222,
            qr: true,
            qdcount: 1,
            ancount: 2,
            nscount: 1,
            arcount: 1,
            ..Header::default()
        }
        .write(&mut msg);
        let qname_off = msg.len();
        Name::from_string("example.com").unwrap().write(&mut msg);
        msg.extend_from_slice(&qtype::A.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());

        // Answer 1 (NS): owner pointer to question, uncompressed rdata name.
        push_ptr(&mut msg, qname_off);
        msg.extend_from_slice(&qtype::NS.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&3600u32.to_be_bytes());
        let mut rdata = Vec::new();
        Name::from_string("ns1.example.com")
            .unwrap()
            .write(&mut rdata);
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        let ns_rdata_off = msg.len();
        msg.append(&mut rdata);

        // Answer 2 (MX): exchange pointer to the NS rdata name above.
        push_ptr(&mut msg, qname_off);
        msg.extend_from_slice(&qtype::MX.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&10u16.to_be_bytes());
        push_ptr(&mut rdata, ns_rdata_off);
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.append(&mut rdata);

        // Authority (SOA): mname pointer to the NS rdata name, rname pointer
        // to the question name, followed by the fixed numeric fields.
        push_ptr(&mut msg, qname_off);
        msg.extend_from_slice(&qtype::SOA.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&3600u32.to_be_bytes());
        let mut rdata = Vec::new();
        push_ptr(&mut rdata, ns_rdata_off);
        push_ptr(&mut rdata, qname_off);
        rdata.extend_from_slice(&[
            0, 0, 0, 24, // serial
            0, 0, 0x0E, 0x10, // refresh
            0, 0, 0x0E, 0x10, // retry
            0, 0x2A, 30, 0x00, // expire
            0, 0, 0x0A, 0x04, // minimum
        ]);
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.append(&mut rdata);

        // Additional (PTR): rdata pointer to the question name.
        Name::from_string("ptr.example.com")
            .unwrap()
            .write(&mut msg);
        msg.extend_from_slice(&qtype::PTR.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&60u32.to_be_bytes());
        let mut rdata = Vec::new();
        push_ptr(&mut rdata, qname_off);
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.append(&mut rdata);

        let m = Message::parse(&msg).unwrap();

        let ns1 = Name::from_string("ns1.example.com").unwrap();
        match &m.answers[0].rdata {
            RData::Ns(n) => assert_eq!(n.0, ns1),
            other => panic!("unexpected NS rdata: {other:?}"),
        }
        match &m.answers[1].rdata {
            RData::Mx(mx) => {
                assert_eq!(mx.pref, 10);
                assert_eq!(mx.exchange, ns1);
            }
            other => panic!("unexpected MX rdata: {other:?}"),
        }
        match &m.authority[0].rdata {
            RData::Soa(soa) => {
                assert_eq!(soa.mname, ns1);
                assert_eq!(soa.rname, Name::from_string("example.com").unwrap());
                assert_eq!(soa.serial, 24);
                assert_eq!(soa.minimum, 2564);
            }
            other => panic!("unexpected SOA rdata: {other:?}"),
        }
        match &m.additional[0].rdata {
            RData::Ptr(ptr) => {
                assert_eq!(ptr.0, Name::from_string("example.com").unwrap());
            }
            other => panic!("unexpected PTR rdata: {other:?}"),
        }
    }

    #[test]
    fn pointer_chain_and_mixed_case_labels() {
        let mut msg = Vec::new();
        Header {
            id: 3,
            qr: true,
            qdcount: 1,
            ancount: 1,
            ..Header::default()
        }
        .write(&mut msg);
        // Mixed-case target name stored uncompressed at offset 12.
        let target_off = msg.len();
        Name::from_string("WwW.ExAmPle.CoM")
            .unwrap()
            .write(&mut msg);
        msg.extend_from_slice(&qtype::A.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        // Intermediate pointer slot (the answer owner name).
        let chain_off = msg.len();
        push_ptr(&mut msg, target_off);
        msg.extend_from_slice(&qtype::CNAME.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&60u32.to_be_bytes());
        msg.extend_from_slice(&2u16.to_be_bytes());
        // RDATA: pointer -> chain slot -> target (pointer chain).
        push_ptr(&mut msg, chain_off);

        let m = Message::parse(&msg).unwrap();
        let mixed = Name::from_string("WwW.ExAmPle.CoM").unwrap();
        assert_eq!(m.answers[0].name, mixed);
        match &m.answers[0].rdata {
            RData::Cname(c) => assert_eq!(c.0, mixed),
            other => panic!("unexpected rdata: {other:?}"),
        }
    }

    /// Craft a response message whose CNAME/MX/SOA rdata use compression
    /// pointers targeting earlier offsets (question name / earlier rdata).
    fn crafted_pointer_rdata_message() -> Vec<u8> {
        let mut msg = Vec::new();
        Header {
            id: 0x3333,
            qr: true,
            qdcount: 1,
            ancount: 2,
            nscount: 1,
            arcount: 0,
            ..Header::default()
        }
        .write(&mut msg);
        let qname_off = msg.len();
        Name::from_string("roblox.com").unwrap().write(&mut msg);
        msg.extend_from_slice(&qtype::A.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());

        // Answer 1: CNAME with rdata pointer to the question name.
        push_ptr(&mut msg, qname_off);
        msg.extend_from_slice(&qtype::CNAME.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        push_ptr(&mut rdata, qname_off);
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.append(&mut rdata);

        // Answer 2: MX with rdata pointer to the question name.
        push_ptr(&mut msg, qname_off);
        msg.extend_from_slice(&qtype::MX.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes()); // rdlength
        let mx_ptr_off = msg.len() + 2; // pref (2) then exchange pointer
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&5u16.to_be_bytes());
        push_ptr(&mut rdata, qname_off);
        msg.append(&mut rdata);

        // Authority: SOA with mname pointer to the MX exchange pointer slot
        // and rname pointer to the question name.
        push_ptr(&mut msg, qname_off);
        msg.extend_from_slice(&qtype::SOA.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&3600u32.to_be_bytes());
        msg.extend_from_slice(&24u16.to_be_bytes()); // rdlength
        let mut rdata = Vec::new();
        push_ptr(&mut rdata, mx_ptr_off); // -> MX exchange pointer
        push_ptr(&mut rdata, qname_off);
        rdata.extend_from_slice(&[0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]);
        msg.append(&mut rdata);
        msg
    }

    #[test]
    fn pointer_rdata_roundtrip_uncompressed() {
        let msg = crafted_pointer_rdata_message();
        let m1 = Message::parse(&msg).unwrap();
        // Pointers resolved during the first parse.
        match &m1.answers[0].rdata {
            RData::Cname(c) => {
                assert_eq!(c.0, Name::from_string("roblox.com").unwrap());
            }
            other => panic!("unexpected rdata: {other:?}"),
        }
        match &m1.answers[1].rdata {
            RData::Mx(mx) => {
                assert_eq!(mx.pref, 5);
                assert_eq!(mx.exchange, Name::from_string("roblox.com").unwrap());
            }
            other => panic!("unexpected rdata: {other:?}"),
        }
        match &m1.authority[0].rdata {
            RData::Soa(soa) => {
                assert_eq!(soa.mname, Name::from_string("roblox.com").unwrap());
                assert_eq!(soa.rname, Name::from_string("roblox.com").unwrap());
            }
            other => panic!("unexpected rdata: {other:?}"),
        }

        // to_bytes -> parse must yield an equal message.
        let bytes = m1.to_bytes();
        let m2 = Message::parse(&bytes).unwrap();
        assert_eq!(m1, m2);
    }

    #[test]
    fn pointer_rdata_roundtrip_compressed() {
        let msg = crafted_pointer_rdata_message();
        let m1 = Message::parse(&msg).unwrap();
        let bytes = m1.to_bytes_compressed();
        let m2 = Message::parse(&bytes).unwrap();
        assert_eq!(m1, m2);
    }
}
