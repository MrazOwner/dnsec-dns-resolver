//! DNS question section entries.

use super::name::Name;
use super::reader::Reader;

/// A single question: query name, type and class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

impl Question {
    pub fn new(name: Name, qtype: u16, qclass: u16) -> Self {
        Question {
            name,
            qtype,
            qclass,
        }
    }

    pub fn parse(reader: &mut Reader<'_>) -> Option<Question> {
        let name = reader.read_name().ok()?;
        let qtype = reader.read_u16().ok()?;
        let qclass = reader.read_u16().ok()?;
        Some(Question {
            name,
            qtype,
            qclass,
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        self.name.write(out);
        out.extend_from_slice(&self.qtype.to_be_bytes());
        out.extend_from_slice(&self.qclass.to_be_bytes());
    }

    /// Convenience: the (lowercased) query name as a dotted string.
    pub fn qname_string(&self) -> String {
        self.name.to_lower().as_string()
    }
}

/// Well-known question types.
pub mod qtype {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const OPT: u16 = 41;
    pub const DNSKEY: u16 = 48;
    pub const DS: u16 = 43;
    pub const NSEC3: u16 = 50;
    pub const NSEC3PARAM: u16 = 51;
    pub const RRSIG: u16 = 46;
    pub const NSEC: u16 = 47;
}

/// Well-known question classes.
pub mod qclass {
    pub const IN: u16 = 1;
    pub const CH: u16 = 3;
    pub const ANY: u16 = 255;
}
