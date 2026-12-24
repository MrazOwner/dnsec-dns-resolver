//! DNS message header (first 12 bytes of a message).

/// DNS header flags and section counts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub qr: bool,
    pub op: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub z: u8,
    pub ad: bool,
    pub cd: bool,
    pub rcode: u8,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl Header {
    /// Parse a 12-byte header from the front of `data`.
    pub fn parse(data: &[u8]) -> Option<(Header, usize)> {
        if data.len() < 12 {
            return None;
        }
        let b = &data[0..12];
        let flags1 = u16::from_be_bytes([b[2], b[3]]);
        let h = Header {
            id: u16::from_be_bytes([b[0], b[1]]),
            qr: (flags1 & 0x8000) != 0,
            op: ((flags1 >> 11) & 0x0F) as u8,
            aa: (flags1 & 0x0400) != 0,
            tc: (flags1 & 0x0200) != 0,
            rd: (flags1 & 0x0100) != 0,
            ra: (flags1 & 0x0080) != 0,
            z: ((flags1 >> 6) & 0x0001) as u8,
            ad: (flags1 & 0x0020) != 0,
            cd: (flags1 & 0x0010) != 0,
            rcode: (flags1 & 0x000F) as u8,
            qdcount: u16::from_be_bytes([b[4], b[5]]),
            ancount: u16::from_be_bytes([b[6], b[7]]),
            nscount: u16::from_be_bytes([b[8], b[9]]),
            arcount: u16::from_be_bytes([b[10], b[11]]),
        };
        Some((h, 12))
    }

    /// Serialize the header into `out`.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_be_bytes());
        let mut flags1: u16 = self.rcode as u16 & 0x0F;
        if self.qr {
            flags1 |= 0x8000;
        }
        flags1 |= (self.op as u16 & 0x0F) << 11;
        if self.aa {
            flags1 |= 0x0400;
        }
        if self.tc {
            flags1 |= 0x0200;
        }
        if self.rd {
            flags1 |= 0x0100;
        }
        if self.ra {
            flags1 |= 0x0080;
        }
        flags1 |= (self.z as u16 & 0x0001) << 6;
        if self.ad {
            flags1 |= 0x0020;
        }
        if self.cd {
            flags1 |= 0x0010;
        }
        out.extend_from_slice(&flags1.to_be_bytes());
        out.extend_from_slice(&self.qdcount.to_be_bytes());
        out.extend_from_slice(&self.ancount.to_be_bytes());
        out.extend_from_slice(&self.nscount.to_be_bytes());
        out.extend_from_slice(&self.arcount.to_be_bytes());
    }

    /// True for standard queries (opcode 0).
    pub fn is_query(&self) -> bool {
        self.op == 0
    }

    pub fn set_response(&mut self) {
        self.qr = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = Header {
            id: 0x1234,
            qr: true,
            op: 0,
            aa: false,
            tc: true,
            rd: true,
            ra: true,
            z: 0,
            ad: true,
            cd: false,
            rcode: 3,
            qdcount: 1,
            ancount: 2,
            nscount: 0,
            arcount: 1,
        };
        let mut buf = Vec::new();
        h.write(&mut buf);
        let (parsed, n) = Header::parse(&buf).unwrap();
        assert_eq!(n, 12);
        assert_eq!(parsed, h);
    }
}
