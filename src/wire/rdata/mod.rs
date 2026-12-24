//! RDATA types: enum, type codes, parse and serialize dispatch.

mod basic;
mod dnssec;
mod edns;
mod mail;
mod text;

pub use basic::{ARecord, AaaaRecord, Cname, Ns, Ptr};
pub use dnssec::{Dnskey, Ds, Nsec, Nsec3, Rrsig, TypeBitmap};
pub use edns::{option_code, Edns, EdnsOption};
pub use mail::{Mx, Soa, Srv};
pub use text::Txt;

use super::error::{Result, WireError};
use super::name::Name;
use super::record::{write_name_compressed, CompressMap};

/// Well-known RDATA type codes (subset used for dispatch).
pub mod rtype {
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
    pub const DS: u16 = 43;
    pub const RRSIG: u16 = 46;
    pub const NSEC: u16 = 47;
    pub const DNSKEY: u16 = 48;
    pub const NSEC3: u16 = 50;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
}

/// Service parameter key whose value is a domain name (`alias`,
/// RFC 9460 section 2.4.1).
pub const SVC_PARAM_ALIAS: u16 = 1;

/// RDATA for HTTPS (65) and SVCB (64) records (RFC 9460): a priority
/// followed by key/value service parameters.
///
/// Alias parameter values are parsed into [`Name`]s at parse time with
/// compression pointers resolved against the full message buffer, so
/// re-serialization never emits stale `0xC0` offsets and the names can be
/// re-registered in the [`CompressMap`] during compressed writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SvcFieldData {
    pub priority: u16,
    pub params: Vec<SvcParam>,
    /// Bytes past the last complete parameter, preserved verbatim so
    /// odd or extended rdata still round-trips.
    pub trailing: Vec<u8>,
}

/// One service parameter. The `alias` key carries a parsed [`Name`];
/// every other key keeps its raw value bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SvcParam {
    pub key: u16,
    pub value: SvcParamValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SvcParamValue {
    /// Domain name value (alias key); pointers were resolved at parse time.
    Name(Name),
    Raw(Vec<u8>),
}

impl SvcFieldData {
    /// The `alias` target name, if present.
    pub fn alias(&self) -> Option<&Name> {
        self.params.iter().find_map(|p| match &p.value {
            SvcParamValue::Name(n) if p.key == SVC_PARAM_ALIAS => Some(n),
            _ => None,
        })
    }

    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        let priority = read_u16(msg, pos)?;
        let mut p = pos + 2;
        let mut params = Vec::new();
        while p + 4 <= end {
            let key = read_u16(msg, p)?;
            let vlen = read_u16(msg, p + 2)? as usize;
            let vstart = p + 4;
            if vstart + vlen > end {
                return Err(WireError::TruncatedRData);
            }
            let value = if key == SVC_PARAM_ALIAS {
                // Alias values are domain names: resolve compression
                // pointers against the full message buffer instead of
                // keeping stale offsets in raw bytes.
                let mut seq_end = 0;
                SvcParamValue::Name(Name::parse(msg, vstart, &mut seq_end)?)
            } else {
                SvcParamValue::Raw(msg[vstart..vstart + vlen].to_vec())
            };
            params.push(SvcParam { key, value });
            p = vstart + vlen;
        }
        let trailing = if p < end {
            msg[p..end].to_vec()
        } else {
            Vec::new()
        };
        Ok(SvcFieldData {
            priority,
            params,
            trailing,
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        write_u16(out, self.priority);
        for param in &self.params {
            write_u16(out, param.key);
            match &param.value {
                SvcParamValue::Name(n) => {
                    let mut buf = Vec::new();
                    n.write(&mut buf);
                    write_u16(out, buf.len() as u16);
                    out.extend_from_slice(&buf);
                }
                SvcParamValue::Raw(v) => {
                    write_u16(out, v.len() as u16);
                    out.extend_from_slice(v);
                }
            }
        }
        out.extend_from_slice(&self.trailing);
    }

    /// Compressed serialization: the alias name is written against `map`
    /// (its suffixes re-registered at their real offsets) and the value
    /// length prefix is patched once the name is on the wire.
    pub fn write_compressed(&self, out: &mut Vec<u8>, map: &mut CompressMap) {
        write_u16(out, self.priority);
        for param in &self.params {
            write_u16(out, param.key);
            let len_off = out.len();
            out.extend_from_slice(&[0, 0]);
            let vstart = out.len();
            match &param.value {
                SvcParamValue::Name(n) => write_name_compressed(n, out, map),
                SvcParamValue::Raw(v) => out.extend_from_slice(v),
            }
            let vlen = out.len() - vstart;
            out[len_off..len_off + 2].copy_from_slice(&(vlen as u16).to_be_bytes());
        }
        out.extend_from_slice(&self.trailing);
    }
}

/// Parsed RDATA for any supported record type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    A(ARecord),
    AAAA(AaaaRecord),
    Cname(Cname),
    Ns(Ns),
    Ptr(Ptr),
    Mx(Mx),
    Txt(Txt),
    Soa(Soa),
    Srv(Srv),
    Dnskey(Dnskey),
    Ds(Ds),
    Rrsig(Rrsig),
    Nsec(Nsec),
    Nsec3(Nsec3),
    Opt(Edns),
    Https(SvcFieldData),
    Svcb(SvcFieldData),
    Unknown(u16, Vec<u8>),
}

impl RData {
    /// The numeric type code this RDATA belongs to.
    pub fn rtype(&self) -> u16 {
        match self {
            RData::A(_) => rtype::A,
            RData::AAAA(_) => rtype::AAAA,
            RData::Cname(_) => rtype::CNAME,
            RData::Ns(_) => rtype::NS,
            RData::Ptr(_) => rtype::PTR,
            RData::Mx(_) => rtype::MX,
            RData::Txt(_) => rtype::TXT,
            RData::Soa(_) => rtype::SOA,
            RData::Srv(_) => rtype::SRV,
            RData::Dnskey(_) => rtype::DNSKEY,
            RData::Ds(_) => rtype::DS,
            RData::Rrsig(_) => rtype::RRSIG,
            RData::Nsec(_) => rtype::NSEC,
            RData::Nsec3(_) => rtype::NSEC3,
            RData::Opt(_) => rtype::OPT,
            RData::Https(_) => rtype::HTTPS,
            RData::Svcb(_) => rtype::SVCB,
            RData::Unknown(t, _) => *t,
        }
    }

    /// Parse RDATA for the given type from the full message buffer.
    ///
    /// `msg` is the whole message and `[pos, end)` is the RDATA window
    /// (pointer bytes included). Names inside RDATA may be compression
    /// pointers pointing anywhere in `msg`; all length and trailing-byte
    /// checks are bounded by the window, not by the message end.
    pub fn parse(rtype_code: u16, msg: &[u8], pos: usize, end: usize) -> Result<RData> {
        match rtype_code {
            rtype::A => Ok(RData::A(ARecord::parse(msg, pos, end)?)),
            rtype::AAAA => Ok(RData::AAAA(AaaaRecord::parse(msg, pos, end)?)),
            rtype::CNAME => Ok(RData::Cname(Cname::parse(msg, pos, end)?)),
            rtype::NS => Ok(RData::Ns(Ns::parse(msg, pos, end)?)),
            rtype::PTR => Ok(RData::Ptr(Ptr::parse(msg, pos, end)?)),
            rtype::MX => Ok(RData::Mx(Mx::parse(msg, pos, end)?)),
            rtype::TXT => Ok(RData::Txt(Txt::parse(msg, pos, end)?)),
            rtype::SOA => Ok(RData::Soa(Soa::parse(msg, pos, end)?)),
            rtype::SRV => Ok(RData::Srv(Srv::parse(msg, pos, end)?)),
            rtype::DNSKEY => Ok(RData::Dnskey(Dnskey::parse(msg, pos, end)?)),
            rtype::DS => Ok(RData::Ds(Ds::parse(msg, pos, end)?)),
            rtype::RRSIG => Ok(RData::Rrsig(Rrsig::parse(msg, pos, end)?)),
            rtype::NSEC => Ok(RData::Nsec(Nsec::parse(msg, pos, end)?)),
            rtype::NSEC3 => Ok(RData::Nsec3(Nsec3::parse(msg, pos, end)?)),
            rtype::OPT => Ok(RData::Opt(Edns::parse(msg, pos, end)?)),
            rtype::SVCB | rtype::HTTPS => Ok(RData::from_svc(
                rtype_code,
                SvcFieldData::parse(msg, pos, end)?,
            )),
            other => Ok(RData::Unknown(other, msg[pos..end].to_vec())),
        }
    }

    fn from_svc(rtype_code: u16, data: SvcFieldData) -> RData {
        if rtype_code == rtype::HTTPS {
            RData::Https(data)
        } else {
            RData::Svcb(data)
        }
    }

    /// Serialize RDATA into `out` (no name compression).
    pub fn write(&self, out: &mut Vec<u8>) {
        match self {
            RData::A(r) => r.write(out),
            RData::AAAA(r) => r.write(out),
            RData::Cname(r) => r.write(out),
            RData::Ns(r) => r.write(out),
            RData::Ptr(r) => r.write(out),
            RData::Mx(r) => r.write(out),
            RData::Txt(r) => r.write(out),
            RData::Soa(r) => r.write(out),
            RData::Srv(r) => r.write(out),
            RData::Dnskey(r) => r.write(out),
            RData::Ds(r) => r.write(out),
            RData::Rrsig(r) => r.write(out),
            RData::Nsec(r) => r.write(out),
            RData::Nsec3(r) => r.write(out),
            RData::Opt(r) => r.write(out),
            RData::Https(r) => r.write(out),
            RData::Svcb(r) => r.write(out),
            RData::Unknown(_, data) => out.extend_from_slice(data),
        }
    }

    /// Serialize RDATA with DNS name compression against `map`.
    ///
    /// Names embedded in RDATA (CNAME/NS/PTR targets, MX exchange, SOA
    /// mname/rname, SRV target, RRSIG signer, NSEC next, HTTPS/SVCB alias)
    /// are written compressed and re-registered in `map` at their real
    /// offsets. Types without embedded names fall back to the plain write.
    pub fn write_compressed(&self, out: &mut Vec<u8>, map: &mut CompressMap) {
        match self {
            RData::Cname(r) => write_name_compressed(&r.0, out, map),
            RData::Ns(r) => write_name_compressed(&r.0, out, map),
            RData::Ptr(r) => write_name_compressed(&r.0, out, map),
            RData::Mx(r) => {
                write_u16(out, r.pref);
                write_name_compressed(&r.exchange, out, map);
            }
            RData::Srv(r) => {
                write_u16(out, r.priority);
                write_u16(out, r.weight);
                write_u16(out, r.port);
                write_name_compressed(&r.target, out, map);
            }
            RData::Soa(r) => {
                write_name_compressed(&r.mname, out, map);
                write_name_compressed(&r.rname, out, map);
                write_u32(out, r.serial);
                write_u32(out, r.refresh);
                write_u32(out, r.retry);
                write_u32(out, r.expire);
                write_u32(out, r.minimum);
            }
            RData::Rrsig(r) => {
                write_u16(out, r.type_covered);
                out.push(r.algorithm);
                out.push(r.labels);
                write_u32(out, r.original_ttl);
                write_u32(out, r.expiration);
                write_u32(out, r.inception);
                write_u16(out, r.key_tag);
                write_name_compressed(&r.signers_name, out, map);
                out.extend_from_slice(&r.signature);
            }
            RData::Nsec(r) => {
                write_name_compressed(&r.next, out, map);
                for m in &r.type_bitmaps {
                    m.write(out);
                }
            }
            RData::Https(r) | RData::Svcb(r) => r.write_compressed(out, map),
            other => other.write(out),
        }
    }
}

/// Helper: read a fixed-size big-endian unsigned integer.
pub(crate) fn read_u16(data: &[u8], off: usize) -> Result<u16> {
    if off + 2 > data.len() {
        return Err(WireError::TruncatedRData);
    }
    Ok(u16::from_be_bytes([data[off], data[off + 1]]))
}

/// Helper: read a fixed-size big-endian unsigned integer (u32).
pub(crate) fn read_u32(data: &[u8], off: usize) -> Result<u32> {
    if off + 4 > data.len() {
        return Err(WireError::TruncatedRData);
    }
    Ok(u32::from_be_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}

/// Helper: read a big-endian u8.
pub(crate) fn read_u8(data: &[u8], off: usize) -> Result<u8> {
    if off + 1 > data.len() {
        return Err(WireError::TruncatedRData);
    }
    Ok(data[off])
}

/// Helper: parse a name occupying the whole RDATA window `[pos, end)`.
///
/// Compression pointers are resolved against the full message buffer `msg`
/// and may target any offset in it; the name's sequential end must land
/// exactly at the window end (pointer bytes included), so trailing garbage
/// inside the RDATA is still rejected.
pub(crate) fn parse_whole_name(msg: &[u8], pos: usize, end: usize) -> Result<Name> {
    let mut seq_end = 0;
    let n = Name::parse(msg, pos, &mut seq_end)?;
    if seq_end != end {
        return Err(WireError::TrailingRData);
    }
    Ok(n)
}

/// Helper: length of the RDATA window `[pos, end)` (never underflows).
pub(crate) fn window_len(pos: usize, end: usize) -> usize {
    end.saturating_sub(pos)
}

/// Helper: write a u16 big-endian.
pub(crate) fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Helper: write a u32 big-endian.
pub(crate) fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::name::Name;
    use crate::wire::Message;

    fn push_ptr(out: &mut Vec<u8>, offset: usize) {
        out.push(0xC0 | ((offset >> 8) as u8 & 0x3F));
        out.push((offset & 0xFF) as u8);
    }

    /// Craft a message with an HTTPS record whose alias parameter value is
    /// a compression pointer to an earlier full name in the buffer.
    fn https_message_with_alias_pointer() -> Vec<u8> {
        let mut msg = Vec::new();
        // Header: 1 question, 1 answer.
        msg.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        let qname_off = msg.len();
        Name::from_string("edge.example.com")
            .unwrap()
            .write(&mut msg);
        msg.extend_from_slice(&65u16.to_be_bytes()); // qtype HTTPS
        msg.extend_from_slice(&1u16.to_be_bytes()); // qclass IN

        // Answer owner: pointer to the question name.
        push_ptr(&mut msg, qname_off);
        msg.extend_from_slice(&65u16.to_be_bytes()); // rtype HTTPS
        msg.extend_from_slice(&1u16.to_be_bytes()); // rclass IN
        msg.extend_from_slice(&300u32.to_be_bytes()); // ttl

        // RDATA: priority 1, then svc param key=1 (alias) whose value is a
        // compression pointer to a full name stored later in the buffer...
        // Instead store the target name inside this same record first:
        // build rdata manually: priority + alias param pointing back to
        // the question name (pointer inside rdata = the regression case).
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes()); // priority
        rdata.extend_from_slice(&1u16.to_be_bytes()); // key = alias
        rdata.extend_from_slice(&2u16.to_be_bytes()); // value length = 2
        push_ptr(&mut rdata, qname_off);
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.append(&mut rdata);
        msg
    }

    #[test]
    fn https_alias_pointer_resolved_at_parse() {
        let msg = https_message_with_alias_pointer();
        let m = Message::parse(&msg).unwrap();
        match &m.answers[0].rdata {
            RData::Https(svc) => {
                assert_eq!(svc.priority, 1);
                assert_eq!(svc.params.len(), 1);
                assert_eq!(svc.params[0].key, SVC_PARAM_ALIAS);
                match &svc.params[0].value {
                    SvcParamValue::Name(n) => {
                        assert_eq!(n, &Name::from_string("edge.example.com").unwrap());
                    }
                    other => panic!("alias must be a parsed name: {other:?}"),
                }
            }
            other => panic!("expected HTTPS rdata: {other:?}"),
        }
    }

    #[test]
    fn https_roundtrip_uncompressed_and_compressed() {
        let msg = https_message_with_alias_pointer();
        let m1 = Message::parse(&msg).unwrap();

        let bytes = m1.to_bytes();
        let m2 = Message::parse(&bytes).unwrap();
        assert_eq!(m1, m2);

        let bytes = m1.to_bytes_compressed();
        let m3 = Message::parse(&bytes).unwrap();
        assert_eq!(m1, m3);
    }

    /// Compressed HTTPS rdata must re-register alias suffixes so a later
    /// record can point into the alias name written inside RDATA.
    #[test]
    fn https_alias_registered_in_compress_map() {
        let mut msg = Vec::new();
        msg.extend_from_slice(&[0x00, 0x01, 0x81, 0x80, 0, 0, 0, 2, 0, 0, 0, 0]);
        // Two HTTPS answers sharing the owner name "a.example.com".
        for _ in 0..2 {
            Name::from_string("a.example.com").unwrap().write(&mut msg);
            msg.extend_from_slice(&65u16.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&300u32.to_be_bytes());
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&1u16.to_be_bytes()); // priority
            rdata.extend_from_slice(&1u16.to_be_bytes()); // key = alias
            let target = Name::from_string("target.example.com").unwrap();
            let mut tbuf = Vec::new();
            target.write(&mut tbuf);
            rdata.extend_from_slice(&(tbuf.len() as u16).to_be_bytes());
            rdata.append(&mut tbuf);
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.append(&mut rdata);
        }

        let m = Message::parse(&msg).unwrap();
        let bytes = m.to_bytes_compressed();
        let m2 = Message::parse(&bytes).unwrap();
        assert_eq!(m, m2);
        // The second alias must have been compressed: total size shrank.
        assert!(
            bytes.len() < msg.len(),
            "compressed output {} should be smaller than input {}",
            bytes.len(),
            msg.len()
        );
    }

    #[test]
    fn svc_param_raw_values_roundtrip() {
        // SVCB with a raw (non-alias) param and trailing bytes.
        let mut msg = Vec::new();
        msg.extend_from_slice(&[0x00, 0x02, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0]);
        Name::from_string("v.example.com").unwrap().write(&mut msg);
        msg.extend_from_slice(&64u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&0u16.to_be_bytes()); // priority 0
        rdata.extend_from_slice(&3u16.to_be_bytes()); // key 3 (ipv6hint)
        rdata.extend_from_slice(&4u16.to_be_bytes()); // len
        rdata.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        rdata.extend_from_slice(&[0xAA, 0xBB]); // trailing garbage
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.append(&mut rdata);

        let m = Message::parse(&msg).unwrap();
        match &m.answers[0].rdata {
            RData::Svcb(svc) => {
                assert_eq!(svc.priority, 0);
                assert_eq!(svc.trailing, vec![0xAA, 0xBB]);
                match &svc.params[0].value {
                    SvcParamValue::Raw(v) => assert_eq!(v, &vec![0x20, 0x01, 0x0d, 0xb8]),
                    other => panic!("expected raw value: {other:?}"),
                }
            }
            other => panic!("expected SVCB rdata: {other:?}"),
        }
        let m2 = Message::parse(&m.to_bytes()).unwrap();
        assert_eq!(m, m2);
        let m3 = Message::parse(&m.to_bytes_compressed()).unwrap();
        assert_eq!(m, m3);
    }
}
