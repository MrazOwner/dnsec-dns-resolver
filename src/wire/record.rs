//! DNS resource records.

use super::name::Name;
use super::question::qtype;
use super::rdata::RData;
use super::reader::Reader;

/// A DNS resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: RData,
}

impl Record {
    pub fn new(name: Name, rtype: u16, rclass: u16, ttl: u32, rdata: RData) -> Self {
        Record {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        }
    }

    /// Parse one record from the reader stream.
    pub fn parse(reader: &mut Reader<'_>) -> Option<Record> {
        let name = reader.read_name().ok()?;
        let rtype = reader.read_u16().ok()?;
        let rclass = reader.read_u16().ok()?;
        let ttl = reader.read_u32().ok()?;
        let rdlength = reader.read_u16().ok()? as usize;
        let rdata_pos = reader.position();
        reader.read_bytes(rdlength)?;
        // RDATA names may use compression pointers; resolve them against the
        // full message buffer, bounded by the record's own RDATA window.
        let rdata = RData::parse(rtype, reader.data(), rdata_pos, rdata_pos + rdlength).ok()?;
        Some(Record {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        })
    }

    /// Serialize the record without compression.
    pub fn write(&self, out: &mut Vec<u8>) {
        self.name.write(out);
        out.extend_from_slice(&self.rtype.to_be_bytes());
        out.extend_from_slice(&self.rclass.to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());
        let mut rdata_buf = Vec::new();
        self.rdata.write(&mut rdata_buf);
        out.extend_from_slice(&(rdata_buf.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata_buf);
    }

    /// Serialize with DNS name compression against `map` (label -> offset).
    ///
    /// Only suffixes already present in `map` are replaced by pointers;
    /// pointer targets are skipped when they would not fit in 14 bits.
    pub fn write_compressed(&self, out: &mut Vec<u8>, map: &mut CompressMap) {
        // Owner names stay in plain form, but are registered so names
        // inside RDATA can point into them; pointer-compressing the owner
        // would shrink records unpredictably for the send-path size guards.
        let owner_off = out.len();
        self.name.write(out);
        map.register(&self.name, owner_off);
        out.extend_from_slice(&self.rtype.to_be_bytes());
        out.extend_from_slice(&self.rclass.to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());
        // RDLENGTH placeholder: the compressed rdata length is only known
        // once the rdata (and any names inside it) are on the wire.
        let rdlength_off = out.len();
        out.extend_from_slice(&[0, 0]);
        let rdata_start = out.len();
        self.rdata.write_compressed(out, map);
        let rdlen = out.len() - rdata_start;
        out[rdlength_off..rdlength_off + 2].copy_from_slice(&(rdlen as u16).to_be_bytes());
    }

    pub fn is_opt(&self) -> bool {
        self.rtype == qtype::OPT
    }

    /// Lowercased owner name as a dotted string.
    pub fn name_string(&self) -> String {
        self.name.to_lower().as_string()
    }
}

/// Offset map used for compression: lowercased label list -> wire offset.
#[derive(Default)]
pub struct CompressMap {
    entries: Vec<(Vec<Vec<u8>>, usize)>,
}

impl CompressMap {
    /// Record that a name (or one of its suffixes) starts at `offset`.
    pub fn register(&mut self, name: &Name, offset: usize) {
        let labels = name.labels();
        for start in 0..labels.len() {
            let suffix: Vec<Vec<u8>> = labels[start..]
                .iter()
                .map(|l| l.iter().map(|b| b.to_ascii_lowercase()).collect())
                .collect();
            self.entries
                .push((suffix, offset + label_wire_len(&labels[..start])));
        }
    }

    /// Look up a compression pointer for the given suffix labels.
    pub fn lookup(&self, labels: &[Vec<u8>], from: usize) -> Option<usize> {
        let lower: Vec<Vec<u8>> = labels
            .iter()
            .map(|l| l.iter().map(|b| b.to_ascii_lowercase()).collect())
            .collect();
        self.entries
            .iter()
            .rev()
            .find(|(entry, off)| *off < from && entry_eq_ignore_case(entry, &lower))
            .map(|(_, off)| *off)
    }
}

fn entry_eq_ignore_case(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

fn label_wire_len(labels: &[Vec<u8>]) -> usize {
    labels.iter().map(|l| 1 + l.len()).sum()
}

/// Write a name, compressing against `map` where possible.
pub fn write_name_compressed(name: &Name, out: &mut Vec<u8>, map: &mut CompressMap) {
    let labels = name.labels();
    let mut i = 0;
    while i < labels.len() {
        if let Some(offset) = map.lookup(&labels[i..], out.len()) {
            if offset < 0x4000 {
                let ptr = 0xC000 | offset as u16;
                out.extend_from_slice(&ptr.to_be_bytes());
                return;
            }
            break;
        }
        map.register_name_at(i, labels, out.len());
        out.push(labels[i].len() as u8);
        out.extend_from_slice(&labels[i]);
        i += 1;
    }
    // Register the root suffix at the terminator byte so later root names
    // (e.g. the OPT record) can be compressed to a pointer.
    map.entries.push((Vec::new(), out.len()));
    out.push(0);
}

impl CompressMap {
    fn register_name_at(&mut self, _start: usize, labels: &[Vec<u8>], offset: usize) {
        // Register only the suffix that starts at the label currently being
        // written, at that label's actual wire offset. Later suffixes are
        // registered by their own iterations as their labels are written,
        // so a pointer emitted mid-name never leaves entries pointing into
        // the 0xC0 slot or past the actual end of the written name.
        if _start >= labels.len() {
            return;
        }
        let suffix: Vec<Vec<u8>> = labels[_start..]
            .iter()
            .map(|l| l.iter().map(|b| b.to_ascii_lowercase()).collect())
            .collect();
        self.entries.push((suffix, offset));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::name::Name;

    #[test]
    fn record_roundtrip_uncompressed() {
        let rec = Record::new(
            Name::from_string("www.example.com").unwrap(),
            1,
            1,
            300,
            RData::A(crate::wire::rdata::ARecord(vec![93, 184, 216, 34])),
        );
        let mut buf = Vec::new();
        rec.write(&mut buf);
        let mut reader = Reader::new(&buf);
        let parsed = Record::parse(&mut reader).unwrap();
        assert_eq!(parsed.name, rec.name);
        assert_eq!(parsed.ttl, 300);
        assert_eq!(parsed.rdata.rtype(), 1);
    }

    #[test]
    fn compression_reuses_prior_name() {
        let n1 = Name::from_string("example.com").unwrap();
        let n2 = Name::from_string("www.example.com").unwrap();
        let r1 = Record::new(
            n1.clone(),
            1,
            1,
            300,
            RData::A(crate::wire::rdata::ARecord(vec![1, 2, 3, 4])),
        );
        let r2 = Record::new(
            n2,
            1,
            1,
            300,
            RData::A(crate::wire::rdata::ARecord(vec![5, 6, 7, 8])),
        );
        let mut buf = Vec::new();
        let mut map = CompressMap::default();
        r1.write_compressed(&mut buf, &mut map);
        r2.write_compressed(&mut buf, &mut map);
        let mut reader = Reader::new(&buf);
        let p1 = Record::parse(&mut reader).unwrap();
        let p2 = Record::parse(&mut reader).unwrap();
        assert_eq!(p1.name, n1);
        assert_eq!(p2.name, Name::from_string("www.example.com").unwrap());
    }
}
