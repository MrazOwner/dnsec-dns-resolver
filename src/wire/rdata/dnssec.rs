//! DNSSEC RDATA types: DNSKEY, DS, RRSIG, NSEC, NSEC3.

use super::super::error::WireError;
use super::super::name::Name;
use super::{read_u16, read_u32, read_u8, window_len, write_u16, write_u32, Result};

/// DNSKEY records: flags, protocol, algorithm, public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dnskey {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
}

impl Dnskey {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        if window_len(pos, end) < 4 {
            return Err(WireError::TruncatedRData);
        }
        let flags = read_u16(msg, pos)?;
        let protocol = read_u8(msg, pos + 2)?;
        let algorithm = read_u8(msg, pos + 3)?;
        Ok(Dnskey {
            flags,
            protocol,
            algorithm,
            public_key: msg[pos + 4..end].to_vec(),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        write_u16(out, self.flags);
        out.push(self.protocol);
        out.push(self.algorithm);
        out.extend_from_slice(&self.public_key);
    }

    /// True for key-signing keys (flag bit 7 set, SEP bit 0 clear or set).
    pub fn is_ksk(&self) -> bool {
        self.flags & 0x100 != 0 || self.flags & 0x001 != 0
    }

    /// True for zone-signing keys (flag bit 7 set).
    pub fn is_zsk(&self) -> bool {
        self.flags & 0x100 != 0 && self.flags & 0x001 == 0
    }
}

/// DS records: delegation signer digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

impl Ds {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        if window_len(pos, end) < 4 {
            return Err(WireError::TruncatedRData);
        }
        let key_tag = read_u16(msg, pos)?;
        let algorithm = read_u8(msg, pos + 2)?;
        let digest_type = read_u8(msg, pos + 3)?;
        Ok(Ds {
            key_tag,
            algorithm,
            digest_type,
            digest: msg[pos + 4..end].to_vec(),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        write_u16(out, self.key_tag);
        out.push(self.algorithm);
        out.push(self.digest_type);
        out.extend_from_slice(&self.digest);
    }
}

/// RRSIG records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rrsig {
    pub type_covered: u16,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signers_name: Name,
    pub signature: Vec<u8>,
}

impl Rrsig {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        if window_len(pos, end) < 18 {
            return Err(WireError::TruncatedRData);
        }
        let type_covered = read_u16(msg, pos)?;
        let algorithm = read_u8(msg, pos + 2)?;
        let labels = read_u8(msg, pos + 3)?;
        let original_ttl = read_u32(msg, pos + 4)?;
        let expiration = read_u32(msg, pos + 8)?;
        let inception = read_u32(msg, pos + 12)?;
        let key_tag = read_u16(msg, pos + 16)?;
        let mut p = pos + 18;
        let mut seq_end = 0;
        let signers_name = Name::parse(msg, p, &mut seq_end)?;
        p = seq_end;
        if p > end {
            return Err(WireError::TruncatedRData);
        }
        Ok(Rrsig {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            expiration,
            inception,
            key_tag,
            signers_name,
            signature: msg[p..end].to_vec(),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        write_u16(out, self.type_covered);
        out.push(self.algorithm);
        out.push(self.labels);
        write_u32(out, self.original_ttl);
        write_u32(out, self.expiration);
        write_u32(out, self.inception);
        write_u16(out, self.key_tag);
        self.signers_name.write(out);
        out.extend_from_slice(&self.signature);
    }

    /// True when the signature is currently valid by wall-clock time.
    pub fn time_valid(&self, now: u32) -> bool {
        now >= self.inception && now < self.expiration
    }
}

/// One type-bitmap window: window number plus bit string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeBitmap {
    pub window: u8,
    pub bitmap: Vec<u8>,
}

impl TypeBitmap {
    pub fn parse(msg: &[u8], pos: &mut usize, end: usize) -> Result<Self> {
        if *pos + 2 > end {
            return Err(WireError::TruncatedRData);
        }
        let window = msg[*pos];
        let block_len = msg[*pos + 1] as usize;
        *pos += 2;
        if *pos + block_len > end {
            return Err(WireError::TruncatedRData);
        }
        let bitmap = msg[*pos..*pos + block_len].to_vec();
        *pos += block_len;
        Ok(TypeBitmap { window, bitmap })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(self.window);
        out.push(self.bitmap.len() as u8);
        out.extend_from_slice(&self.bitmap);
    }

    /// True when the type bit for `rtype` is set in this bitmap.
    pub fn has_type(&self, rtype: u16) -> bool {
        let window_start = (self.window as u16) * 256;
        if rtype < window_start {
            return false;
        }
        let bit = rtype - window_start;
        if bit >= 256 {
            return false;
        }
        let byte = self.bitmap.get((bit / 8) as usize);
        match byte {
            Some(b) => (b & (0x80 >> (bit % 8))) != 0,
            None => false,
        }
    }
}

fn parse_type_bitmaps(msg: &[u8], pos: &mut usize, end: usize) -> Result<Vec<TypeBitmap>> {
    let mut maps = Vec::new();
    while *pos < end {
        maps.push(TypeBitmap::parse(msg, pos, end)?);
    }
    Ok(maps)
}

fn write_type_bitmaps(out: &mut Vec<u8>, maps: &[TypeBitmap]) {
    for m in maps {
        m.write(out);
    }
}

/// NSEC records: next secure name plus type bitmaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec {
    pub next: Name,
    pub type_bitmaps: Vec<TypeBitmap>,
}

impl Nsec {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        let mut p = pos;
        let mut seq_end = 0;
        let next = Name::parse(msg, p, &mut seq_end)?;
        p = seq_end;
        let type_bitmaps = parse_type_bitmaps(msg, &mut p, end)?;
        Ok(Nsec { next, type_bitmaps })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        self.next.write(out);
        write_type_bitmaps(out, &self.type_bitmaps);
    }
}

/// NSEC3 records: hashed next name plus type bitmaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3 {
    pub hash_alg: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub hash: Vec<u8>,
    pub type_bitmaps: Vec<TypeBitmap>,
}

impl Nsec3 {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        if window_len(pos, end) < 5 {
            return Err(WireError::TruncatedRData);
        }
        let hash_alg = read_u8(msg, pos)?;
        let flags = read_u8(msg, pos + 1)?;
        let iterations = read_u16(msg, pos + 2)?;
        let salt_len = read_u8(msg, pos + 4)? as usize;
        let mut p = pos + 5;
        if p + salt_len > end {
            return Err(WireError::TruncatedRData);
        }
        let salt = msg[p..p + salt_len].to_vec();
        p += salt_len;
        if p + 1 > end {
            return Err(WireError::TruncatedRData);
        }
        let hash_len = msg[p] as usize;
        p += 1;
        if p + hash_len > end {
            return Err(WireError::TruncatedRData);
        }
        let hash = msg[p..p + hash_len].to_vec();
        p += hash_len;
        let type_bitmaps = parse_type_bitmaps(msg, &mut p, end)?;
        Ok(Nsec3 {
            hash_alg,
            flags,
            iterations,
            salt,
            hash,
            type_bitmaps,
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(self.hash_alg);
        out.push(self.flags);
        write_u16(out, self.iterations);
        out.push(self.salt.len() as u8);
        out.extend_from_slice(&self.salt);
        out.push(self.hash.len() as u8);
        out.extend_from_slice(&self.hash);
        write_type_bitmaps(out, &self.type_bitmaps);
    }
}
