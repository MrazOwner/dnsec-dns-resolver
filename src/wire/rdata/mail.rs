//! Mail and service RDATA types: MX, SOA, SRV.

use super::super::error::WireError;
use super::super::name::Name;
use super::{read_u16, read_u32, window_len, write_u16, write_u32, Result};

/// MX records: preference and exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mx {
    pub pref: u16,
    pub exchange: Name,
}

impl Mx {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        if window_len(pos, end) < 3 {
            return Err(WireError::TruncatedRData);
        }
        let pref = read_u16(msg, pos)?;
        let mut seq_end = 0;
        let exchange = Name::parse(msg, pos + 2, &mut seq_end)?;
        if seq_end != end {
            return Err(WireError::TrailingRData);
        }
        Ok(Mx { pref, exchange })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        write_u16(out, self.pref);
        self.exchange.write(out);
    }
}

/// SOA records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soa {
    pub mname: Name,
    pub rname: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

impl Soa {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        let mut p = pos;
        let mut seq_end = 0;
        let mname = Name::parse(msg, p, &mut seq_end)?;
        p = seq_end;
        let rname = Name::parse(msg, p, &mut seq_end)?;
        p = seq_end;
        if p + 20 > end {
            return Err(WireError::TruncatedRData);
        }
        let serial = read_u32(msg, p)?;
        let refresh = read_u32(msg, p + 4)?;
        let retry = read_u32(msg, p + 8)?;
        let expire = read_u32(msg, p + 12)?;
        let minimum = read_u32(msg, p + 16)?;
        Ok(Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        self.mname.write(out);
        self.rname.write(out);
        write_u32(out, self.serial);
        write_u32(out, self.refresh);
        write_u32(out, self.retry);
        write_u32(out, self.expire);
        write_u32(out, self.minimum);
    }
}

/// SRV records: priority, weight, port, target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: Name,
}

impl Srv {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        if window_len(pos, end) < 7 {
            return Err(WireError::TruncatedRData);
        }
        let priority = read_u16(msg, pos)?;
        let weight = read_u16(msg, pos + 2)?;
        let port = read_u16(msg, pos + 4)?;
        let mut seq_end = 0;
        let target = Name::parse(msg, pos + 6, &mut seq_end)?;
        if seq_end != end {
            return Err(WireError::TrailingRData);
        }
        Ok(Srv {
            priority,
            weight,
            port,
            target,
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        write_u16(out, self.priority);
        write_u16(out, self.weight);
        write_u16(out, self.port);
        self.target.write(out);
    }
}
