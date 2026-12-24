//! Address and pointer RDATA types: A, AAAA, CNAME, NS, PTR.

use super::super::error::WireError;
use super::super::name::Name;
use super::{window_len, Result};

/// A records: raw 4-byte IPv4 address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ARecord(pub Vec<u8>);

impl ARecord {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        if window_len(pos, end) != 4 {
            return Err(WireError::InvalidRData);
        }
        Ok(ARecord(msg[pos..end].to_vec()))
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }

    /// Dotted-quad form, e.g. `1.1.1.1`.
    pub fn to_ip(&self) -> String {
        if self.0.len() != 4 {
            return "<invalid>".to_string();
        }
        format!("{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

/// AAAA records: raw 16-byte IPv6 address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AaaaRecord(pub Vec<u8>);

impl AaaaRecord {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        if window_len(pos, end) != 16 {
            return Err(WireError::InvalidRData);
        }
        Ok(AaaaRecord(msg[pos..end].to_vec()))
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

/// CNAME records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cname(pub Name);

impl Cname {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        Ok(Cname(super::parse_whole_name(msg, pos, end)?))
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out);
    }
}

/// NS records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ns(pub Name);

impl Ns {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        Ok(Ns(super::parse_whole_name(msg, pos, end)?))
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out);
    }
}

/// PTR records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ptr(pub Name);

impl Ptr {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        Ok(Ptr(super::parse_whole_name(msg, pos, end)?))
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out);
    }
}
