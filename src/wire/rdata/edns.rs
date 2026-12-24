//! EDNS(0) OPT pseudo-record RDATA.

use super::super::error::WireError;
use super::{read_u16, Result};

/// One EDNS option: code plus raw data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

/// Well-known EDNS option codes.
pub mod option_code {
    pub const UNKNOWN: u16 = 0;
    pub const LLQ: u16 = 1;
    pub const CLIENT_SUBNET: u16 = 3;
    pub const PADDING: u16 = 12;
}

/// Parsed EDNS option list carried by an OPT record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Edns {
    pub options: Vec<EdnsOption>,
}

impl Edns {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        let mut options = Vec::new();
        let mut p = pos;
        while p + 4 <= end {
            let code = read_u16(msg, p)?;
            let len = read_u16(msg, p + 2)? as usize;
            p += 4;
            if p + len > end {
                return Err(WireError::TruncatedRData);
            }
            options.push(EdnsOption {
                code,
                data: msg[p..p + len].to_vec(),
            });
            p += len;
        }
        Ok(Edns { options })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        for opt in &self.options {
            out.extend_from_slice(&opt.code.to_be_bytes());
            out.extend_from_slice(&(opt.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&opt.data);
        }
    }

    /// Find the first option with the given code.
    pub fn get(&self, code: u16) -> Option<&EdnsOption> {
        self.options.iter().find(|o| o.code == code)
    }
}
