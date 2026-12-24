//! TXT records: one or more character strings.

use super::super::error::WireError;
use super::Result;

/// TXT records: sequence of `<len><text>` character strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Txt(pub Vec<Vec<u8>>);

impl Txt {
    pub fn parse(msg: &[u8], pos: usize, end: usize) -> Result<Self> {
        let mut strings = Vec::new();
        let mut p = pos;
        while p < end {
            let len = msg[p] as usize;
            p += 1;
            // Zero-length strings are legal mid-stream (RFC 1035 allows
            // them; only a completely empty rdata is rejected below).
            if p + len > end {
                return Err(WireError::TruncatedRData);
            }
            strings.push(msg[p..p + len].to_vec());
            p += len;
        }
        if strings.is_empty() {
            return Err(WireError::InvalidRData);
        }
        Ok(Txt(strings))
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        for s in &self.0 {
            out.push(s.len() as u8);
            out.extend_from_slice(s);
        }
    }

    /// Concatenated textual form (lossy for non-UTF8).
    pub fn to_string_lossy(&self) -> String {
        self.0
            .iter()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect::<Vec<_>>()
            .join("")
    }
}
