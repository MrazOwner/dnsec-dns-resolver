//! Sequential reader over a DNS message buffer with name decompression.

use super::error::{Result, WireError};
use super::name::Name;

/// Bounds-checked reader over a message buffer.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    /// The full message buffer this reader operates over.
    ///
    /// Compression pointers inside RDATA are resolved against this buffer,
    /// not against isolated RDATA slices.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn set_position(&mut self, pos: usize) {
        self.pos = pos;
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        if self.pos + 1 > self.data.len() {
            return Err(WireError::TruncatedMessage);
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        if self.pos + 2 > self.data.len() {
            return Err(WireError::TruncatedMessage);
        }
        let v = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        if self.pos + 4 > self.data.len() {
            return Err(WireError::TruncatedMessage);
        }
        let v = u32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    pub fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.pos + len > self.data.len() {
            return None;
        }
        let s = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Some(s)
    }

    /// Read a domain name, following compression pointers against the
    /// full message buffer. Pointer jumps are bounded by [`Name::parse`].
    pub fn read_name(&mut self) -> Result<Name> {
        let mut end = 0;
        let name = Name::parse(self.data, self.pos, &mut end)?;
        self.pos = end;
        Ok(name)
    }
}
