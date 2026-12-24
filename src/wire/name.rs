//! DNS domain name representation and helpers.

use std::fmt;

use super::error::{Result, WireError};

/// Maximum wire length of a compressed or uncompressed name (RFC 1035).
pub const MAX_NAME_LEN: usize = 255;
/// Maximum length of a single label.
pub const MAX_LABEL_LEN: usize = 63;
/// Maximum number of labels in a name.
pub const MAX_LABELS: usize = 128;

/// A DNS domain name stored as a sequence of labels.
///
/// The root name is represented by an empty label vector. Names are stored
/// in their original case; use [`Name::to_lower`] for case-insensitive
/// comparisons.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

impl Name {
    /// The DNS root (`.`).
    pub fn root() -> Self {
        Name { labels: Vec::new() }
    }

    /// Build a name from a list of labels, validating wire constraints.
    pub fn from_labels(labels: Vec<Vec<u8>>) -> Result<Self> {
        if labels.len() > MAX_LABELS {
            return Err(WireError::NameTooLong);
        }
        let mut total = 0usize;
        for label in &labels {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return Err(WireError::InvalidLabel);
            }
            total += 1 + label.len();
        }
        if total > MAX_NAME_LEN {
            return Err(WireError::NameTooLong);
        }
        Ok(Name { labels })
    }

    /// Parse a name starting at `start` in `data`.
    ///
    /// Compression pointers (`0xC0` prefix) are resolved against `data`,
    /// which must be the full message buffer. `end` reports the position
    /// just past the name in the *sequential* stream (i.e. past the
    /// pointer itself, not the expansion target).
    pub fn parse(data: &[u8], start: usize, end: &mut usize) -> Result<Name> {
        const MAX_POINTER_JUMPS: u32 = 64;
        let mut pos = start;
        let mut labels: Vec<Vec<u8>> = Vec::new();
        let mut total = 0usize;
        let mut jumps = 0u32;
        let mut seq_end: Option<usize> = None;

        loop {
            if pos >= data.len() {
                return Err(WireError::TruncatedName);
            }
            let len = data[pos];
            match len & 0xC0 {
                0x00 => {
                    if len == 0 {
                        if seq_end.is_none() {
                            seq_end = Some(pos + 1);
                        }
                        break;
                    }
                    if len as usize > MAX_LABEL_LEN {
                        return Err(WireError::InvalidLabel);
                    }
                    let label_end = pos + 1 + len as usize;
                    if label_end > data.len() {
                        return Err(WireError::TruncatedName);
                    }
                    labels.push(data[pos + 1..label_end].to_vec());
                    total += 1 + len as usize;
                    if total > MAX_NAME_LEN {
                        return Err(WireError::NameTooLong);
                    }
                    pos = label_end;
                }
                0xC0 => {
                    if pos + 2 > data.len() {
                        return Err(WireError::TruncatedName);
                    }
                    let offset = ((len & 0x3F) as usize) << 8 | data[pos + 1] as usize;
                    if offset >= data.len() {
                        return Err(WireError::CompressionPointerOutOfBounds);
                    }
                    if seq_end.is_none() {
                        seq_end = Some(pos + 2);
                    }
                    jumps += 1;
                    if jumps > MAX_POINTER_JUMPS {
                        return Err(WireError::CompressionLoop);
                    }
                    pos = offset;
                }
                _ => return Err(WireError::InvalidLabelType),
            }
        }

        *end = seq_end.unwrap_or(pos);
        Name::from_labels(labels)
    }

    /// Serialize the name in DNS wire format (labels + terminating zero).
    pub fn write(&self, out: &mut Vec<u8>) {
        for label in &self.labels {
            out.push(label.len() as u8);
            out.extend_from_slice(label);
        }
        out.push(0);
    }

    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// Return a lowercased copy for case-insensitive matching.
    pub fn to_lower(&self) -> Name {
        Name {
            labels: self
                .labels
                .iter()
                .map(|l| l.iter().map(|b| b.to_ascii_lowercase()).collect())
                .collect(),
        }
    }

    /// Case-insensitive equality.
    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        self.labels.len() == other.labels.len()
            && self
                .labels
                .iter()
                .zip(other.labels.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// True when `self` ends with the labels of `suffix` (case-insensitive).
    /// The root name is a suffix of every name.
    pub fn ends_with(&self, suffix: &Name) -> bool {
        if suffix.is_root() {
            return true;
        }
        let n = self.labels.len();
        let m = suffix.labels.len();
        if m > n {
            return false;
        }
        self.labels[n - m..]
            .iter()
            .zip(suffix.labels.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Dotted textual form. The root is rendered as `"."`.
    pub fn as_string(&self) -> String {
        if self.is_root() {
            return ".".to_string();
        }
        let mut out = String::with_capacity(self.raw_len() + self.labels.len());
        for (i, label) in self.labels.iter().enumerate() {
            if i > 0 {
                out.push('.');
            }
            out.push_str(&String::from_utf8_lossy(label));
        }
        out
    }

    fn raw_len(&self) -> usize {
        self.labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1
    }

    /// Parse a dotted textual name (e.g. `www.example.com` or `.`,
    /// trailing dot optional). Labels must be 1..63 bytes.
    pub fn from_string(s: &str) -> Result<Name> {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed == "." {
            return Ok(Name::root());
        }
        let mut labels = Vec::new();
        for label in trimmed.trim_end_matches('.').split('.') {
            if label.is_empty() {
                return Err(WireError::InvalidLabel);
            }
            if label.len() > MAX_LABEL_LEN {
                return Err(WireError::InvalidLabel);
            }
            labels.push(label.as_bytes().to_vec());
        }
        Name::from_labels(labels)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            f.write_str(".")
        } else {
            for (i, label) in self.labels.iter().enumerate() {
                if i > 0 {
                    f.write_str(".")?;
                }
                f.write_str(&String::from_utf8_lossy(label))?;
            }
            Ok(())
        }
    }
}

impl Default for Name {
    fn default() -> Self {
        Name::root()
    }
}

impl From<&str> for Name {
    fn from(s: &str) -> Self {
        Name::from_string(s).expect("valid DNS name from string")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_with_pointer() {
        // "www.example.com" then a question referencing it via pointer.
        let mut msg = Vec::new();
        let name_off = 0;
        Name::from_string("www.example.com")
            .unwrap()
            .write(&mut msg);
        // pointer to name_off
        msg.push(0xC0);
        msg.push(name_off as u8);
        let mut end = 0;
        let n = Name::parse(&msg, msg.len() - 2, &mut end).unwrap();
        assert_eq!(n, Name::from_string("www.example.com").unwrap());
        assert_eq!(end, msg.len());
    }

    #[test]
    fn pointer_loop_is_rejected() {
        // Two-byte name that points to itself.
        let msg = vec![0xC0, 0x00];
        let mut end = 0;
        assert!(Name::parse(&msg, 0, &mut end).is_err());
    }

    #[test]
    fn lower_and_suffix() {
        let n = Name::from_string("WWW.Example.COM").unwrap();
        assert!(n.ends_with(&Name::from_string("example.com").unwrap()));
        assert!(!n.ends_with(&Name::from_string("example.org").unwrap()));
        assert_eq!(n.to_lower(), Name::from_string("www.example.com").unwrap());
    }

    #[test]
    fn root_roundtrip() {
        let r = Name::root();
        let mut buf = Vec::new();
        r.write(&mut buf);
        assert_eq!(buf, vec![0]);
        let mut end = 0;
        assert_eq!(Name::parse(&buf, 0, &mut end).unwrap(), r);
    }
}
