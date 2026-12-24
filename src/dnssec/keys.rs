//! Public-key parsing and signature verification (RFC 4034 §3, RFC 8080).
//!
//! DNSKEY public-key blobs are parsed into the raw components ring expects:
//! RSA `(exponent, modulus)` big-endian bytes, ECDSA uncompressed points,
//! and Ed25519 32-byte keys.

use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED,
    ED25519, RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA512,
};

use crate::dnssec::DnssecError;

/// DNSSEC algorithm numbers handled by this module.
pub mod algorithm {
    /// RSA/SHA-1 (RFC 4034 §3; deprecated by RFC 7958 but still seen).
    pub const RSA_SHA1: u8 = 7;
    /// RSA/SHA-256.
    pub const RSA_SHA256: u8 = 8;
    /// RSA/SHA-512.
    pub const RSA_SHA512: u8 = 10;
    /// ECDSA P-256 with SHA-256.
    pub const ECDSA_P256_SHA256: u8 = 13;
    /// ECDSA P-384 with SHA-384.
    pub const ECDSA_P384_SHA384: u8 = 14;
    /// Ed25519 (RFC 8080).
    pub const ED25519: u8 = 15;
}

/// RFC 4034 Appendix B key tag over a full DNSKEY RDATA.
///
/// Sums 16-bit big-endian words (the trailing odd byte counts as a high
/// byte), then folds the carry once into the low 16 bits.
pub fn key_tag(rdata: &[u8]) -> u16 {
    let mut acc: u32 = 0;
    let mut i = 0;
    while i + 1 < rdata.len() {
        acc += ((rdata[i] as u32) << 8) | (rdata[i + 1] as u32);
        i += 2;
    }
    if i < rdata.len() {
        acc += (rdata[i] as u32) << 8;
    }
    (((acc >> 16) + (acc & 0xffff)) & 0xffff) as u16
}

fn strip_leading_zeros(v: &[u8]) -> Vec<u8> {
    let start = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    v[start..].to_vec()
}

/// Parse an RSA DNSKEY public-key blob into `(exponent, modulus)`.
///
/// Tries the RFC 4034 two-byte exponent-length form first, then falls back
/// to a one-byte length form emitted by some implementations for small
/// exponents (e.g. `03 01 00 01 ...`).
pub fn parse_rsa(blob: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if blob.len() >= 3 {
        let elen = u16::from_be_bytes([blob[0], blob[1]]) as usize;
        if (1..=16).contains(&elen) && blob.len() >= 2 + elen + 64 {
            let e = strip_leading_zeros(&blob[2..2 + elen]);
            let n = strip_leading_zeros(&blob[2 + elen..]);
            if !e.is_empty() && !n.is_empty() {
                return Some((e, n));
            }
        }
    }
    if blob.len() >= 2 {
        let elen = blob[0] as usize;
        if (1..=16).contains(&elen) && blob.len() >= 1 + elen + 64 {
            let e = strip_leading_zeros(&blob[1..1 + elen]);
            let n = strip_leading_zeros(&blob[1 + elen..]);
            if !e.is_empty() && !n.is_empty() {
                return Some((e, n));
            }
        }
    }
    None
}

/// Normalize an ECDSA point: accept the 65/97-byte uncompressed form
/// (`0x04 || X || Y`) as well as the raw 64/96-byte `X || Y` form.
fn ecdsa_point(blob: &[u8], uncompressed_len: usize, raw_len: usize) -> Option<Vec<u8>> {
    if blob.len() == uncompressed_len && blob[0] == 0x04 {
        Some(blob.to_vec())
    } else if blob.len() == raw_len {
        let mut point = Vec::with_capacity(uncompressed_len);
        point.push(0x04);
        point.extend_from_slice(blob);
        Some(point)
    } else {
        None
    }
}

/// Verify a DNSSEC signature over `message`.
///
/// `public_key` is the DNSKEY public-key portion (after flags/protocol/
/// algorithm). Signature formats follow RFC 4034: raw `r || s` for ECDSA,
/// PKCS#1 v1.5 for RSA, and the RFC 8031 form for Ed25519.
pub fn verify(
    algorithm: u8,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), DnssecError> {
    match algorithm {
        algorithm::RSA_SHA1 | algorithm::RSA_SHA256 | algorithm::RSA_SHA512 => {
            let (e, n) = parse_rsa(public_key)
                .ok_or_else(|| DnssecError::MalformedKey("RSA public key".into()))?;
            let bits = n.len() * 8;
            let components = RsaPublicKeyComponents { n, e };
            let params = match (algorithm, bits) {
                (algorithm::RSA_SHA1, _) => &RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                (algorithm::RSA_SHA256, 2048..=8192) => &RSA_PKCS1_2048_8192_SHA256,
                (algorithm::RSA_SHA256, _) => &RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                (algorithm::RSA_SHA512, 2048..=8192) => &RSA_PKCS1_2048_8192_SHA512,
                (algorithm::RSA_SHA512, _) => &RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                _ => unreachable!("algorithm filtered by match guard"),
            };
            components
                .verify(params, message, signature)
                .map_err(|_| DnssecError::SignatureFailed)
        }
        algorithm::ECDSA_P256_SHA256 => {
            let point = ecdsa_point(public_key, 65, 64)
                .ok_or_else(|| DnssecError::MalformedKey("ECDSA P-256 point".into()))?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
                .verify(message, signature)
                .map_err(|_| DnssecError::SignatureFailed)
        }
        algorithm::ECDSA_P384_SHA384 => {
            let point = ecdsa_point(public_key, 97, 96)
                .ok_or_else(|| DnssecError::MalformedKey("ECDSA P-384 point".into()))?;
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &point)
                .verify(message, signature)
                .map_err(|_| DnssecError::SignatureFailed)
        }
        algorithm::ED25519 => {
            if public_key.len() != 32 {
                return Err(DnssecError::MalformedKey("Ed25519 key".into()));
            }
            UnparsedPublicKey::new(&ED25519, public_key)
                .verify(message, signature)
                .map_err(|_| DnssecError::SignatureFailed)
        }
        other => Err(DnssecError::UnsupportedAlgorithm { algorithm: other }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_tag_known_vector() {
        // RFC 4034 Appendix B style check: a short RDATA sums deterministically.
        let rdata = vec![0x01, 0x01, 0x03, 0x08, 0x00, 0x03, 0x01, 0x00, 0x01];
        // 0x0101 + 0x0308 + 0x0003 + 0x0100 + 0x01<<8 = 257+776+3+256+256 = 1548
        assert_eq!(key_tag(&rdata), 1548);
    }

    #[test]
    fn key_tag_odd_length_folds() {
        let rdata = vec![0xff, 0xff, 0x01];
        // acc = 0xffff + 0x01<<8 = 0x100ff -> fold -> 0x01 + 0x00ff = 0x0100
        assert_eq!(key_tag(&rdata), 0x0100);
    }

    #[test]
    fn parses_two_byte_elen_rsa() {
        let mut blob = vec![0x00, 0x03, 0x01, 0x00, 0x01];
        blob.extend(std::iter::repeat_n(0xAB, 256));
        let (e, n) = parse_rsa(&blob).unwrap();
        assert_eq!(e, vec![0x01, 0x00, 0x01]);
        assert_eq!(n.len(), 256);
    }

    #[test]
    fn parses_one_byte_elen_rsa() {
        let mut blob = vec![0x03, 0x01, 0x00, 0x01];
        blob.extend(std::iter::repeat_n(0xCD, 256));
        let (e, n) = parse_rsa(&blob).unwrap();
        assert_eq!(e, vec![0x01, 0x00, 0x01]);
        assert_eq!(n.len(), 256);
        assert_eq!(n[0], 0xCD);
    }

    #[test]
    fn ecdsa_point_normalization() {
        let mut point = vec![0x04];
        point.extend(std::iter::repeat_n(0x11, 64));
        assert_eq!(ecdsa_point(&point, 65, 64).unwrap(), point);
        let raw = vec![0x22u8; 64];
        let mut expected = vec![0x04];
        expected.extend_from_slice(&raw);
        assert_eq!(ecdsa_point(&raw, 65, 64).unwrap(), expected);
        assert!(ecdsa_point(&[0u8; 10], 65, 64).is_none());
    }

    #[test]
    fn unsupported_algorithm_rejected() {
        let err = verify(99, &[0u8; 32], b"msg", b"sig").unwrap_err();
        assert!(matches!(
            err,
            DnssecError::UnsupportedAlgorithm { algorithm: 99 }
        ));
    }

    #[test]
    fn malformed_ed25519_rejected() {
        let err = verify(algorithm::ED25519, &[0u8; 31], b"msg", b"sig").unwrap_err();
        assert!(matches!(err, DnssecError::MalformedKey(_)));
    }
}
