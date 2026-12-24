//! Canonicalisation and digest computation (RFC 4034 §5.1.4, §6.2; RFC 5155 §3).
//!
//! Canonical form lowercases every name and writes RDATA without
//! compression; RRsets are sorted by canonical RDATA bytes before signing.

use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY as SHA1, SHA256, SHA384};

use crate::wire::name::Name;
use crate::wire::rdata::{Nsec, Nsec3, RData, Rrsig, TypeBitmap};
use crate::wire::Record;

/// Append the canonical (lowercased, uncompressed) wire form of `name`.
pub fn canonical_name_into(name: &Name, out: &mut Vec<u8>) {
    name.to_lower().write(out);
}

fn write_bitmap_block(out: &mut Vec<u8>, window: u8, bitmap: &[u8]) {
    out.push(window);
    out.push(bitmap.len() as u8);
    out.extend_from_slice(bitmap);
}

fn write_bitmaps(out: &mut Vec<u8>, bitmaps: &[TypeBitmap]) {
    for m in bitmaps {
        write_bitmap_block(out, m.window, &m.bitmap);
    }
}

/// Canonical RDATA for an RRSIG: fixed fields, canonical signer name, then
/// the signature itself.
pub fn canonical_rrsig_into(rrsig: &Rrsig, out: &mut Vec<u8>) {
    out.extend_from_slice(&rrsig.type_covered.to_be_bytes());
    out.push(rrsig.algorithm);
    out.push(rrsig.labels);
    out.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
    out.extend_from_slice(&rrsig.expiration.to_be_bytes());
    out.extend_from_slice(&rrsig.inception.to_be_bytes());
    out.extend_from_slice(&rrsig.key_tag.to_be_bytes());
    canonical_name_into(&rrsig.signers_name, out);
    out.extend_from_slice(&rrsig.signature);
}

/// Canonical RDATA for an NSEC record.
pub fn canonical_nsec_into(nsec: &Nsec, out: &mut Vec<u8>) {
    canonical_name_into(&nsec.next, out);
    write_bitmaps(out, &nsec.type_bitmaps);
}

/// Canonical RDATA for an NSEC3 record.
pub fn canonical_nsec3_into(nsec3: &Nsec3, out: &mut Vec<u8>) {
    out.push(nsec3.hash_alg);
    out.push(nsec3.flags);
    out.extend_from_slice(&nsec3.iterations.to_be_bytes());
    out.push(nsec3.salt.len() as u8);
    out.extend_from_slice(&nsec3.salt);
    out.push(nsec3.hash.len() as u8);
    out.extend_from_slice(&nsec3.hash);
    write_bitmaps(out, &nsec3.type_bitmaps);
}

/// Canonical RDATA bytes for one record (RFC 4034 §6.2).
pub fn canonical_rdata(rdata: &RData) -> Vec<u8> {
    let mut out = Vec::new();
    match rdata {
        RData::Dnskey(k) => k.write(&mut out),
        RData::Ds(d) => d.write(&mut out),
        RData::Rrsig(r) => canonical_rrsig_into(r, &mut out),
        RData::Nsec(n) => canonical_nsec_into(n, &mut out),
        RData::Nsec3(n) => canonical_nsec3_into(n, &mut out),
        RData::Cname(c) => canonical_name_into(&c.0, &mut out),
        RData::Ns(n) => canonical_name_into(&n.0, &mut out),
        RData::Ptr(p) => canonical_name_into(&p.0, &mut out),
        RData::Mx(mx) => {
            out.extend_from_slice(&mx.pref.to_be_bytes());
            canonical_name_into(&mx.exchange, &mut out);
        }
        RData::Srv(s) => {
            out.extend_from_slice(&s.priority.to_be_bytes());
            out.extend_from_slice(&s.weight.to_be_bytes());
            out.extend_from_slice(&s.port.to_be_bytes());
            canonical_name_into(&s.target, &mut out);
        }
        RData::Soa(soa) => {
            canonical_name_into(&soa.mname, &mut out);
            canonical_name_into(&soa.rname, &mut out);
            out.extend_from_slice(&soa.serial.to_be_bytes());
            out.extend_from_slice(&soa.refresh.to_be_bytes());
            out.extend_from_slice(&soa.retry.to_be_bytes());
            out.extend_from_slice(&soa.expire.to_be_bytes());
            out.extend_from_slice(&soa.minimum.to_be_bytes());
        }
        RData::Txt(t) => t.write(&mut out),
        RData::A(a) => out.extend_from_slice(&a.0),
        RData::AAAA(a) => out.extend_from_slice(&a.0),
        RData::Opt(edns) => {
            let mut buf = Vec::new();
            edns.write(&mut buf);
            out.extend_from_slice(&buf);
        }
        RData::Https(s) | RData::Svcb(s) => s.write(&mut out),
        RData::Unknown(_, data) => out.extend_from_slice(data),
    }
    out
}

/// Canonical RDATA bytes for every record of an RRset, sorted ascending.
pub fn canonical_rrset(records: &[Record]) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = records.iter().map(|r| canonical_rdata(&r.rdata)).collect();
    v.sort();
    v
}

/// Digest input for a DS record (RFC 4034 §5.1.4): canonical DNSKEY RDATA,
/// canonical owner name, then the DNSKEY TTL.
///
/// For NSEC3 zones pass the base32hex-hashed owner name via
/// [`ds_digest_input_hashed`].
pub fn ds_digest_input(dnskey_rdata: &[u8], owner: &Name, ttl: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(dnskey_rdata.len() + owner.label_count() + 9);
    out.extend_from_slice(dnskey_rdata);
    canonical_name_into(owner, &mut out);
    out.extend_from_slice(&ttl.to_be_bytes());
    out
}

/// DS digest input where the owner name is replaced by its NSEC3 hash.
pub fn ds_digest_input_hashed(dnskey_rdata: &[u8], hashed_owner: &[u8], ttl: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(dnskey_rdata.len() + hashed_owner.len() + 4);
    out.extend_from_slice(dnskey_rdata);
    out.extend_from_slice(hashed_owner);
    out.extend_from_slice(&ttl.to_be_bytes());
    out
}

/// Compute the DS digest bytes for `digest_type` over a DNSKEY.
///
/// Digest types: 1 = SHA-1, 2 = SHA-256, 4 = SHA-384 (RFC 4509, RFC 6604).
/// Returns `None` for unsupported digest types.
pub fn compute_ds_digest(
    digest_type: u8,
    dnskey_rdata: &[u8],
    owner: &Name,
    ttl: u32,
) -> Option<Vec<u8>> {
    let input = ds_digest_input(dnskey_rdata, owner, ttl);
    let algo = match digest_type {
        1 => &SHA1,
        2 => &SHA256,
        4 => &SHA384,
        _ => return None,
    };
    Some(digest(algo, &input).as_ref().to_vec())
}

/// Compute the DS digest over an NSEC3-hashed owner name.
pub fn compute_ds_digest_hashed(
    digest_type: u8,
    dnskey_rdata: &[u8],
    hashed_owner: &[u8],
    ttl: u32,
) -> Option<Vec<u8>> {
    let input = ds_digest_input_hashed(dnskey_rdata, hashed_owner, ttl);
    let algo = match digest_type {
        1 => &SHA1,
        2 => &SHA256,
        4 => &SHA384,
        _ => return None,
    };
    Some(digest(algo, &input).as_ref().to_vec())
}

/// NSEC3 hash of `name` (RFC 5155 §3.1.2): iterated SHA-1 over
/// `canonical(name) || salt`, returned as raw digest bytes.
pub fn nsec3_hash(name: &Name, salt: &[u8], iterations: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    canonical_name_into(name, &mut buf);
    buf.extend_from_slice(salt);
    let mut h = digest(&SHA1, &buf).as_ref().to_vec();
    for _ in 0..iterations {
        let mut ibuf = std::mem::take(&mut h);
        ibuf.extend_from_slice(salt);
        h = digest(&SHA1, &ibuf).as_ref().to_vec();
    }
    h
}

/// RFC 4648 §7 base32hex encoder (extended hex alphabet, no padding).
pub fn base32hex_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut acc: u64 = 0;
        for (i, &b) in chunk.iter().enumerate() {
            acc |= (b as u64) << (8 * (4 - i));
        }
        let chars = (chunk.len() * 8).div_ceil(5);
        for i in 0..chars {
            let idx = ((acc >> (35 - 5 * i)) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::rdata::Cname;
    use crate::wire::rdata::Ds;

    #[test]
    fn canonical_name_lowercases() {
        let mut out = Vec::new();
        canonical_name_into(&Name::from_string("WWW.Example.COM").unwrap(), &mut out);
        let mut expected = Vec::new();
        Name::from_string("www.example.com")
            .unwrap()
            .write(&mut expected);
        assert_eq!(out, expected);
    }

    #[test]
    fn canonical_rdata_sorts_rrset() {
        let mk = |target: &str| {
            Record::new(
                Name::from_string("example.com").unwrap(),
                5,
                1,
                300,
                RData::Cname(Cname(Name::from_string(target).unwrap())),
            )
        };
        let records = vec![mk("Zebra.example"), mk("alpha.example")];
        let canon = canonical_rrset(&records);
        // "alpha..." sorts before "zebra..." in canonical (lowercased) form.
        assert!(canon[0].windows(5).any(|w| w == b"alpha"));
        assert!(canon[1].windows(5).any(|w| w == b"zebra"));
    }

    #[test]
    fn base32hex_known_vector() {
        // Extended-hex alphabet: 0-9 then A-V. Each 5-bit group is read from
        // the top of the packed chunk.
        assert_eq!(base32hex_encode(b""), "");
        assert_eq!(base32hex_encode(&[0x00]), "00");
        // 0xFF: group0 = 11111 = 31 -> 'V'; group1 = 111 00 = 28 -> 'S'.
        assert_eq!(base32hex_encode(&[0xFF]), "VS");
        // 0x68 0x69 ("hi"): groups 01101 00001 10100 10000 -> D, 1, K(20), G(16)
        assert_eq!(base32hex_encode(b"hi"), "D1KG");
    }

    #[test]
    fn ds_digest_sha256_length() {
        let rdata = vec![1u8; 264];
        let d = compute_ds_digest(2, &rdata, &Name::from_string("example").unwrap(), 3600);
        assert_eq!(d.unwrap().len(), 32);
        let d1 = compute_ds_digest(1, &rdata, &Name::root(), 0);
        assert_eq!(d1.unwrap().len(), 20);
        let d4 = compute_ds_digest(4, &rdata, &Name::root(), 0);
        assert_eq!(d4.unwrap().len(), 48);
        assert!(compute_ds_digest(9, &rdata, &Name::root(), 0).is_none());
    }

    #[test]
    fn nsec3_hash_is_deterministic_and_salted() {
        let name = Name::from_string("www.example.com").unwrap();
        let salt = [0x01u8; 4];
        let h1 = nsec3_hash(&name, &salt, 5);
        let h2 = nsec3_hash(&name, &salt, 5);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 20);
        let h3 = nsec3_hash(&name, &[0x02u8; 4], 5);
        assert_ne!(h1, h3);
    }

    #[test]
    fn ds_record_write_roundtrip() {
        let ds = Ds {
            key_tag: 1234,
            algorithm: 8,
            digest_type: 2,
            digest: vec![0xAA; 32],
        };
        let mut buf = Vec::new();
        ds.write(&mut buf);
        assert_eq!(Ds::parse(&buf, 0, buf.len()).unwrap(), ds);
    }
}
