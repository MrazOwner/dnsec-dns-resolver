//! Signature verification: RRSIG over an RRset and DS over a DNSKEY.
//!
//! All hashing/canonicalisation lives in [`crate::dnssec::digest`]; the
//! cryptographic primitives live in [`crate::dnssec::keys`]. This module
//! assembles the exact byte strings the RFCs define and picks the DNSKEY
//! candidates matching an RRSIG's key tag and algorithm.

use crate::dnssec::digest::{
    canonical_name_into, canonical_rrset, compute_ds_digest, compute_ds_digest_hashed,
};
use crate::dnssec::keys;
use crate::dnssec::{ChainContext, DnssecError};
use crate::wire::question::qtype;
use crate::wire::rdata::{Dnskey, Ds, Rrsig};
use crate::wire::{Name, RData, Record};

/// True when `ds` matches `dnskey` (key tag, algorithm, digest) over the
/// canonical DNSKEY RDATA bytes at `owner` with TTL `ttl`.
pub fn verify_ds_digest(ds: &Ds, dnskey: &Dnskey, rdata: &[u8], owner: &Name, ttl: u32) -> bool {
    if ds.key_tag != keys::key_tag(rdata) || ds.algorithm != dnskey.algorithm {
        return false;
    }
    match compute_ds_digest(ds.digest_type, rdata, owner, ttl) {
        Some(digest) => digest == ds.digest,
        None => false,
    }
}

/// Hashed-owner variant for NSEC3 zones: `hashed_owner` is the raw hash
/// of the delegated name (RFC 5155 §5).
pub fn verify_ds_digest_hashed(
    ds: &Ds,
    dnskey: &Dnskey,
    rdata: &[u8],
    hashed_owner: &[u8],
    ttl: u32,
) -> bool {
    if ds.key_tag != keys::key_tag(rdata) || ds.algorithm != dnskey.algorithm {
        return false;
    }
    match compute_ds_digest_hashed(ds.digest_type, rdata, hashed_owner, ttl) {
        Some(digest) => digest == ds.digest,
        None => false,
    }
}

/// Build the exact bytes an RRSIG signs: every canonical RDATA of the
/// RRset (sorted, length-prefixed), followed by the RRSIG RDATA fields
/// *excluding* the signature field itself (RFC 4034 section 3.1.2).
pub fn rrsig_signed_data(records: &[Record], rrsig: &Rrsig) -> Vec<u8> {
    let mut buf = Vec::new();
    for rdata in canonical_rrset(records) {
        buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        buf.extend_from_slice(&rdata);
    }
    buf.extend_from_slice(&rrsig.type_covered.to_be_bytes());
    buf.push(rrsig.algorithm);
    buf.push(rrsig.labels);
    buf.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
    buf.extend_from_slice(&rrsig.expiration.to_be_bytes());
    buf.extend_from_slice(&rrsig.inception.to_be_bytes());
    buf.extend_from_slice(&rrsig.key_tag.to_be_bytes());
    canonical_name_into(&rrsig.signers_name, &mut buf);
    buf
}

/// Verify one RRSIG over the given RRset.
///
/// Checks: RRset type consistency, signature time window, signer-zone
/// containment, DNSKEY lookup by key tag and algorithm, then the
/// cryptographic verification with [`keys::verify`].
pub fn verify_rrset_signature(
    records: &[Record],
    rrsig: &Rrsig,
    ctx: &ChainContext,
    now: u32,
) -> Result<(), DnssecError> {
    let Some(first) = records.first() else {
        return Err(DnssecError::MissingRecords("empty rrset".into()));
    };
    if records.iter().any(|r| r.rtype != rrsig.type_covered) {
        return Err(DnssecError::MissingRecords("rrset type mismatch".into()));
    }
    if !rrsig.time_valid(now) {
        return Err(DnssecError::TimeInvalid);
    }
    if !first.name.ends_with(&rrsig.signers_name) {
        return Err(DnssecError::SignatureFailed);
    }

    let mut candidates: Vec<&Dnskey> = Vec::new();
    let dnskey_records = ctx.records_of(&rrsig.signers_name, qtype::DNSKEY);
    for record in &dnskey_records {
        if let RData::Dnskey(key) = &record.rdata {
            if key.protocol != 3 || key.algorithm != rrsig.algorithm {
                continue;
            }
            let mut rdata = Vec::new();
            key.write(&mut rdata);
            if keys::key_tag(&rdata) == rrsig.key_tag {
                candidates.push(key);
            }
        }
    }
    if candidates.is_empty() {
        return Err(DnssecError::MissingRecords(format!(
            "no DNSKEY for signer {} key tag {}",
            rrsig.signers_name.as_string(),
            rrsig.key_tag
        )));
    }

    let signed = rrsig_signed_data(records, rrsig);
    for key in candidates {
        if keys::verify(rrsig.algorithm, &key.public_key, &signed, &rrsig.signature).is_ok() {
            return Ok(());
        }
    }
    Err(DnssecError::SignatureFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::anchor::AnchorStore;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    fn test_key() -> (Dnskey, Ed25519KeyPair) {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[42u8; 32]).unwrap();
        let key = Dnskey {
            flags: 256,
            protocol: 3,
            algorithm: keys::algorithm::ED25519,
            public_key: pair.public_key().as_ref().to_vec(),
        };
        (key, pair)
    }

    fn dnskey_rdata(key: &Dnskey) -> Vec<u8> {
        let mut out = Vec::new();
        key.write(&mut out);
        out
    }

    fn a_record(name: &str, ip: [u8; 4]) -> Record {
        Record::new(
            Name::from_string(name).unwrap(),
            qtype::A,
            1,
            300,
            RData::A(crate::wire::rdata::ARecord(ip.to_vec())),
        )
    }

    fn ctx_with(records: Vec<Record>) -> ChainContext {
        let msg = crate::wire::Message {
            header: Default::default(),
            questions: vec![],
            answers: records,
            authority: vec![],
            additional: vec![],
        };
        ChainContext::new(&msg, &AnchorStore::empty(), 1000)
    }

    fn sign_rrset(
        pair: &Ed25519KeyPair,
        key: &Dnskey,
        records: &[Record],
        signer: &str,
        inception: u32,
        expiration: u32,
    ) -> Rrsig {
        let rdata = dnskey_rdata(key);
        let tag = keys::key_tag(&rdata);
        let signer_name = Name::from_string(signer).unwrap();
        let labels = signer_name.label_count() as u8;
        let mut sig = Rrsig {
            type_covered: records[0].rtype,
            algorithm: key.algorithm,
            labels,
            original_ttl: records[0].ttl,
            expiration,
            inception,
            key_tag: tag,
            signers_name: signer_name,
            signature: vec![],
        };
        let signed = rrsig_signed_data(records, &sig);
        sig.signature = pair.sign(&signed).as_ref().to_vec();
        sig
    }

    #[test]
    fn valid_signature_verifies() {
        let (key, pair) = test_key();
        let records = vec![a_record("host.example.com", [1, 2, 3, 4])];
        let ctx = ctx_with(vec![
            a_record("host.example.com", [1, 2, 3, 4]),
            Record::new(
                Name::from_string("example.com").unwrap(),
                qtype::DNSKEY,
                1,
                3600,
                RData::Dnskey(key.clone()),
            ),
        ]);
        let sig = sign_rrset(&pair, &key, &records, "example.com", 900, 1100);
        assert!(verify_rrset_signature(&records, &sig, &ctx, 1000).is_ok());
    }

    #[test]
    fn tampered_record_fails() {
        let (key, pair) = test_key();
        let records = vec![a_record("host.example.com", [1, 2, 3, 4])];
        let ctx = ctx_with(vec![
            a_record("host.example.com", [1, 2, 3, 4]),
            Record::new(
                Name::from_string("example.com").unwrap(),
                qtype::DNSKEY,
                1,
                3600,
                RData::Dnskey(key.clone()),
            ),
        ]);
        let sig = sign_rrset(&pair, &key, &records, "example.com", 900, 1100);
        let tampered = vec![a_record("host.example.com", [9, 9, 9, 9])];
        assert!(matches!(
            verify_rrset_signature(&tampered, &sig, &ctx, 1000),
            Err(DnssecError::SignatureFailed)
        ));
    }

    #[test]
    fn expired_signature_rejected() {
        let (key, pair) = test_key();
        let records = vec![a_record("host.example.com", [1, 2, 3, 4])];
        let ctx = ctx_with(vec![
            a_record("host.example.com", [1, 2, 3, 4]),
            Record::new(
                Name::from_string("example.com").unwrap(),
                qtype::DNSKEY,
                1,
                3600,
                RData::Dnskey(key.clone()),
            ),
        ]);
        let sig = sign_rrset(&pair, &key, &records, "example.com", 900, 999);
        assert!(matches!(
            verify_rrset_signature(&records, &sig, &ctx, 1000),
            Err(DnssecError::TimeInvalid)
        ));
    }

    #[test]
    fn missing_dnskey_rejected() {
        let (key, pair) = test_key();
        let records = vec![a_record("host.example.com", [1, 2, 3, 4])];
        let ctx = ctx_with(vec![]);
        let sig = sign_rrset(&pair, &key, &records, "example.com", 900, 1100);
        assert!(matches!(
            verify_rrset_signature(&records, &sig, &ctx, 1000),
            Err(DnssecError::MissingRecords(_))
        ));
    }

    #[test]
    fn ds_digest_matches_and_mismatches() {
        let (key, _pair) = test_key();
        let rdata = dnskey_rdata(&key);
        let owner = Name::from_string("example.com").unwrap();
        let digest = compute_ds_digest(2, &rdata, &owner, 3600).unwrap();
        let good = Ds {
            key_tag: keys::key_tag(&rdata),
            algorithm: key.algorithm,
            digest_type: 2,
            digest: digest.clone(),
        };
        assert!(verify_ds_digest(&good, &key, &rdata, &owner, 3600));
        let mut bad = good.clone();
        bad.digest[0] ^= 0xff;
        assert!(!verify_ds_digest(&bad, &key, &rdata, &owner, 3600));
        let wrong_tag = Ds {
            key_tag: good.key_tag ^ 1,
            ..good.clone()
        };
        assert!(!verify_ds_digest(&wrong_tag, &key, &rdata, &owner, 3600));
    }

    #[test]
    fn unsupported_ds_digest_type_rejected() {
        let (key, _pair) = test_key();
        let rdata = dnskey_rdata(&key);
        let owner = Name::from_string("example.com").unwrap();
        let ds = Ds {
            key_tag: keys::key_tag(&rdata),
            algorithm: key.algorithm,
            digest_type: 250,
            digest: vec![],
        };
        assert!(!verify_ds_digest(&ds, &key, &rdata, &owner, 3600));
    }
}
