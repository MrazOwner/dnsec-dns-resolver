//! Denial-of-existence proofs: NSEC (RFC 4035) and NSEC3 (RFC 5155).
//!
//! Both entry points return a [`DenialProof`]: the response is *Secure*
//! when a correctly signed proof covers the queried name,
//! *InsecureDelegation* when the name sits below an unsigned delegation
//! (or an NSEC3 opt-out region), or *None* when no proof is present.

use std::cmp::Ordering;

use crate::dnssec::digest::nsec3_hash;
use crate::dnssec::verify;
use crate::dnssec::{ChainContext, DnssecError};
use crate::wire::question::qtype;
use crate::wire::{Name, RData, Record};

/// Outcome of a denial proof check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialProof {
    /// A signed NSEC/NSEC3 proof establishes the denial.
    Secure,
    /// The name lies below an unsigned delegation or NSEC3 opt-out region.
    InsecureDelegation,
    /// No proof found; the denial cannot be established.
    None,
}

/// Canonical DNS name ordering (RFC 4034 section 6.1): labels compared
/// from the right, shorter label first then octet-wise; fewer labels sort
/// first.
pub fn compare_canonical(a: &Name, b: &Name) -> Ordering {
    let al = a.labels();
    let bl = b.labels();
    let n = al.len().min(bl.len());
    for i in 0..n {
        let x = &al[al.len() - 1 - i];
        let y = &bl[bl.len() - 1 - i];
        match x.len().cmp(&y.len()).then_with(|| x.cmp(y)) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    al.len().cmp(&bl.len())
}

/// True when `name` lies strictly inside the cyclic interval
/// (`lower`, `upper`), where `upper` may wrap past the root.
fn in_gap(name: &Name, lower: &Name, upper: &Name) -> bool {
    match compare_canonical(lower, upper) {
        Ordering::Less => {
            compare_canonical(lower, name) == Ordering::Less
                && compare_canonical(name, upper) == Ordering::Less
        }
        Ordering::Greater => {
            compare_canonical(name, lower) == Ordering::Greater
                || compare_canonical(name, upper) == Ordering::Less
        }
        _ => false,
    }
}

/// Strict ancestors of `name`, longest (closest to the query) first.
fn ancestors_longest_first(name: &Name) -> Vec<Name> {
    let mut out = Vec::new();
    let mut cur = name.clone();
    while !cur.is_root() {
        let labels = cur.labels();
        cur = Name::from_labels(labels[1..].to_vec()).unwrap_or_else(|_| Name::root());
        out.push(cur.clone());
    }
    out
}

/// Raw owner-name bytes of an NSEC3 record: single-label raw hash or a
/// multi-label split of it, whichever the server used.
fn owner_raw_bytes(name: &Name) -> Option<Vec<u8>> {
    let labels = name.labels();
    if labels.is_empty() {
        return None;
    }
    if labels.len() == 1 {
        return Some(labels[0].clone());
    }
    let mut joined = Vec::new();
    for l in labels {
        if l.is_empty() {
            return None;
        }
        joined.extend_from_slice(l);
    }
    Some(joined)
}

/// Name built from raw hash bytes (single label), for ordering compares.
fn hash_name(hash: &[u8]) -> Name {
    Name::from_labels(vec![hash.to_vec()]).unwrap_or_else(|_| Name::root())
}

/// Parameters from the first NSEC3 record in the message:
/// (salt, iterations, opt-out).
fn nsec3_params(ctx: &ChainContext) -> Option<(Vec<u8>, u16, bool)> {
    let all = ctx.all_records_of_type(qtype::NSEC3);
    let first = all.first()?;
    match &first.rdata {
        RData::Nsec3(n) => Some((n.salt.clone(), n.iterations, n.flags & 0x01 == 1)),
        _ => None,
    }
}

/// True when the RRset at (name, rtype) carries a valid signature.
fn proof_is_signed(ctx: &ChainContext, name: &Name, rtype: u16, records: &[Record]) -> bool {
    let sigs = ctx.rrsigs_covering(name, rtype);
    sigs.iter()
        .any(|sig| verify::verify_rrset_signature(records, sig, ctx, ctx.now()).is_ok())
}

/// True when some strict ancestor of `qname` carries neither NSEC nor DS
/// records while a shorter ancestor does: an unsigned delegation below a
/// signed zone.
fn below_unsigned_delegation(ctx: &ChainContext, qname: &Name) -> bool {
    let mut seen_signed = false;
    for a in ancestors_longest_first(qname).into_iter().rev() {
        let signed_here = !ctx.records_of(&a, qtype::NSEC).is_empty()
            || !ctx.records_of(&a, qtype::DS).is_empty();
        if signed_here {
            seen_signed = true;
        } else if seen_signed {
            return true;
        }
    }
    false
}

/// Prove NXDOMAIN for `qname` with NSEC3 (RFC 5155) or NSEC (RFC 4035).
pub fn prove_nxdomain(ctx: &ChainContext, qname: &Name) -> Result<DenialProof, DnssecError> {
    if ctx.has_nsec3() {
        return nsec3_nxdomain(ctx, qname);
    }
    nsec_nxdomain(ctx, qname)
}

/// Prove NOERROR/NODATA for (qname, qtype).
pub fn prove_nodata(
    ctx: &ChainContext,
    qname: &Name,
    qtype: u16,
) -> Result<DenialProof, DnssecError> {
    if ctx.has_nsec3() {
        return nsec3_nodata(ctx, qname, qtype);
    }
    nsec_nodata(ctx, qname, qtype)
}

fn nsec_nxdomain(ctx: &ChainContext, qname: &Name) -> Result<DenialProof, DnssecError> {
    // The queried name must not carry its own NSEC record.
    if !ctx.records_of(qname, qtype::NSEC).is_empty() {
        return Ok(DenialProof::None);
    }
    for encloser in ancestors_longest_first(qname) {
        let nsecs = ctx.records_of(&encloser, qtype::NSEC);
        if nsecs.is_empty() {
            continue;
        }
        for record in &nsecs {
            let RData::Nsec(nsec) = &record.rdata else {
                continue;
            };
            let proven = if nsec.next.eq_ignore_case(&encloser) {
                // Sole name left in the zone: nothing sorts after it.
                compare_canonical(qname, &encloser) == Ordering::Greater
            } else {
                in_gap(qname, &encloser, &nsec.next)
            };
            if proven {
                if proof_is_signed(ctx, &encloser, qtype::NSEC, &nsecs) {
                    return Ok(DenialProof::Secure);
                }
                return Ok(DenialProof::None);
            }
        }
        // Closest encloser found but the gap does not cover qname: the
        // name may sit below an unsigned delegation of this zone.
        if below_unsigned_delegation(ctx, qname) {
            return Ok(DenialProof::InsecureDelegation);
        }
        return Ok(DenialProof::None);
    }
    Ok(DenialProof::None)
}

fn nsec_nodata(ctx: &ChainContext, qname: &Name, qtype: u16) -> Result<DenialProof, DnssecError> {
    let nsecs = ctx.records_of(qname, qtype::NSEC);
    if nsecs.is_empty() {
        // No NSEC at the name itself: either an unsigned delegation or a
        // missing proof.
        if below_unsigned_delegation(ctx, qname) {
            return Ok(DenialProof::InsecureDelegation);
        }
        return Ok(DenialProof::None);
    }
    for record in &nsecs {
        let RData::Nsec(nsec) = &record.rdata else {
            continue;
        };
        if nsec.type_bitmaps.iter().any(|m| m.has_type(qtype)) {
            // The type is present: the NODATA answer contradicts it.
            return Ok(DenialProof::None);
        }
    }
    // A DS query answered with an NSEC lacking the DS bit at a delegation
    // point means the child zone is insecure (RFC 4035).
    if qtype == qtype::DS && !ctx.records_of(qname, qtype::NS).is_empty() {
        if proof_is_signed(ctx, qname, qtype::NSEC, &nsecs) {
            return Ok(DenialProof::InsecureDelegation);
        }
        return Ok(DenialProof::None);
    }
    if proof_is_signed(ctx, qname, qtype::NSEC, &nsecs) {
        Ok(DenialProof::Secure)
    } else {
        Ok(DenialProof::None)
    }
}

fn nsec3_nxdomain(ctx: &ChainContext, qname: &Name) -> Result<DenialProof, DnssecError> {
    let Some((salt, iterations, opt_out)) = nsec3_params(ctx) else {
        return Ok(DenialProof::None);
    };
    let h = nsec3_hash(qname, &salt, iterations);
    let hname = hash_name(&h);

    let nsec3s = ctx.all_records_of_type(qtype::NSEC3);
    // An NSEC3 whose owner is the hash of qname proves the name exists.
    for record in &nsec3s {
        if let Some(raw) = owner_raw_bytes(&record.name) {
            if raw == h {
                return Ok(DenialProof::None);
            }
        }
    }

    // Gap check: find the NSEC3 whose hashed owner/next interval covers h.
    let mut gap_owner: Option<Name> = None;
    for record in &nsec3s {
        let RData::Nsec3(nsec3) = &record.rdata else {
            continue;
        };
        let Some(owner_raw) = owner_raw_bytes(&record.name) else {
            continue;
        };
        let owner = hash_name(&owner_raw);
        let next = hash_name(&nsec3.hash);
        if in_gap(&hname, &owner, &next) {
            gap_owner = Some(record.name.clone());
            break;
        }
    }
    let Some(gap_owner) = gap_owner else {
        return Ok(if opt_out {
            DenialProof::InsecureDelegation
        } else {
            DenialProof::None
        });
    };

    // Closest provable encloser: longest ancestor whose hash matches an
    // NSEC3 owner. The gap NSEC3 must sit at that encloser.
    for encloser in ancestors_longest_first(qname) {
        let eh = nsec3_hash(&encloser, &salt, iterations);
        let matches = nsec3s.iter().any(|r| {
            owner_raw_bytes(&r.name).is_some_and(|raw| raw == eh)
                && r.name.eq_ignore_case(&gap_owner)
        });
        if matches {
            let records = ctx.records_of(&gap_owner, qtype::NSEC3);
            if proof_is_signed(ctx, &gap_owner, qtype::NSEC3, &records) {
                return Ok(DenialProof::Secure);
            }
            return Ok(DenialProof::None);
        }
    }
    Ok(if opt_out {
        DenialProof::InsecureDelegation
    } else {
        DenialProof::None
    })
}

fn nsec3_nodata(ctx: &ChainContext, qname: &Name, qtype: u16) -> Result<DenialProof, DnssecError> {
    let Some((salt, iterations, opt_out)) = nsec3_params(ctx) else {
        return Ok(DenialProof::None);
    };
    let h = nsec3_hash(qname, &salt, iterations);

    for record in ctx.all_records_of_type(qtype::NSEC3) {
        let Some(raw) = owner_raw_bytes(&record.name) else {
            continue;
        };
        if raw != h {
            continue;
        }
        let RData::Nsec3(nsec3) = &record.rdata else {
            continue;
        };
        if nsec3.type_bitmaps.iter().any(|m| m.has_type(qtype)) {
            // Type present: the NODATA answer contradicts the proof.
            return Ok(DenialProof::None);
        }
        let records = ctx.records_of(&record.name, qtype::NSEC3);
        if proof_is_signed(ctx, &record.name, qtype::NSEC3, &records) {
            return Ok(DenialProof::Secure);
        }
        return Ok(DenialProof::None);
    }
    // No NSEC3 for the hash: opt-out regions leave unsigned delegations
    // unprovable; otherwise the proof is simply missing.
    Ok(if opt_out {
        DenialProof::InsecureDelegation
    } else {
        DenialProof::None
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::anchor::AnchorStore;
    use crate::wire::rdata::{Nsec, Nsec3};
    use crate::wire::Message;

    fn n(s: &str) -> Name {
        Name::from_string(s).unwrap()
    }

    fn ctx_with(records: Vec<Record>) -> ChainContext {
        let msg = Message {
            header: Default::default(),
            questions: vec![],
            answers: records,
            authority: vec![],
            additional: vec![],
        };
        ChainContext::new(&msg, &AnchorStore::empty(), 0)
    }

    #[test]
    fn canonical_order_matches_rfc4035() {
        assert_eq!(
            compare_canonical(&n("com"), &n("example.com")),
            Ordering::Less
        );
        assert_eq!(
            compare_canonical(&n("example.com"), &n("aaa.example.com")),
            Ordering::Less
        );
        assert_eq!(
            compare_canonical(&n("aaa.example.com"), &n("zzz.example.com")),
            Ordering::Less
        );
        assert_eq!(
            compare_canonical(&n("example.com"), &n("example.com")),
            Ordering::Equal
        );
    }

    #[test]
    fn gap_logic_normal_and_wrapping() {
        let lo = n("example.com");
        let hi = n("zzz.example.com");
        assert!(in_gap(&n("foo.example.com"), &lo, &hi));
        assert!(!in_gap(&lo, &lo, &hi));
        // Wrapping interval: zzz.example.com -> example.com covers root-level
        // names but not names between them in the normal order.
        assert!(!in_gap(&n("foo.example.com"), &hi, &lo));
        assert!(in_gap(&n("a.example.net"), &hi, &lo));
    }

    #[test]
    fn owner_raw_bytes_single_and_multi_label() {
        let single = Name::from_labels(vec![vec![1, 2, 3]]).unwrap();
        assert_eq!(owner_raw_bytes(&single), Some(vec![1, 2, 3]));
        let multi = Name::from_labels(vec![vec![1, 2], vec![3]]).unwrap();
        assert_eq!(owner_raw_bytes(&multi), Some(vec![1, 2, 3]));
        assert_eq!(owner_raw_bytes(&Name::root()), None);
    }

    #[test]
    fn unsigned_nsec_proof_is_not_secure() {
        let nsec = Record::new(
            n("example.com"),
            qtype::NSEC,
            1,
            300,
            RData::Nsec(Nsec {
                next: n("zzz.example.com"),
                type_bitmaps: vec![],
            }),
        );
        let ctx = ctx_with(vec![nsec]);
        assert_eq!(
            prove_nodata(&ctx, &n("example.com"), qtype::A).unwrap(),
            DenialProof::None
        );
    }

    #[test]
    fn unsigned_delegation_below_signed_zone_detected() {
        let nsec = Record::new(
            n("example.com"),
            qtype::NSEC,
            1,
            300,
            RData::Nsec(Nsec {
                next: n("zzz.example.com"),
                type_bitmaps: vec![],
            }),
        );
        let ctx = ctx_with(vec![nsec]);
        assert_eq!(
            prove_nodata(&ctx, &n("foo.sub.example.com"), qtype::A).unwrap(),
            DenialProof::InsecureDelegation
        );
    }

    #[test]
    fn nsec3_opt_out_marks_insecure_delegation() {
        let nsec3 = Record::new(
            hash_name(&[9u8; 20]),
            qtype::NSEC3,
            1,
            300,
            RData::Nsec3(Nsec3 {
                hash_alg: 1,
                flags: 1,
                iterations: 0,
                salt: vec![],
                hash: vec![7u8; 20],
                type_bitmaps: vec![],
            }),
        );
        let ctx = ctx_with(vec![nsec3]);
        assert_eq!(
            prove_nodata(&ctx, &n("example.com"), qtype::A).unwrap(),
            DenialProof::InsecureDelegation
        );
    }

    #[test]
    fn nsec3_existing_name_blocks_nxdomain_proof() {
        let h = nsec3_hash(&n("example.com"), &[], 0);
        let nsec3 = Record::new(
            hash_name(&h),
            qtype::NSEC3,
            1,
            300,
            RData::Nsec3(Nsec3 {
                hash_alg: 1,
                flags: 0,
                iterations: 0,
                salt: vec![],
                hash: vec![7u8; 20],
                type_bitmaps: vec![],
            }),
        );
        let ctx = ctx_with(vec![nsec3]);
        assert_eq!(
            prove_nxdomain(&ctx, &n("example.com")).unwrap(),
            DenialProof::None
        );
    }
}
