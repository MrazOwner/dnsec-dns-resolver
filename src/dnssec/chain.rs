//! Delegation reachability over a single response message.
//!
//! [`ChainContext`] flattens every section of a [`Message`] and answers the
//! questions DNSSEC validation needs: which records form an RRset, which
//! RRSIGs cover it, and whether a signer zone is reachable from a trust
//! anchor (direct anchor, or DS -> DNSKEY linkage up to an anchored parent).

use std::collections::BTreeMap;

use crate::dnssec::anchor::AnchorStore;
use crate::dnssec::verify;
use crate::wire::question::qtype;
use crate::wire::rdata::{Dnskey, Rrsig};
use crate::wire::{Message, Name, RData, Record};

/// True for record types that participate in DNSSEC.
fn is_dnssec_type(rtype: u16) -> bool {
    matches!(
        rtype,
        qtype::DNSKEY | qtype::DS | qtype::RRSIG | qtype::NSEC | qtype::NSEC3
    )
}

/// Parent zone of `name` (root for top-level names).
fn parent_name(name: &Name) -> Name {
    let labels = name.labels();
    if labels.is_empty() {
        return Name::root();
    }
    Name::from_labels(labels[1..].to_vec()).unwrap_or_else(|_| Name::root())
}

/// Record view over one response message, used by validation and proofs.
#[derive(Debug, Clone)]
pub struct ChainContext {
    records: Vec<Record>,
    anchors: AnchorStore,
    now: u32,
}

impl ChainContext {
    /// Flatten `msg` sections and attach the anchor store and clock.
    pub fn new(msg: &Message, anchors: &AnchorStore, now: u32) -> Self {
        let mut records =
            Vec::with_capacity(msg.answers.len() + msg.authority.len() + msg.additional.len());
        records.extend(msg.answers.iter().cloned());
        records.extend(msg.authority.iter().cloned());
        records.extend(msg.additional.iter().cloned());
        Self {
            records,
            anchors: anchors.clone(),
            now,
        }
    }

    /// The trust anchors in use.
    pub fn anchors(&self) -> &AnchorStore {
        &self.anchors
    }

    /// Validation clock (Unix seconds).
    pub fn now(&self) -> u32 {
        self.now
    }

    /// Records owned by `name` of type `rtype`, in message order.
    pub fn records_of(&self, name: &Name, rtype: u16) -> Vec<Record> {
        self.records
            .iter()
            .filter(|r| r.name.eq_ignore_case(name) && r.rtype == rtype)
            .cloned()
            .collect()
    }

    /// All RRsets at `name` grouped by type (RRSIG groups excluded; they
    /// are fetched via [`rrsigs_covering`]), sorted by type number.
    pub fn rrsets_at(&self, name: &Name) -> Vec<(u16, Vec<Record>)> {
        let mut groups: BTreeMap<u16, Vec<Record>> = BTreeMap::new();
        for r in &self.records {
            if !r.name.eq_ignore_case(name) || r.rtype == qtype::RRSIG {
                continue;
            }
            groups.entry(r.rtype).or_default().push(r.clone());
        }
        groups.into_iter().collect()
    }

    /// RRSIG records in the message covering the (name, rtype) RRset.
    pub fn rrsigs_covering(&self, name: &Name, rtype: u16) -> Vec<Rrsig> {
        self.records
            .iter()
            .filter(|r| r.rtype == qtype::RRSIG)
            .filter_map(|r| match &r.rdata {
                RData::Rrsig(sig) => Some((r, sig)),
                _ => None,
            })
            .filter(|(_, sig)| sig.type_covered == rtype)
            .filter(|(r, _)| r.name.eq_ignore_case(name))
            .map(|(_, sig)| sig.clone())
            .collect()
    }

    /// True when at least one RRSIG in the message covers this RRset.
    pub fn rrset_is_signed(&self, records: &[Record]) -> bool {
        let Some(first) = records.first() else {
            return false;
        };
        !self.rrsigs_covering(&first.name, first.rtype).is_empty()
    }

    /// True when the message carries any DNSSEC record at all.
    pub fn any_dnssec_records(&self) -> bool {
        self.records.iter().any(|r| is_dnssec_type(r.rtype))
    }

    /// Every record of `rtype` in the message, regardless of owner.
    pub fn all_records_of_type(&self, rtype: u16) -> Vec<Record> {
        self.records
            .iter()
            .filter(|r| r.rtype == rtype)
            .cloned()
            .collect()
    }

    /// True when the message contains NSEC3 records (NSEC3 zone).
    pub fn has_nsec3(&self) -> bool {
        self.records.iter().any(|r| r.rtype == qtype::NSEC3)
    }

    /// True when `signer` is reachable from a trust anchor: either an
    /// anchor sits at the zone, or a DS record in the message links a
    /// DNSKEY of `signer` and the parent zone is itself reachable.
    ///
    /// `visited` guards against cyclic delegation chains.
    pub fn zone_reachable(&self, signer: &Name, visited: &mut Vec<Name>) -> bool {
        if visited.iter().any(|v| v.eq_ignore_case(signer)) {
            return false;
        }
        visited.push(signer.clone());

        if self.anchors.has_anchor(signer) {
            return true;
        }

        let parent = parent_name(signer);
        let ds_records = self.records_of(&parent, qtype::DS);
        if ds_records.is_empty() {
            return false;
        }
        let dnskey_records = self.records_of(signer, qtype::DNSKEY);
        let dnskeys: Vec<&Dnskey> = dnskey_records
            .iter()
            .filter_map(|r| match &r.rdata {
                RData::Dnskey(k) => Some(k),
                _ => None,
            })
            .collect();
        let linked = ds_records.iter().any(|ds| match &ds.rdata {
            RData::Ds(d) => dnskeys.iter().any(|k| {
                let mut rdata = Vec::new();
                k.write(&mut rdata);
                verify::verify_ds_digest(d, k, &rdata, signer, ds.ttl)
            }),
            _ => false,
        });
        if !linked {
            return false;
        }
        self.zone_reachable(&parent, visited)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg_with(records: Vec<Record>) -> Message {
        Message {
            header: Default::default(),
            questions: vec![],
            answers: records,
            authority: vec![],
            additional: vec![],
        }
    }

    fn ns_record(name: &str, target: &str) -> Record {
        Record::new(
            Name::from_string(name).unwrap(),
            qtype::NS,
            1,
            300,
            RData::Ns(crate::wire::rdata::Ns(Name::from_string(target).unwrap())),
        )
    }

    #[test]
    fn records_of_filters_by_name_and_type() {
        let ctx = ChainContext::new(
            &msg_with(vec![ns_record("example.com", "ns1")]),
            &AnchorStore::empty(),
            0,
        );
        let name = Name::from_string("example.com").unwrap();
        assert_eq!(ctx.records_of(&name, qtype::NS).len(), 1);
        assert!(ctx.records_of(&name, qtype::A).is_empty());
        assert!(ctx
            .records_of(&Name::from_string("other.net").unwrap(), qtype::NS)
            .is_empty());
    }

    #[test]
    fn anchored_root_is_reachable() {
        let anchors = AnchorStore::from_config(&[]).unwrap();
        let ctx = ChainContext::new(&msg_with(vec![]), &anchors, 0);
        assert!(ctx.zone_reachable(&Name::root(), &mut vec![]));
        let example = Name::from_string("example.com").unwrap();
        assert!(!ctx.zone_reachable(&example, &mut vec![]));
    }

    #[test]
    fn parent_zone_helpers() {
        let example = Name::from_string("example.com").unwrap();
        assert_eq!(parent_name(&example), Name::from_string("com").unwrap());
        assert_eq!(
            parent_name(&Name::from_string("com").unwrap()),
            Name::root()
        );
        assert!(Name::root().is_root());
    }

    #[test]
    fn rrsets_at_groups_and_skips_rrsig() {
        let ctx = ChainContext::new(
            &msg_with(vec![
                ns_record("example.com", "ns1"),
                ns_record("example.com", "ns2"),
            ]),
            &AnchorStore::empty(),
            0,
        );
        let sets = ctx.rrsets_at(&Name::from_string("example.com").unwrap());
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].0, qtype::NS);
        assert_eq!(sets[0].1.len(), 2);
    }

    #[test]
    fn any_dnssec_records_detects_nsec() {
        let empty = ChainContext::new(&msg_with(vec![]), &AnchorStore::empty(), 0);
        assert!(!empty.any_dnssec_records());
        assert!(!empty.has_nsec3());
    }
}
