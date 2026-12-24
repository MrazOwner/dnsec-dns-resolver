//! Trust anchors: configured DNSKEYs plus the built-in root keys.
//!
//! When the configuration lists anchors they *replace* the system root;
//! otherwise the four RFC 5011-era root DNSKEYs (two KSKs, two ZSKs, all
//! RSA/SHA-256) are baked in.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use crate::config::schema::DnssecAnchor;
use crate::dnssec::DnssecError;
use crate::wire::rdata::Dnskey;
use crate::wire::rdata::RData;
use crate::wire::{Name, Record};

/// Built-in root trust anchors (RFC 5011 §5 initial key set, algorithm 8).
pub fn builtin_root_anchors() -> Vec<DnssecAnchor> {
    vec![
    DnssecAnchor {
        domain: ".".into(),
        flags: 257,
        protocol: 3,
        algorithm: 8,
        public_key: concat!("AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgW", "Oq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCm", "r3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Ap", "xz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6U", "wNR1AkUTV74bU=").into(),
    },
    DnssecAnchor {
        domain: ".".into(),
        flags: 257,
        protocol: 3,
        algorithm: 8,
        public_key: concat!("AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGw", "CJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmE", "nhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvH", "mbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeay", "ffKC73PYc=").into(),
    },
    DnssecAnchor {
        domain: ".".into(),
        flags: 256,
        protocol: 3,
        algorithm: 8,
        public_key: concat!("AwEAAcorNxNc9t0ue1ZenPjVMRujlQ2YLBJ0pR/4XMjHby9vr03cRxFSKnWpxeg5P", "L384D9VeqdS1bjrGyTsHtoagzI3NiXFd8sjHMOnZxu5pp/+UBIg7tasYgVMMdUiM1Yu/c+t30d1Qw/v6NYLNnOnywTu", "6HuUh7Y1sZRq/GZcrxLENXHQoyKpOrOr8R3+qd6wK69IKB80ZBZtkX9rdEqKJk+yYXjEZzZ0zkAFthmNgCreAoU9PVl", "U66dyOsaLjf3wKUlUm9SNOKs+tK6LuSmRbK6+1T/tPaRaMBSEuv2G6vXfnJ1uyMbGvtpRn/YDcvTjrp6DzE6XyF44Qd", "wJ3oKx4ek=").into(),
    },
    DnssecAnchor {
        domain: ".".into(),
        flags: 256,
        protocol: 3,
        algorithm: 8,
        public_key: concat!("AwEAAdKjcQagkPSqWkoMEK3XX3zXLTZLKvsad8uC+LbAsT/MuGIay6hm7xfp+yFI0", "abkuOk8/GtTsou0l7Dt4iK1tt306Ap7e94UW6+hrVg+TAxUlrwGKVgcaXdIaRkgbqiX5oj8S/4db2SS8XTI6LPlTJ9GK", "gNKCFCH69Uhi7cLvX12BRN5ua5YDa49SuO5y8Je+e5g7RSyFmTS5Erht++elGHm/FogqKpDbvneklr3rpjstqkhcn7u", "Gn8ZSMoZbqxlfTM3bzx6sx6TZPs3NuXL/dJLC01iy55Xh10pyhosMi+/VC645Q0ytfODzCftnS/05ei2rKKdqS7Nsdz", "upojWcRE=").into(),
    },
    ]
}

/// One compiled trust anchor: zone name plus the expected DNSKEY fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    pub zone: Name,
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
}

impl TrustAnchor {
    /// True when a DNSKEY record matches every field of this anchor.
    pub fn matches_record(&self, record: &Record) -> bool {
        match &record.rdata {
            RData::Dnskey(k) => self.matches_dnskey(k),
            _ => false,
        }
    }

    pub fn matches_dnskey(&self, key: &Dnskey) -> bool {
        key.flags == self.flags
            && key.protocol == self.protocol
            && key.algorithm == self.algorithm
            && key.public_key == self.public_key
    }
}

/// Store of trust anchors keyed by zone name.
#[derive(Debug, Clone, Default)]
pub struct AnchorStore {
    anchors: Vec<TrustAnchor>,
}

impl AnchorStore {
    /// Empty store (nothing is trusted; every zone validates as Bogus).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build from configured anchors; an empty list falls back to the
    /// built-in root keys.
    pub fn from_config(anchors: &[DnssecAnchor]) -> Result<Self, DnssecError> {
        let builtins = builtin_root_anchors();
        let source: &[DnssecAnchor] = if anchors.is_empty() {
            &builtins
        } else {
            anchors
        };
        let mut store = Self::default();
        for anchor in source {
            store.push(compile_anchor(anchor)?)?;
        }
        Ok(store)
    }

    /// Compile and insert one anchor definition.
    pub fn push(&mut self, anchor: TrustAnchor) -> Result<(), DnssecError> {
        self.anchors.push(anchor);
        Ok(())
    }

    /// Number of anchors held.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// True when no anchor is configured.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// All anchors for `zone` (a zone may have several keys).
    pub fn anchors_for(&self, zone: &Name) -> Vec<&TrustAnchor> {
        self.anchors
            .iter()
            .filter(|a| a.zone.eq_ignore_case(zone))
            .collect()
    }

    /// True when any anchor covers `zone` exactly.
    pub fn has_anchor(&self, zone: &Name) -> bool {
        !self.anchors_for(zone).is_empty()
    }

    /// Deepest anchor zone that is `name` itself or one of its parents.
    /// Returns `None` when no anchor covers the name.
    pub fn deepest_anchor_parent(&self, name: &Name) -> Option<Name> {
        let mut best: Option<(usize, Name)> = None;
        for anchor in &self.anchors {
            if name.ends_with(&anchor.zone) {
                let depth = anchor.zone.label_count();
                if best.as_ref().is_none_or(|(d, _)| depth > *d) {
                    best = Some((depth, anchor.zone.clone()));
                }
            }
        }
        best.map(|(_, zone)| zone)
    }
}

/// Decode one [`DnssecAnchor`] definition into a [`TrustAnchor`].
pub fn compile_anchor(anchor: &DnssecAnchor) -> Result<TrustAnchor, DnssecError> {
    if anchor.protocol != 3 {
        return Err(DnssecError::BadAnchor(format!(
            "{}: protocol {} must be 3",
            anchor.domain, anchor.protocol
        )));
    }
    let zone = Name::from_string(&anchor.domain)
        .map_err(|e| DnssecError::BadAnchor(format!("{}: {e}", anchor.domain)))?;
    let public_key = STANDARD
        .decode(anchor.public_key.trim())
        .map_err(|e| DnssecError::BadAnchor(format!("{}: {e}", anchor.domain)))?;
    Ok(TrustAnchor {
        zone,
        flags: anchor.flags,
        protocol: anchor.protocol,
        algorithm: anchor.algorithm,
        public_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::rdata::RData;
    use crate::wire::Record;

    fn root_anchor() -> DnssecAnchor {
        builtin_root_anchors()[0].clone()
    }

    #[test]
    fn builtin_anchors_compile() {
        let store = AnchorStore::from_config(&[]).unwrap();
        assert_eq!(store.len(), builtin_root_anchors().len());
        assert!(store.has_anchor(&Name::root()));
    }

    #[test]
    fn config_anchors_replace_root() {
        let store = AnchorStore::from_config(&[root_anchor()]).unwrap();
        assert_eq!(store.len(), 1);
        assert!(store.has_anchor(&Name::root()));
    }

    #[test]
    fn bad_base64_rejected() {
        let mut anchor = root_anchor();
        anchor.public_key = "not base64 !!".into();
        assert!(matches!(
            AnchorStore::from_config(&[anchor]),
            Err(DnssecError::BadAnchor(_))
        ));
    }

    #[test]
    fn wrong_protocol_rejected() {
        let mut anchor = root_anchor();
        anchor.protocol = 255;
        assert!(AnchorStore::from_config(&[anchor]).is_err());
    }

    #[test]
    fn deepest_anchor_parent_walks_up() {
        let mut anchor = root_anchor();
        anchor.domain = "example.com".into();
        let store = AnchorStore::from_config(&[anchor]).unwrap();
        let www = Name::from_string("www.example.com").unwrap();
        assert_eq!(
            store.deepest_anchor_parent(&www),
            Some(Name::from_string("example.com").unwrap())
        );
        let other = Name::from_string("www.other.net").unwrap();
        assert_eq!(store.deepest_anchor_parent(&other), None);
    }

    #[test]
    fn matches_dnskey_record() {
        let store = AnchorStore::from_config(&[root_anchor()]).unwrap();
        let anchor = store.anchors_for(&Name::root())[0].clone();
        let key = Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: 8,
            public_key: anchor.public_key.clone(),
        };
        let record = Record::new(
            Name::root(),
            crate::wire::question::qtype::DNSKEY,
            crate::wire::question::qclass::IN,
            3600,
            RData::Dnskey(key.clone()),
        );
        assert!(anchor.matches_record(&record));
        assert!(anchor.matches_dnskey(&key));

        let wrong = Dnskey {
            flags: 256,
            ..key.clone()
        };
        assert!(!anchor.matches_dnskey(&wrong));
    }
}
