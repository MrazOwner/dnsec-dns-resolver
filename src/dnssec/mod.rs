//! DNSSEC validation (RFC 4034, RFC 4035, RFC 5155).
//!
//! [`Validator`] classifies a response as [`ValidationResult::Secure`],
//! [`ValidationResult::Insecure`] (the zone carries no DS below any trust
//! anchor) or [`ValidationResult::Bogus`] (a broken chain, a missing denial
//! proof or a failed signature).
//!
//! Validation is synchronous and single-message: every DNSKEY, DS, RRSIG,
//! NSEC and NSEC3 record consulted must be present in the message being
//! validated. Submodules:
//!
//! - [`anchor`]: trust-anchor store (configured anchors + built-in root).
//! - [`chain`]: delegation reachability (DS -> DNSKEY linkage, recursion).
//! - [`verify`]: RRSIG signature checks over canonical RRsets.
//! - [`denial`]: NSEC / NSEC3 proofs of non-existence and no-data.
//! - [`digest`], [`keys`]: canonical digests and public-key primitives.

pub mod anchor;
pub mod chain;
pub mod denial;
pub mod digest;
pub mod keys;
pub mod verify;

pub use anchor::AnchorStore;
pub use chain::ChainContext;
pub use keys::algorithm;

use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::config::schema::DnssecAnchor;
use crate::config::DnssecConfig;
use crate::wire::question::qtype;
use crate::wire::{Message, Name};

/// Errors raised while building anchors or validating signatures.
#[derive(Debug, Error)]
pub enum DnssecError {
    #[error("malformed DNSKEY: {0}")]
    MalformedKey(String),

    #[error("signature verification failed")]
    SignatureFailed,

    #[error("unsupported DNSSEC algorithm {algorithm}")]
    UnsupportedAlgorithm { algorithm: u8 },

    #[error("trust anchor public key for {0} is not valid base64")]
    BadAnchor(String),

    #[error("no trust anchor covers {0}")]
    NoAnchor(String),

    #[error("required records missing from message: {0}")]
    MissingRecords(String),

    #[error("RRSIG time window invalid")]
    TimeInvalid,

    #[error("denial proof invalid: {0}")]
    BadDenial(String),
}

/// Outcome of validating one response against its question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationResult {
    /// Every relevant RRset is anchored and correctly signed.
    Secure,
    /// The zone is unsigned: no DS record below any trust anchor.
    Insecure,
    /// A signed chain is broken, a proof is missing or a check failed.
    Bogus,
}

impl ValidationResult {
    pub fn is_secure(self) -> bool {
        matches!(self, Self::Secure)
    }

    pub fn is_bogus(self) -> bool {
        matches!(self, Self::Bogus)
    }
}

/// Current wall-clock time as Unix seconds (truncated to u32).
pub fn now_unix() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// DNSSEC validator holding a trust-anchor store and a validation clock.
#[derive(Debug, Clone)]
pub struct Validator {
    anchors: AnchorStore,
    now: u32,
}

impl Validator {
    /// Validator over an explicit [`AnchorStore`], using the real clock.
    pub fn new(anchors: AnchorStore) -> Self {
        Self {
            anchors,
            now: now_unix(),
        }
    }

    /// Build from the DNSSEC section of the configuration. Configured
    /// anchors replace the built-in root set when non-empty.
    pub fn from_config(config: &DnssecConfig) -> Result<Self, DnssecError> {
        Self::from_anchors(&config.anchors)
    }

    /// Build from configured anchor definitions (base64 public keys).
    pub fn from_anchors(anchors: &[DnssecAnchor]) -> Result<Self, DnssecError> {
        Ok(Self {
            anchors: AnchorStore::from_config(anchors)?,
            now: now_unix(),
        })
    }

    /// Override the validation clock (tests).
    pub fn with_time(mut self, now: u32) -> Self {
        self.now = now;
        self
    }

    /// The anchor store in use.
    pub fn anchors(&self) -> &AnchorStore {
        &self.anchors
    }

    /// Validate `msg` against the question in `query` (falls back to the
    /// question section of `msg`).
    pub fn validate(&self, msg: &Message, query: &Message) -> ValidationResult {
        let question = query.question().or_else(|| msg.question());
        let Some(q) = question else {
            return ValidationResult::Bogus;
        };
        let qname = q.name.to_lower();
        let qtype = q.qtype;
        let ctx = ChainContext::new(msg, &self.anchors, self.now);

        match msg.header.rcode {
            3 => self.classify_nxdomain(&ctx, &qname),
            0 => {
                let answers = ctx.records_of(&qname, qtype);
                if !answers.is_empty() {
                    self.classify_answered(&ctx, &qname, qtype)
                } else {
                    self.classify_nodata(&ctx, &qname, qtype)
                }
            }
            _ => ValidationResult::Bogus,
        }
    }

    /// NOERROR with the queried RRset present: verify its signatures and
    /// the chain up to an anchor.
    fn classify_answered(&self, ctx: &ChainContext, qname: &Name, qtype: u16) -> ValidationResult {
        // CNAME-only answer: the data lives at the target; chase it when
        // the message also carries the target RRset.
        if qtype != qtype::CNAME {
            if let Some(target) = cname_target(ctx, qname) {
                if ctx.records_of(&target, qtype).is_empty() {
                    return ValidationResult::Bogus;
                }
                // Verify the CNAME RRset, then the target data.
                if !self.verify_rrsets_at(ctx, qname) {
                    return ValidationResult::Bogus;
                }
                let (ok, _) = self.verify_signatures_at(ctx, &target, qtype);
                return if ok {
                    ValidationResult::Secure
                } else {
                    ValidationResult::Bogus
                };
            }
        }
        if self.verify_rrsets_at(ctx, qname) {
            ValidationResult::Secure
        } else {
            ValidationResult::Bogus
        }
    }

    /// NOERROR without the queried RRset: needs an NSEC/NSEC3 no-data
    /// proof, or the zone must be unsigned.
    fn classify_nodata(&self, ctx: &ChainContext, qname: &Name, qtype: u16) -> ValidationResult {
        if !ctx.any_dnssec_records() {
            return ValidationResult::Insecure;
        }
        match denial::prove_nodata(ctx, qname, qtype) {
            Ok(proof) => match proof {
                denial::DenialProof::Secure => ValidationResult::Secure,
                denial::DenialProof::InsecureDelegation => ValidationResult::Insecure,
                denial::DenialProof::None => ValidationResult::Bogus,
            },
            Err(_) => ValidationResult::Bogus,
        }
    }

    /// NXDOMAIN: needs an NSEC/NSEC3 proof that the name does not exist.
    fn classify_nxdomain(&self, ctx: &ChainContext, qname: &Name) -> ValidationResult {
        if !ctx.any_dnssec_records() {
            return ValidationResult::Insecure;
        }
        match denial::prove_nxdomain(ctx, qname) {
            Ok(proof) => match proof {
                denial::DenialProof::Secure => ValidationResult::Secure,
                denial::DenialProof::InsecureDelegation => ValidationResult::Insecure,
                denial::DenialProof::None => ValidationResult::Bogus,
            },
            Err(_) => ValidationResult::Bogus,
        }
    }

    /// Verify every RRset at `name` that carries an RRSIG, and require the
    /// signer zone to be reachable from an anchor.
    fn verify_rrsets_at(&self, ctx: &ChainContext, name: &Name) -> bool {
        let rrsets = ctx.rrsets_at(name);
        if rrsets.is_empty() {
            return false;
        }
        for (rtype, records) in rrsets {
            // Skip pseudo-records that never carry signatures here.
            if rtype == qtype::OPT {
                continue;
            }
            if !ctx.rrset_is_signed(&records) {
                // Unsigned RRset inside a signed zone: only acceptable for
                // records the zone delegates (handled by denial proofs),
                // otherwise treat as broken.
                return false;
            }
            if !self.verify_signatures_at(ctx, name, rtype).0 {
                return false;
            }
        }
        true
    }

    /// Verify all RRSIGs covering the (name, rtype) RRset. Returns
    /// `(ok, reason)`.
    fn verify_signatures_at(
        &self,
        ctx: &ChainContext,
        name: &Name,
        rtype: u16,
    ) -> (bool, Option<String>) {
        let records = ctx.records_of(name, rtype);
        if records.is_empty() {
            return (false, Some("rrset absent".into()));
        }
        let sigs = ctx.rrsigs_covering(name, rtype);
        if sigs.is_empty() {
            return (
                false,
                Some(format!("no RRSIG for {} {}", rtype, name.as_string())),
            );
        }
        for sig in sigs {
            let signer = sig.signers_name.to_lower();
            if !ctx.zone_reachable(&signer, &mut vec![]) {
                continue;
            }
            if verify::verify_rrset_signature(&records, &sig, ctx, self.now).is_ok() {
                return (true, None);
            }
        }
        (
            false,
            Some(format!(
                "no valid signature for {} {}",
                rtype,
                name.as_string()
            )),
        )
    }
}

/// Target of a CNAME at `qname`, if the message carries one.
fn cname_target(ctx: &ChainContext, qname: &Name) -> Option<Name> {
    ctx.records_of(qname, qtype::CNAME)
        .iter()
        .find_map(|r| match &r.rdata {
            crate::wire::RData::Cname(c) => Some(c.0.clone()),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_result_helpers() {
        assert!(ValidationResult::Secure.is_secure());
        assert!(!ValidationResult::Secure.is_bogus());
        assert!(ValidationResult::Bogus.is_bogus());
        assert!(!ValidationResult::Insecure.is_secure());
    }

    #[test]
    fn now_unix_is_recent() {
        // Sanity: after 2020-01-01.
        assert!(now_unix() > 1_577_836_800);
    }

    #[test]
    fn validate_without_question_is_bogus() {
        let v = Validator::from_anchors(&[]).unwrap();
        let empty = Message {
            header: Default::default(),
            questions: vec![],
            answers: vec![],
            authority: vec![],
            additional: vec![],
        };
        assert_eq!(v.validate(&empty, &empty), ValidationResult::Bogus);
    }
}
