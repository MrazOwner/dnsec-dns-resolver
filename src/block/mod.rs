//! Domain blocking rules and matching.

pub mod matcher;

use std::collections::HashMap;

use matcher::Matcher;

// The canonical action enum lives with the config schema; re-export it so
// callers can `use dnsec::block::BlockAction`.
pub use crate::config::schema::BlockAction;
use crate::config::BlockRule;

/// A compiled block list: rules plus a fast matcher.
#[derive(Debug, Default)]
pub struct BlockList {
    matcher: Matcher,
    rules: Vec<BlockRule>,
    by_domain: HashMap<String, BlockRule>,
}

impl BlockList {
    /// Build a block list from configuration rules.
    pub fn from_rules(rules: Vec<BlockRule>) -> Self {
        let mut matcher = Matcher::new();
        let mut by_domain = HashMap::new();
        for rule in &rules {
            matcher.add_rule(&rule.domain, rule.action.clone());
            by_domain.insert(rule.domain.to_ascii_lowercase(), rule.clone());
        }
        BlockList {
            matcher,
            rules,
            by_domain,
        }
    }

    /// Match a domain name (case-insensitive, trailing dot optional).
    ///
    /// Exact matches are checked first, then suffix matches
    /// (`.example.com` / `example.com` match `foo.example.com`).
    pub fn match_domain(&self, name: &str) -> Option<&BlockAction> {
        self.matcher.match_domain(name)
    }

    /// Look up the full rule for an exact domain (normalized).
    pub fn rule_for(&self, name: &str) -> Option<&BlockRule> {
        let key = name
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches('.')
            .to_string();
        self.by_domain.get(&key)
    }

    /// All configured rules.
    pub fn rules(&self) -> &[BlockRule] {
        &self.rules
    }

    pub fn is_empty(&self) -> bool {
        self.matcher.is_empty()
    }

    pub fn len(&self) -> usize {
        self.matcher.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_list_matching() {
        let rules = vec![
            BlockRule {
                domain: "ads.example.com".into(),
                action: BlockAction::Nxdomain,
            },
            BlockRule {
                domain: ".tracker.example".into(),
                action: BlockAction::Refuse,
            },
            BlockRule {
                domain: "sink.example.com".into(),
                action: BlockAction::CustomIp("10.0.0.1".into()),
            },
        ];
        let bl = BlockList::from_rules(rules);
        assert_eq!(
            bl.match_domain("ads.example.com"),
            Some(&BlockAction::Nxdomain)
        );
        assert_eq!(
            bl.match_domain("x.tracker.example"),
            Some(&BlockAction::Refuse)
        );
        assert_eq!(
            bl.match_domain("SINK.EXAMPLE.COM."),
            Some(&BlockAction::CustomIp("10.0.0.1".into()))
        );
        assert!(bl.match_domain("www.example.com").is_none());
    }

    #[test]
    fn rule_lookup() {
        let rules = vec![BlockRule {
            domain: "Ads.Example.com".into(),
            action: BlockAction::Nxdomain,
        }];
        let bl = BlockList::from_rules(rules);
        assert!(bl.rule_for("ads.example.com").is_some());
        assert!(bl.rule_for("ads.example.com.").is_some());
    }
}
