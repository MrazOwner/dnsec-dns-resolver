//! Domain matching: exact and suffix rules.

use std::collections::HashMap;

use super::BlockAction;

/// Normalized rule: lowercased name without a trailing dot.
fn normalize(domain: &str) -> String {
    let d = domain.trim().to_ascii_lowercase();
    d.trim_end_matches('.').to_string()
}

/// Matcher holding exact-match and suffix-match rule tables.
#[derive(Debug, Default)]
pub struct Matcher {
    /// Exact names -> action.
    exact: HashMap<String, BlockAction>,
    /// Suffix names (no leading dot) -> action. Longest suffix wins.
    suffix: HashMap<String, BlockAction>,
}

impl Matcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a rule. Leading-dot rules (`.example.com`) and bare rules
    /// (`example.com`) are both treated as suffix rules; bare rules match
    /// the domain itself and any subdomain.
    pub fn add_rule(&mut self, domain: &str, action: BlockAction) {
        let mut d = normalize(domain);
        if d.is_empty() {
            return;
        }
        if let Some(stripped) = d.strip_prefix('.') {
            d = stripped.to_string();
        }
        if d.is_empty() {
            return;
        }
        self.suffix.insert(d, action);
    }

    /// Register an exact-match rule (matches only this exact name).
    pub fn add_exact(&mut self, domain: &str, action: BlockAction) {
        let d = normalize(domain);
        if d.is_empty() {
            return;
        }
        self.exact.insert(d, action);
    }

    /// Match a (possibly mixed-case, dot-terminated) domain name.
    ///
    /// Exact rules take precedence; otherwise the longest matching suffix
    /// rule wins. Returns the action for the matched rule.
    pub fn match_domain(&self, name: &str) -> Option<&BlockAction> {
        let n = normalize(name);
        if n.is_empty() {
            return None;
        }
        if let Some(action) = self.exact.get(&n) {
            return Some(action);
        }
        // Try each suffix of the name, longest first.
        let labels: Vec<&str> = n.split('.').collect();
        for start in 0..labels.len() {
            let suffix = labels[start..].join(".");
            if let Some(action) = self.suffix.get(&suffix) {
                return Some(action);
            }
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.suffix.is_empty()
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match() {
        let mut m = Matcher::new();
        m.add_exact("ads.example.com", BlockAction::Nxdomain);
        assert!(m.match_domain("ads.example.com").is_some());
        assert!(m.match_domain("ADS.Example.COM.").is_some());
        assert!(m.match_domain("other.example.com").is_none());
        assert!(m.match_domain("example.com").is_none());
    }

    #[test]
    fn suffix_match() {
        let mut m = Matcher::new();
        m.add_rule(".example.com", BlockAction::Refuse);
        assert!(m.match_domain("foo.example.com").is_some());
        assert!(m.match_domain("example.com").is_some());
        assert!(m.match_domain("deep.sub.example.com").is_some());
        assert!(m.match_domain("notexample.com").is_none());
        assert!(m.match_domain("example.org").is_none());
    }

    #[test]
    fn longest_suffix_wins() {
        let mut m = Matcher::new();
        m.add_rule("example.com", BlockAction::Nodata);
        m.add_rule("sub.example.com", BlockAction::Refuse);
        match m.match_domain("a.sub.example.com") {
            Some(BlockAction::Refuse) => {}
            other => panic!("expected Refuse, got {:?}", other),
        }
        match m.match_domain("a.example.com") {
            Some(BlockAction::Nodata) => {}
            other => panic!("expected Nodata, got {:?}", other),
        }
    }
}
