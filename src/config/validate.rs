//! Configuration validation: URL well-formedness, host/port extraction,
//! domain sanity and numeric range checks.

use super::schema::{BlockAction, BlockRule, Config, DnssecAnchor, UpstreamConfig};
use crate::wire::name::Name;

/// Transport protocols supported for upstream URLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
}

impl Protocol {
    pub fn parse(s: &str) -> Option<Protocol> {
        match s.to_ascii_lowercase().as_str() {
            "udp" => Some(Protocol::Udp),
            "tcp" => Some(Protocol::Tcp),
            "tls" | "dot" => Some(Protocol::Tls),
            "https" => Some(Protocol::Https),
            "quic" | "h3" => Some(Protocol::Quic),
            _ => None,
        }
    }

    /// Default port for the protocol when the URL omits one.
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Udp | Protocol::Tcp => 53,
            Protocol::Tls => 853,
            Protocol::Https => 443,
            Protocol::Quic => 853,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Udp => "udp",
            Protocol::Tcp => "tcp",
            Protocol::Tls => "tls",
            Protocol::Https => "https",
            Protocol::Quic => "quic",
        }
    }
}

/// A parsed upstream endpoint: protocol, host, port, optional path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    /// Path component (used by DoH, e.g. `/dns-query`).
    pub path: String,
}

impl Endpoint {
    /// Parse an upstream URL like `udp://1.1.1.1:53`,
    /// `tls://[2606:4700:4700::1111]:853` or
    /// `https://cloudflare-dns.com/dns-query`.
    pub fn parse(url: &str) -> Result<Endpoint, String> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| format!("upstream URL missing scheme://: {url}"))?;
        let protocol = Protocol::parse(scheme)
            .ok_or_else(|| format!("unsupported upstream protocol '{scheme}' in {url}"))?;

        if rest.is_empty() {
            return Err(format!("upstream URL has empty authority: {url}"));
        }

        // Split off the path (DoH-style URLs).
        let (authority, path): (&str, &str) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };

        if authority.is_empty() {
            return Err(format!("upstream URL has empty host: {url}"));
        }

        // Host may be an IPv6 literal in brackets.
        let (host, port) = if authority.starts_with('[') {
            let close = authority
                .find(']')
                .ok_or_else(|| format!("unterminated IPv6 bracket in {url}"))?;
            let host = &authority[1..close];
            if host.is_empty() {
                return Err(format!("empty IPv6 host in {url}"));
            }
            let port_part = &authority[close + 1..];
            let port = if let Some(p) = port_part.strip_prefix(':') {
                parse_port(p, url)?
            } else if port_part.is_empty() {
                protocol.default_port()
            } else {
                return Err(format!("garbage after IPv6 bracket in {url}"));
            };
            (host.to_ascii_lowercase(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) if !h.is_empty() => (h.to_ascii_lowercase(), parse_port(p, url)?),
                _ => (authority.to_ascii_lowercase(), protocol.default_port()),
            }
        };

        validate_host(&host, url)?;

        Ok(Endpoint {
            protocol,
            host,
            port,
            path: path.to_string(),
        })
    }

    /// `host:port` string form.
    pub fn host_port(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn parse_port(s: &str, url: &str) -> Result<u16, String> {
    if s.is_empty() {
        return Err(format!("empty port in {url}"));
    }
    s.parse::<u16>()
        .map_err(|_| format!("invalid port '{s}' in {url}"))
}

/// Validate a host: IPv4, bracketless IPv6, or a DNS name.
fn validate_host(host: &str, url: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err(format!("empty host in {url}"));
    }
    if host.contains(' ') || host.contains('\t') || host.contains('\n') {
        return Err(format!("host contains whitespace in {url}"));
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok(());
    }
    // DNS name check via the wire Name parser (bounds + label rules).
    Name::from_string(host).map_err(|e| format!("invalid host '{host}' in {url}: {e}"))?;
    Ok(())
}

/// Validate a listen address like `0.0.0.0:53` or `[::1].53` / `[::1]:53`.
pub fn validate_listen_addr(addr: &str) -> Result<(), String> {
    let (host, port) = if let Some(rest) = addr.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| format!("unterminated IPv6 bracket in '{addr}'"))?;
        let host = &rest[..close];
        let port_part = &rest[close + 1..];
        let port = port_part
            .strip_prefix(':')
            .ok_or_else(|| format!("missing port in '{addr}'"))?;
        (host, port)
    } else {
        match addr.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => return Err(format!("missing port in '{addr}'")),
        }
    };
    if host.parse::<std::net::Ipv6Addr>().is_err() && host.parse::<std::net::Ipv4Addr>().is_err() {
        // Hostname listen addresses are allowed but must be sane.
        if host.is_empty()
            || host.len() > 253
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return Err(format!("invalid listen host in '{addr}'"));
        }
    }
    port.parse::<u16>()
        .map_err(|_| format!("invalid port in '{addr}'"))?;
    Ok(())
}

/// Validate a block rule's domain.
fn validate_block_rule(rule: &BlockRule) -> Result<(), String> {
    let d = rule.domain.trim();
    if d.is_empty() {
        return Err("block rule has empty domain".to_string());
    }
    let normalized = d.trim_start_matches('.');
    if normalized.is_empty() {
        return Err(format!(
            "block rule domain '.' is not allowed: {}",
            rule.domain
        ));
    }
    Name::from_string(normalized)
        .map_err(|e| format!("invalid block domain '{}': {e}", rule.domain))?;
    if let BlockAction::CustomIp(ip) = &rule.action {
        ip.parse::<std::net::Ipv4Addr>()
            .map_err(|_| format!("CustomIp '{}' is not a valid IPv4 address", ip))?;
    }
    Ok(())
}

/// Validate a DNSSEC trust anchor.
fn validate_anchor(anchor: &DnssecAnchor) -> Result<(), String> {
    if anchor.protocol != 3 {
        return Err(format!(
            "DNSSEC anchor for {} has protocol {}, must be 3",
            anchor.domain, anchor.protocol
        ));
    }
    if anchor.public_key.trim().is_empty() {
        return Err(format!(
            "DNSSEC anchor for {} has empty public key",
            anchor.domain
        ));
    }
    // Base64 sanity: only base64 alphabet characters.
    if !anchor
        .public_key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
    {
        return Err(format!(
            "DNSSEC anchor for {} has non-base64 public key",
            anchor.domain
        ));
    }
    Name::from_string(&anchor.domain)
        .map_err(|e| format!("invalid anchor domain '{}': {e}", anchor.domain))?;
    Ok(())
}

/// Validate an entire configuration, returning the first error found.
pub fn validate_config(config: &Config) -> Result<(), String> {
    if config.server.listen_udp.is_empty()
        && config.server.listen_tcp.is_empty()
        && config.server.uds.is_none()
    {
        return Err(
            "no listeners configured (need at least one of listen_udp, listen_tcp, uds)"
                .to_string(),
        );
    }
    for addr in &config.server.listen_udp {
        validate_listen_addr(addr)?;
    }
    for addr in &config.server.listen_tcp {
        validate_listen_addr(addr)?;
    }
    if let Some(uds) = &config.server.uds {
        if uds.trim().is_empty() {
            return Err("uds path is empty".to_string());
        }
    }
    if !(512..=4096).contains(&config.server.edns_buffer_size) {
        return Err(format!(
            "edns_buffer_size {} out of range (512..=4096)",
            config.server.edns_buffer_size
        ));
    }
    if config.server.tcp_idle_timeout_secs == 0 {
        return Err("tcp_idle_timeout_secs must be > 0".to_string());
    }

    if config.cache.enabled {
        if config.cache.max_entries == 0 {
            return Err("cache.max_entries must be > 0 when caching is enabled".to_string());
        }
        if config.cache.min_ttl > config.cache.max_ttl {
            return Err(format!(
                "cache.min_ttl ({}) > cache.max_ttl ({})",
                config.cache.min_ttl, config.cache.max_ttl
            ));
        }
    }

    if config.upstream.is_empty() {
        return Err("no upstreams configured".to_string());
    }
    let mut seen_names = std::collections::HashSet::new();
    for up in &config.upstream {
        if up.name.trim().is_empty() {
            return Err("upstream has empty name".to_string());
        }
        if !seen_names.insert(up.name.clone()) {
            return Err(format!("duplicate upstream name '{}'", up.name));
        }
        Endpoint::parse(&up.url)?;
    }

    if config.security.rate_limit_rps > 0 && config.security.rate_limit_burst == 0 {
        return Err("security.rate_limit_burst must be > 0 when rate_limit_rps > 0".to_string());
    }

    for rule in &config.block {
        validate_block_rule(rule)?;
    }

    for anchor in &config.security.dnssec.anchors {
        validate_anchor(anchor)?;
    }

    match config.logging.level.to_ascii_lowercase().as_str() {
        "trace" | "debug" | "info" | "warn" | "error" => {}
        other => return Err(format!("invalid log level '{other}'")),
    }

    Ok(())
}

/// Validate and normalize an upstream list, returning parsed endpoints.
pub fn validate_upstreams(upstreams: &[UpstreamConfig]) -> Result<Vec<Endpoint>, String> {
    upstreams.iter().map(|u| Endpoint::parse(&u.url)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_udp_url() {
        let e = Endpoint::parse("udp://1.1.1.1:53").unwrap();
        assert_eq!(e.protocol, Protocol::Udp);
        assert_eq!(e.host, "1.1.1.1");
        assert_eq!(e.port, 53);
    }

    #[test]
    fn parses_tls_url_default_port() {
        let e = Endpoint::parse("tls://1.1.1.1").unwrap();
        assert_eq!(e.port, 853);
    }

    #[test]
    fn parses_ipv6_url() {
        let e = Endpoint::parse("tcp://[2001:4860:4860::8888]:53").unwrap();
        assert_eq!(e.host, "2001:4860:4860::8888");
        assert_eq!(e.port, 53);
    }

    #[test]
    fn parses_doh_url() {
        let e = Endpoint::parse("https://cloudflare-dns.com/dns-query").unwrap();
        assert_eq!(e.protocol, Protocol::Https);
        assert_eq!(e.host, "cloudflare-dns.com");
        assert_eq!(e.port, 443);
        assert_eq!(e.path, "/dns-query");
    }

    #[test]
    fn parses_quic_url() {
        let e = Endpoint::parse("quic://9.9.9.9:853").unwrap();
        assert_eq!(e.protocol, Protocol::Quic);
        assert_eq!(e.host, "9.9.9.9");
        assert_eq!(e.port, 853);

        let implicit = Endpoint::parse("quic://9.9.9.9").unwrap();
        assert_eq!(implicit.port, 853);

        let h3 = Endpoint::parse("h3://dns.quad9.net").unwrap();
        assert_eq!(h3.protocol, Protocol::Quic);
        assert_eq!(h3.host, "dns.quad9.net");
        assert_eq!(h3.port, 853);
    }

    #[test]
    fn rejects_bad_urls() {
        assert!(Endpoint::parse("1.1.1.1:53").is_err());
        assert!(Endpoint::parse("udp://").is_err());
        assert!(Endpoint::parse("ftp://example.com").is_err());
        assert!(Endpoint::parse("udp://host:99999").is_err());
        assert!(Endpoint::parse("udp://[::1").is_err());
    }

    #[test]
    fn listen_addr_validation() {
        assert!(validate_listen_addr("0.0.0.0:53").is_ok());
        assert!(validate_listen_addr("[::]:53").is_ok());
        assert!(validate_listen_addr("127.0.0.1").is_err());
        assert!(validate_listen_addr("0.0.0.0:0").is_ok()); // port 0 parses
        assert!(validate_listen_addr("0.0.0.0:70000").is_err());
    }

    #[test]
    fn block_rule_validation() {
        let ok = BlockRule {
            domain: ".example.com".into(),
            action: BlockAction::Nxdomain,
        };
        assert!(validate_block_rule(&ok).is_ok());
        let bad_ip = BlockRule {
            domain: "x.example".into(),
            action: BlockAction::CustomIp("999".into()),
        };
        assert!(validate_block_rule(&bad_ip).is_err());
    }
}
