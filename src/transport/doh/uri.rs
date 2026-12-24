//! DoH URL parsing (RFC 8484 §4.1): host, port and request path.
//!
//! Supports the `/.well-known/dns-query` convention (used when a URL omits
//! a path) as well as explicit paths such as `/dns-query`.

use thiserror::Error;

/// Path used when a DoH URL omits one.
pub const WELL_KNOWN_PATH: &str = "/.well-known/dns-query";

/// Default HTTPS port for DoH.
pub const DEFAULT_PORT: u16 = 443;

/// Errors that can occur while parsing a DoH URL.
#[derive(Debug, Error)]
pub enum UriError {
    #[error("DoH URL must start with https://: {0}")]
    NotHttps(String),

    #[error("DoH URL has an empty host: {0}")]
    MissingHost(String),

    #[error("invalid port in DoH URL '{0}'")]
    BadPort(String),

    #[error("invalid host in DoH URL '{0}'")]
    BadHost(String),
}

/// A parsed DoH endpoint: host, port, request path and optional query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohUri {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: Option<String>,
}

impl DohUri {
    /// Parse `https://host[:port]/path[?query]`.
    pub fn parse(url: &str) -> Result<Self, UriError> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| UriError::NotHttps(url.to_string()))?;

        let (authority, path_query) = match rest.find('/') {
            Some(i) => (&rest[..i], Some(&rest[i..])),
            None => (rest, None),
        };
        if authority.is_empty() {
            return Err(UriError::MissingHost(url.to_string()));
        }

        let (host, port) = split_authority(authority, url)?;
        validate_host(&host)?;

        let (path, query) = match path_query {
            None => (String::new(), None),
            Some(pq) => match pq.find('?') {
                Some(i) => (pq[..i].to_string(), Some(pq[i + 1..].to_string())),
                None => (pq.to_string(), None),
            },
        };

        Ok(DohUri {
            host,
            port,
            path: normalize_path(&path),
            query,
        })
    }

    /// Build from parts; an empty or `/` path becomes [`WELL_KNOWN_PATH`].
    pub fn from_parts(host: String, port: u16, path: String) -> Self {
        DohUri {
            host: host.to_ascii_lowercase(),
            port,
            path: normalize_path(&path),
            query: None,
        }
    }

    /// `host` or `host:port` (port omitted for the default 443).
    ///
    /// Used for the HTTP `Host` header and the HTTP/2 `:authority`
    /// pseudo-header.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == DEFAULT_PORT {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Request target (path plus query) with `extra` appended as an
    /// additional query parameter (`?k=v` when no query exists yet,
    /// otherwise `&k=v`).
    pub fn request_target(&self, extra: Option<&str>) -> String {
        let mut target = self.path.clone();
        match (self.query.as_deref(), extra) {
            (Some(q), Some(e)) => {
                target.push('?');
                target.push_str(q);
                target.push('&');
                target.push_str(e);
            }
            (None, Some(e)) => {
                target.push('?');
                target.push_str(e);
            }
            (Some(q), None) => {
                target.push('?');
                target.push_str(q);
            }
            (None, None) => {}
        }
        target
    }

    /// Full `https://` URL form, used to derive HTTP/2 pseudo-headers.
    pub fn url_string(&self) -> String {
        format!("https://{}{}", self.authority(), self.request_target(None))
    }
}

/// Empty or bare `/` paths fall back to the well-known DoH path.
fn normalize_path(path: &str) -> String {
    if path.is_empty() || path == "/" {
        WELL_KNOWN_PATH.to_string()
    } else {
        path.to_string()
    }
}

fn split_authority(authority: &str, url: &str) -> Result<(String, u16), UriError> {
    // IPv6 literal in brackets: [2001:db8::1]:8443
    if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| UriError::BadHost(url.to_string()))?;
        let host = &authority[1..close];
        if host.is_empty() {
            return Err(UriError::MissingHost(url.to_string()));
        }
        let rest = &authority[close + 1..];
        let port = match rest.strip_prefix(':') {
            Some(p) => parse_port(p, url)?,
            None if rest.is_empty() => DEFAULT_PORT,
            None => return Err(UriError::BadHost(url.to_string())),
        };
        return Ok((host.to_ascii_lowercase(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => Ok((h.to_ascii_lowercase(), parse_port(p, url)?)),
        _ => Ok((authority.to_ascii_lowercase(), DEFAULT_PORT)),
    }
}

fn parse_port(s: &str, url: &str) -> Result<u16, UriError> {
    if s.is_empty() {
        return Err(UriError::BadPort(url.to_string()));
    }
    s.parse::<u16>()
        .map_err(|_| UriError::BadPort(url.to_string()))
}

fn validate_host(host: &str) -> Result<(), UriError> {
    if host.is_empty() {
        return Err(UriError::MissingHost(host.to_string()));
    }
    if host.contains(' ') || host.contains('\t') || host.contains('\n') {
        return Err(UriError::BadHost(host.to_string()));
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() || host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok(());
    }
    crate::wire::Name::from_string(host).map_err(|_| UriError::BadHost(host.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_url() {
        let u = DohUri::parse("https://dns.google/dns-query").unwrap();
        assert_eq!(u.host, "dns.google");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/dns-query");
        assert_eq!(u.authority(), "dns.google");
    }

    #[test]
    fn parses_custom_port() {
        let u = DohUri::parse("https://dns.example:8443/dns-query").unwrap();
        assert_eq!(u.port, 8443);
        assert_eq!(u.authority(), "dns.example:8443");
    }

    #[test]
    fn empty_path_becomes_well_known() {
        let u = DohUri::parse("https://dns.example").unwrap();
        assert_eq!(u.path, WELL_KNOWN_PATH);
        let u2 = DohUri::parse("https://dns.example/").unwrap();
        assert_eq!(u2.path, WELL_KNOWN_PATH);
        let u3 = DohUri::from_parts("dns.example".into(), 443, String::new());
        assert_eq!(u3.path, WELL_KNOWN_PATH);
    }

    #[test]
    fn well_known_path_is_supported() {
        let u = DohUri::parse("https://dns.example/.well-known/dns-query").unwrap();
        assert_eq!(u.path, "/.well-known/dns-query");
    }

    #[test]
    fn ipv6_authority() {
        let u = DohUri::parse("https://[2001:db8::1]:8443/dns-query").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, 8443);
        assert_eq!(u.authority(), "[2001:db8::1]:8443");
    }

    #[test]
    fn query_is_preserved_and_appended() {
        let u = DohUri::parse("https://dns.example/dns-query?foo=bar").unwrap();
        assert_eq!(u.query.as_deref(), Some("foo=bar"));
        assert_eq!(
            u.request_target(Some("dns=abc")),
            "/dns-query?foo=bar&dns=abc"
        );
        assert_eq!(u.request_target(None), "/dns-query?foo=bar");
        let u2 = DohUri::parse("https://dns.example/dns-query").unwrap();
        assert_eq!(u2.request_target(Some("dns=xyz")), "/dns-query?dns=xyz");
    }

    #[test]
    fn url_string_for_h2() {
        let u = DohUri::parse("https://dns.example:8443/dns-query").unwrap();
        assert_eq!(u.url_string(), "https://dns.example:8443/dns-query");
    }

    #[test]
    fn rejects_non_https() {
        assert!(matches!(
            DohUri::parse("http://dns.example/dns-query"),
            Err(UriError::NotHttps(_))
        ));
    }

    #[test]
    fn rejects_bad_hosts_and_ports() {
        assert!(matches!(
            DohUri::parse("https:///dns-query"),
            Err(UriError::MissingHost(_))
        ));
        assert!(DohUri::parse("https://dns.example:99999/dns-query").is_err());
        assert!(DohUri::parse("https://dns.example:notaport/").is_err());
        assert!(DohUri::parse("https://exa mple/").is_err());
    }
}
