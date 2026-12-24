//! Configuration schema (serde; TOML and JSON both parse into this shape).
//!
//! Format is selected by file extension (`.toml` / `.json`). The document
//! groups into `[server]`, `[cache]`, `[[upstream]]`, `[security]`
//! (including `[security.dnssec]`), `[[block]]` and `[logging]`.

use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// Root configuration document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    /// Upstream resolver list (`[[upstream]]` in TOML, array in JSON).
    #[serde(default)]
    pub upstream: Vec<UpstreamConfig>,
    #[serde(default)]
    pub security: SecurityConfig,
    /// Optional blocking rules; an empty list disables blocking.
    #[serde(default)]
    pub block: Vec<BlockRule>,
    #[serde(default)]
    pub logging: LogConfig,
}

/// Listener and transport settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    /// UDP listen sockets, e.g. `["0.0.0.0:53", "[::]:53"]`.
    #[serde(default = "default_listen_udp")]
    pub listen_udp: Vec<String>,
    /// TCP listen sockets.
    #[serde(default = "default_listen_tcp")]
    pub listen_tcp: Vec<String>,
    /// Optional Unix domain socket path (CLI / NSS control plane).
    #[serde(default)]
    pub uds: Option<String>,
    /// Advertised EDNS buffer size.
    #[serde(default = "default_edns_buffer_size")]
    pub edns_buffer_size: u16,
    /// Idle timeout for TCP connections, in seconds.
    #[serde(default = "default_tcp_idle_timeout")]
    pub tcp_idle_timeout_secs: u64,
    /// Total deadline for one upstream walk (all upstreams, retries and
    /// TCP fallbacks combined), in seconds.
    #[serde(default = "default_manager_timeout")]
    pub manager_timeout_secs: u64,
}

fn default_listen_udp() -> Vec<String> {
    vec!["0.0.0.0:53".to_string()]
}

fn default_listen_tcp() -> Vec<String> {
    vec!["0.0.0.0:53".to_string()]
}

fn default_edns_buffer_size() -> u16 {
    1232
}

fn default_tcp_idle_timeout() -> u64 {
    30
}

fn default_manager_timeout() -> u64 {
    5
}

/// Response cache settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    #[serde(default = "default_cache_enabled")]
    pub enabled: bool,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    /// TTL floor for cached records, seconds.
    #[serde(default = "default_min_ttl")]
    pub min_ttl: u32,
    /// TTL ceiling for cached records, seconds.
    #[serde(default = "default_max_ttl")]
    pub max_ttl: u32,
    /// TTL for NXDOMAIN/NODATA responses, seconds.
    #[serde(default = "default_negative_ttl")]
    pub negative_ttl: u32,
    /// Serve expired entries while refreshing them in the background.
    #[serde(default)]
    pub serve_stale: bool,
}

fn default_cache_enabled() -> bool {
    true
}
fn default_max_entries() -> usize {
    10_000
}
fn default_min_ttl() -> u32 {
    30
}
fn default_max_ttl() -> u32 {
    3600
}
fn default_negative_ttl() -> u32 {
    60
}

/// One upstream resolver (`[[upstream]]` in TOML).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Human-readable name for logs and metrics.
    pub name: String,
    /// URL such as `udp://1.1.1.1:53`, `tcp://1.0.0.1:53`,
    /// `tls://1.1.1.1:853` or `https://cloudflare-dns.com/dns-query`.
    pub url: String,
    /// Relative weight for load balancing among upstreams.
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Optional certificate SHA-256 pin (hex or base64) for TLS/DoT/DoH
    /// upstreams. When set, the server certificate chain must match.
    #[serde(default)]
    pub pin: Option<String>,
}

fn default_weight() -> u32 {
    1
}

/// Security / abuse-mitigation settings, including the DNSSEC switch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SecurityConfig {
    /// Sustained queries-per-second limit per client.
    #[serde(default = "default_rate_limit_rps")]
    pub rate_limit_rps: u32,
    /// Burst capacity per client bucket.
    #[serde(default = "default_rate_limit_burst")]
    pub rate_limit_burst: u32,
    /// Enforce 0x20 encoding (random-case query name matching).
    #[serde(default)]
    pub spoof_protection: bool,
    /// DNSSEC validation settings.
    #[serde(default)]
    pub dnssec: DnssecConfig,
}

fn default_rate_limit_rps() -> u32 {
    20
}
fn default_rate_limit_burst() -> u32 {
    40
}

/// How a blocked domain is answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockAction {
    /// NXDOMAIN response.
    Nxdomain,
    /// NOERROR with no answer records.
    Nodata,
    /// REFUSED response.
    Refuse,
    /// NOERROR with a custom A/AAAA answer.
    #[serde(rename = "customip", alias = "custom_ip", alias = "custom-ip")]
    CustomIp(String),
}

/// One blocking rule (`[[block]]` in TOML, array element in JSON).
///
/// Deserialization accepts the flat string form
/// (`action = "customip"` plus an `ip` field) as well as the map form
/// (`action = { customip = "10.0.0.1" }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockRule {
    /// Domain or suffix (`.example.com` matches subdomains too).
    pub domain: String,
    /// Response action for matches.
    pub action: BlockAction,
}

/// Intermediate action representation: plain string or `{ customip = ip }`.
enum ActionRepr {
    Unit(BlockAction),
    CustomIp(Option<String>),
}

impl<'de> Deserialize<'de> for ActionRepr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ActionReprVisitor)
    }
}

struct ActionReprVisitor;

impl<'de> Visitor<'de> for ActionReprVisitor {
    type Value = ActionRepr;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(
            "block action: \"nxdomain\", \"nodata\", \"refuse\", \"customip\" \
             or { customip = \"<ip>\" }",
        )
    }

    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<ActionRepr, E> {
        match s.trim().to_ascii_lowercase().as_str() {
            "nxdomain" => Ok(ActionRepr::Unit(BlockAction::Nxdomain)),
            "nodata" => Ok(ActionRepr::Unit(BlockAction::Nodata)),
            "refuse" => Ok(ActionRepr::Unit(BlockAction::Refuse)),
            "customip" | "custom_ip" | "custom-ip" => Ok(ActionRepr::CustomIp(None)),
            other => Err(E::invalid_value(serde::de::Unexpected::Str(other), &self)),
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ActionRepr, A::Error> {
        let Some(key): Option<String> = map.next_key()? else {
            return Err(serde::de::Error::custom("block action map is empty"));
        };
        if !matches!(key.as_str(), "customip" | "custom_ip" | "custom-ip") {
            return Err(serde::de::Error::unknown_field(&key, &["customip"]));
        }
        let ip: String = map.next_value()?;
        let extra: Option<String> = map.next_key()?;
        if let Some(extra) = extra {
            return Err(serde::de::Error::unknown_field(&extra, &["customip"]));
        }
        Ok(ActionRepr::CustomIp(Some(ip)))
    }
}

impl<'de> Deserialize<'de> for BlockRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RuleRepr {
            domain: String,
            action: ActionRepr,
            #[serde(default)]
            ip: Option<String>,
        }

        let repr = RuleRepr::deserialize(deserializer)?;
        let action = match repr.action {
            ActionRepr::Unit(action) => action,
            ActionRepr::CustomIp(maybe_ip) => {
                let ip = maybe_ip
                    .or_else(|| repr.ip.filter(|s| !s.trim().is_empty()))
                    .ok_or_else(|| {
                        serde::de::Error::custom(
                            "block action \"customip\" requires an ip \
                             (rule `ip` field or { customip = \"<ip>\" })",
                        )
                    })?;
                BlockAction::CustomIp(ip)
            }
        };
        Ok(BlockRule {
            domain: repr.domain,
            action,
        })
    }
}

/// DNSSEC validation settings (`[security.dnssec]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DnssecConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Optional custom trust anchors replacing the system root.
    #[serde(default)]
    pub anchors: Vec<DnssecAnchor>,
}

/// A DNSSEC trust anchor (`[[security.dnssec.anchors]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnssecAnchor {
    /// Zone name, e.g. `.` for the DNS root.
    pub domain: String,
    /// DNSKEY flags.
    #[serde(default = "default_anchor_flags")]
    pub flags: u16,
    /// Public-key protocol (must be 3).
    #[serde(default = "default_anchor_protocol")]
    pub protocol: u8,
    /// DNSSEC algorithm number.
    pub algorithm: u8,
    /// Base64-encoded DNSKEY public key.
    pub public_key: String,
}

fn default_anchor_flags() -> u16 {
    257
}
fn default_anchor_protocol() -> u8 {
    3
}

/// Logging configuration (`[logging]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    /// Tracing filter level: `trace`, `debug`, `info`, `warn`, `error`.
    #[serde(default = "default_log_level")]
    pub level: String,
}

fn default_log_level() -> String {
    "info".to_string()
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            listen_udp: default_listen_udp(),
            listen_tcp: default_listen_tcp(),
            uds: None,
            edns_buffer_size: default_edns_buffer_size(),
            tcp_idle_timeout_secs: default_tcp_idle_timeout(),
            manager_timeout_secs: default_manager_timeout(),
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        CacheConfig {
            enabled: default_cache_enabled(),
            max_entries: default_max_entries(),
            min_ttl: default_min_ttl(),
            max_ttl: default_max_ttl(),
            negative_ttl: default_negative_ttl(),
            serve_stale: false,
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        SecurityConfig {
            rate_limit_rps: default_rate_limit_rps(),
            rate_limit_burst: default_rate_limit_burst(),
            spoof_protection: false,
            dnssec: DnssecConfig::default(),
        }
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        LogConfig {
            level: default_log_level(),
        }
    }
}
