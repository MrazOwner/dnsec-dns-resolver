//! Configuration loading and validation.
//!
//! The file format is auto-detected by extension: `.toml` parses as TOML,
//! `.json` as JSON; both deserialize into the same [`Config`] schema. Files
//! with any other (or no) extension are parsed as TOML, unless the content
//! starts with `{`, in which case JSON is tried.

pub mod schema;
pub mod validate;

use std::path::Path;

use thiserror::Error;

pub use schema::{
    BlockAction, BlockRule, CacheConfig, Config, DnssecAnchor, DnssecConfig, LogConfig,
    SecurityConfig, ServerConfig, UpstreamConfig,
};
pub use validate::{Endpoint, Protocol};

use tracing::{debug, info};

/// Errors that can occur while loading or validating configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML in '{path}': {source}")]
    Toml {
        path: String,
        #[source]
        source: toml::de::Error,
    },

    #[error("failed to parse JSON in '{path}': {source}")]
    Json {
        path: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("configuration error: {0}")]
    Validation(String),
}

impl Config {
    /// Load a configuration file and validate it.
    ///
    /// The format is detected by extension: `.json` → JSON, `.toml` → TOML.
    /// Missing sections fall back to defaults; unknown fields are rejected
    /// so typos surface immediately.
    pub fn load(path: &str) -> Result<Config, ConfigError> {
        let path = Path::new(path);
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("json") => Self::from_json_str(&text, path),
            Some("toml") => Self::from_toml_str(&text, path),
            _ => {
                if text.trim_start().starts_with('{') {
                    Self::from_json_str(&text, path)
                } else {
                    Self::from_toml_str(&text, path)
                }
            }
        }
    }

    /// Parse configuration from a TOML string (mostly for tests).
    pub fn from_toml_str(text: &str, source: &Path) -> Result<Config, ConfigError> {
        let config: Config = toml::from_str(text).map_err(|e| ConfigError::Toml {
            path: source.display().to_string(),
            source: e,
        })?;
        config.finish(source)
    }

    /// Parse configuration from a JSON string (mostly for tests).
    pub fn from_json_str(text: &str, source: &Path) -> Result<Config, ConfigError> {
        let config: Config = serde_json::from_str(text).map_err(|e| ConfigError::Json {
            path: source.display().to_string(),
            source: e,
        })?;
        config.finish(source)
    }

    /// Shared post-parse steps: environment overrides then validation.
    fn finish(self, source: &Path) -> Result<Config, ConfigError> {
        let mut config = self;
        config.apply_env_overrides();
        validate::validate_config(&config).map_err(ConfigError::Validation)?;
        debug!(path = %source.display(), "configuration loaded");
        Ok(config)
    }

    /// Environment overrides: `DNSEC_CONFIG` is handled by the CLI; here we
    /// support a few operational overrides such as `DNSEC_LOG_LEVEL`.
    fn apply_env_overrides(&mut self) {
        if let Ok(level) = std::env::var("DNSEC_LOG_LEVEL") {
            self.logging.level = level;
        }
    }

    /// Convenience: parse the full upstream endpoint list.
    pub fn upstream_endpoints(&self) -> Result<Vec<Endpoint>, ConfigError> {
        validate::validate_upstreams(&self.upstream).map_err(ConfigError::Validation)
    }
}

/// Initialize tracing from the log config level.
pub fn init_logging(level: &str) {
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
    info!("logging initialized at level '{level}'");
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL_TOML: &str = r#"
[[upstream]]
name = "cloudflare"
url = "udp://1.1.1.1:53"
weight = 2

[[upstream]]
name = "google"
url = "https://dns.google/dns-query"
"#;

    const MINIMAL_JSON: &str = r#"{
  "upstream": [
    {"name": "cloudflare", "url": "udp://1.1.1.1:53", "weight": 2},
    {"name": "google", "url": "https://dns.google/dns-query"}
  ]
}"#;

    #[test]
    fn loads_minimal_config() {
        let cfg = Config::from_toml_str(MINIMAL_TOML, Path::new("test.toml")).unwrap();
        assert_eq!(cfg.upstream.len(), 2);
        assert_eq!(cfg.server.edns_buffer_size, 1232);
        assert!(cfg.cache.enabled);
        assert!(!cfg.security.dnssec.enabled);
    }

    #[test]
    fn loads_minimal_json_config() {
        let cfg = Config::from_json_str(MINIMAL_JSON, Path::new("test.json")).unwrap();
        assert_eq!(cfg.upstream.len(), 2);
        assert_eq!(cfg.upstream[0].weight, 2);
        assert_eq!(cfg.upstream[1].url, "https://dns.google/dns-query");
        assert!(cfg.block.is_empty());
    }

    #[test]
    fn defaults_when_sections_missing() {
        let cfg = Config::default();
        assert_eq!(cfg.server.listen_udp, vec!["0.0.0.0:53".to_string()]);
        assert_eq!(cfg.cache.max_entries, 10_000);
        assert_eq!(cfg.cache.min_ttl, 30);
        assert_eq!(cfg.cache.max_ttl, 3600);
        assert_eq!(cfg.cache.negative_ttl, 60);
        assert!(!cfg.cache.serve_stale);
        assert_eq!(cfg.security.rate_limit_rps, 20);
        assert!(cfg.block.is_empty());
    }

    #[test]
    fn rejects_unknown_fields() {
        let toml = format!("{MINIMAL_TOML}\n[bogus]\nx = 1\n");
        assert!(Config::from_toml_str(&toml, Path::new("t.toml")).is_err());

        let json = r#"{"upstream": [], "bogus": 1}"#;
        assert!(Config::from_json_str(json, Path::new("t.json")).is_err());
    }

    #[test]
    fn rejects_bad_upstream_url() {
        let toml = r#"
[[upstream]]
name = "bad"
url = "not-a-url"
"#;
        assert!(Config::from_toml_str(toml, Path::new("t.toml")).is_err());
    }

    #[test]
    fn rejects_missing_upstreams() {
        let toml = "[server]\nlisten_udp = []\n";
        assert!(Config::from_toml_str(toml, Path::new("t.toml")).is_err());
    }

    #[test]
    fn endpoints_parse() {
        let cfg = Config::from_toml_str(MINIMAL_TOML, Path::new("t.toml")).unwrap();
        let eps = cfg.upstream_endpoints().unwrap();
        assert_eq!(eps[0].host, "1.1.1.1");
        assert_eq!(eps[1].protocol, Protocol::Https);
    }

    #[test]
    fn full_config_with_block_and_dnssec() {
        let toml = r#"
[server]
listen_udp = ["127.0.0.1:5353"]
listen_tcp = ["127.0.0.1:5353"]
uds = "/tmp/dnsec-test.sock"
edns_buffer_size = 1232

[cache]
enabled = true
max_entries = 5000
min_ttl = 10
max_ttl = 600
negative_ttl = 30
serve_stale = true

[[upstream]]
name = "primary"
url = "tls://1.1.1.1:853"

[security]
rate_limit_rps = 50
rate_limit_burst = 100
spoof_protection = true

[security.dnssec]
enabled = true

[[security.dnssec.anchors]]
domain = "."
flags = 257
protocol = 3
algorithm = 13
public_key = "base64keydata=="

[[block]]
domain = "ads.example.com"
action = "nxdomain"

[[block]]
domain = ".tracker.example"
action = "refuse"

[[block]]
domain = "sink.example.com"
action = "customip"
ip = "10.0.0.1"

[logging]
level = "debug"
"#;
        let cfg = Config::from_toml_str(toml, Path::new("t.toml")).unwrap();
        assert!(cfg.security.dnssec.enabled);
        assert_eq!(cfg.security.dnssec.anchors.len(), 1);
        assert_eq!(cfg.block.len(), 3);
        assert_eq!(cfg.cache.negative_ttl, 30);
        assert_eq!(cfg.server.uds.as_deref(), Some("/tmp/dnsec-test.sock"));
        assert!(cfg.security.spoof_protection);
        assert_eq!(cfg.logging.level, "debug");
        assert_eq!(
            cfg.block[2].action,
            BlockAction::CustomIp("10.0.0.1".into())
        );
    }

    #[test]
    fn block_action_forms() {
        let toml = r#"
[[upstream]]
name = "u"
url = "udp://1.1.1.1:53"

[[block]]
domain = "a.example"
action = "nodata"

[[block]]
domain = "b.example"
action = "customip"
ip = "10.0.0.2"

[[block]]
domain = "c.example"
action = { customip = "10.0.0.3" }
"#;
        let cfg = Config::from_toml_str(toml, Path::new("t.toml")).unwrap();
        assert_eq!(cfg.block[0].action, BlockAction::Nodata);
        assert_eq!(
            cfg.block[1].action,
            BlockAction::CustomIp("10.0.0.2".into())
        );
        assert_eq!(
            cfg.block[2].action,
            BlockAction::CustomIp("10.0.0.3".into())
        );
    }

    #[test]
    fn customip_without_ip_rejected() {
        let json = r#"{
  "upstream": [{"name": "u", "url": "udp://1.1.1.1:53"}],
  "block": [{"domain": "a.example", "action": "customip"}]
}"#;
        assert!(Config::from_json_str(json, Path::new("t.json")).is_err());
    }

    #[test]
    fn json_and_toml_agree() {
        let json = r#"{
  "server": {"listen_udp": ["127.0.0.1:5353"], "uds": "/tmp/x.sock"},
  "cache": {"enabled": true, "min_ttl": 10, "max_ttl": 600},
  "upstream": [{"name": "cf", "url": "https://cloudflare-dns.com/dns-query", "weight": 3}],
  "security": {
    "rate_limit_rps": 10,
    "rate_limit_burst": 20,
    "spoof_protection": true,
    "dnssec": {"enabled": true}
  },
  "block": [
    {"domain": "ads.example.com", "action": "nxdomain"},
    {"domain": "sink.example.com", "action": "customip", "ip": "0.0.0.0"}
  ],
  "logging": {"level": "warn"}
}"#;
        let j = Config::from_json_str(json, Path::new("t.json")).unwrap();
        let t = Config::from_toml_str(
            r#"
[server]
listen_udp = ["127.0.0.1:5353"]
uds = "/tmp/x.sock"

[cache]
enabled = true
min_ttl = 10
max_ttl = 600

[[upstream]]
name = "cf"
url = "https://cloudflare-dns.com/dns-query"
weight = 3

[security]
rate_limit_rps = 10
rate_limit_burst = 20
spoof_protection = true

[security.dnssec]
enabled = true

[[block]]
domain = "ads.example.com"
action = "nxdomain"

[[block]]
domain = "sink.example.com"
action = "customip"
ip = "0.0.0.0"

[logging]
level = "warn"
"#,
            Path::new("t.toml"),
        )
        .unwrap();
        assert_eq!(j.server.listen_udp, t.server.listen_udp);
        assert_eq!(j.cache.min_ttl, t.cache.min_ttl);
        assert_eq!(j.upstream[0].weight, t.upstream[0].weight);
        assert_eq!(j.security.spoof_protection, t.security.spoof_protection);
        assert_eq!(j.security.dnssec.enabled, t.security.dnssec.enabled);
        assert_eq!(j.block, t.block);
        assert_eq!(j.logging.level, t.logging.level);
    }

    #[test]
    fn example_files_parse() {
        let toml_path = concat!(env!("CARGO_MANIFEST_DIR"), "/dnsec.example.toml");
        let json_path = concat!(env!("CARGO_MANIFEST_DIR"), "/dnsec.example.json");
        let toml_cfg = Config::load(toml_path).expect("example TOML must parse");
        let json_cfg = Config::load(json_path).expect("example JSON must parse");
        assert_eq!(toml_cfg.upstream.len(), json_cfg.upstream.len());
        assert_eq!(toml_cfg.block.len(), json_cfg.block.len());
        assert_eq!(toml_cfg.block, json_cfg.block);
        assert_eq!(
            toml_cfg.security.dnssec.enabled,
            json_cfg.security.dnssec.enabled
        );
        assert_eq!(toml_cfg.logging.level, json_cfg.logging.level);
    }
}
