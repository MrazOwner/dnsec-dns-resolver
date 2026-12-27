# dnsec

dnsec is a fast, configurable, Linux-only DNS resolver written in Rust. It
replaces systemd-resolved, dnsmasq or unbound as the system resolver: it listens
on UDP/TCP port 53 and a Unix domain socket, forwards queries to weighted
multi-protocol upstreams (plain UDP, TCP, DoT, DoH, DoQ), answers from a 32-shard LRU
cache, optionally validates DNSSEC, applies blocklist rules, and ships an NSS
module so `getaddrinfo()` goes through dnsec.

## Why dnsec

What dnsec does differently from the popular resolvers:

- **Single static Rust binary** — no plugin chains, no web UI, no runtime
  dependencies beyond glibc.
- **Weighted upstream failover** across `udp`/`tcp`/`tls`/`https`/`quic` endpoints
  with a circuit breaker and health decay, bounded by a per-query deadline
  (`manager_timeout_secs`).
- **TC=1 triggers TCP retry even for DoH/DoT upstreams** — a truncated
  encrypted answer is re-fetched over plain TCP to the upstream host:port.
- **Transport-plane-aware cache** — UDP, TCP and UDS entries never
  cross-serve; oversized datagrams are truncated to the client's advertised
  EDNS buffer size or dropped, and truncated forms are never cached.
- **JSON or TOML config with hot reload** (SIGHUP), validated at startup.
- **Built-in NSS module** (`libnss_dnsec.so.2`) so `getaddrinfo()` resolves
  through dnsec, with a system fallback (`DNSEC_NSS_FALLBACK=system`) via
  `dlsym(RTLD_NEXT, ...)` and a recursion guard.
- **Block rules** — `nxdomain`, `nodata`, `refuse` or `customip` per domain
  suffix, checked before the cache.
- **Metrics via `dnsec stats`** — query, cache, upstream, parse and DNSSEC
  counters, JSON or table output.

How it compares:

| Project | Difference from dnsec |
|---|---|
| systemd-resolved | Stub listener only; no blocklist, no weighted multi-upstream failover |
| dnscrypt-proxy | Client-side proxy focused on DNSCrypt/QUIC; dnsec speaks DoQ (QUIC) upstreams but has no DNSCrypt |
| Unbound / BIND | Far heavier stacks; different config model; dnsec is a single binary |
| dnsmasq | No DoH/DoT upstream support |
| AdGuard Home | Web UI, Go-based, network-wide filtering focus |
| SmartDNS | Optimized around per-IP response speed rather than resolver features |
| CoreDNS | Plugin framework aimed at Kubernetes service discovery |

Linux-only: dnsec requires `setcap` for port 53, `nsswitch.conf`
integration, init-unit hardening (systemd/OpenRC/runit/SysV) and `/run/dnsec` for the Unix socket.
There are no Windows or macOS builds.

## Benchmarks

The tables mix sources: Table 1 is published third-party data (Dell PowerEdge
R6515, AMD EPYC 7702P, DNS shotgun, 120 s runs, CZ.NIC Knot Resolver benchmark);
Table 2 is dnsec microbenchmarks on a dev machine. Treat both as
order-of-magnitude references — hardware, fixtures and conditions differ.

### Published third-party numbers

Source: Knot Resolver benchmark (https://www.knot-resolver.cz/benchmark/),
ISC Perflab blog.

| Resolver                      | UDP max clients | DoT  | DoH                 | Source                        |
|-------------------------------|-----------------|------|---------------------|-------------------------------|
| Unbound 1.24.2                | >300K           | 110K | 90K (GET/POST)      | knot-resolver.cz/benchmark    |
| BIND 9.20.18                  | 225K            | 100K | 80K                 | knot-resolver.cz/benchmark    |
| BIND 9.21.17 (dev)            | 125K            | 70K  | 60K/50K GET/POST    | knot-resolver.cz/benchmark    |
| ISC Perflab BIND 9 (auth)     | ~1M QPS @30 cores, >1.5M @50 cores (9.21) | — | — | isc.org/blogs/2026-09-03-new-perflab |

dnscrypt-proxy, systemd-resolved, CoreDNS, dnsmasq, AdGuard Home, SmartDNS and
mosdns publish **no throughput figures** (the dnscrypt-proxy README has no
benchmark section; SmartDNS shows only a ping-latency UX example, ~6 ms vs ~24 ms
for baidu.com, not queries-per-second). No numbers are invented for them.

### dnsec microbenchmarks

Criterion 0.5, `benches/wire.rs` + `benches/cache.rs`, run on the dev machine.
Wire fixture: a 611 B Roblox-style response — 2-hop CNAME chain, 12 A / 6 AAAA,
HTTPS record with pointer alias, TXT, OPT + CLIENT_SUBNET. Cache payload: 762 B
serialized response. `handle_query` uses a stub UDP upstream, cold path, 64
cycling names.

| Benchmark                          | Result    |
|------------------------------------|-----------|
| wire parse                         | 2.25 µs   |
| serialize `to_bytes`               | 749 ns    |
| serialize compressed               | 4.01 µs   |
| truncate UDP → 1232                | 10.4 µs   |
| truncate UDP → 512                 | 41.3 µs   |
| cache get hit                      | 79.6 ns   |
| cache get miss                     | 38.2 ns   |
| cache insert                       | 118.4 ns  |
| handle_query (cold, stub upstream) | 31.0 µs   |

Reproduce with `cargo bench` (~80 s).

## Installation

1. **Prerequisites**: Rust toolchain (`cargo`), a supported init system
   (systemd, OpenRC, runit or SysV), root for install.
2. **Clone**:

   ```sh
   git clone https://github.com/MrazOwner/dnsec-dns-resolver.git && cd dnsec
   ```

3. **Build**: `cargo build --release` (binary at `target/release/dnsec`).
   The NSS library is built by `install.sh` from the `nss/` crate.
4. **Install**: `sudo ./install.sh`

   | Flag          | Effect                                                        |
   |---------------|---------------------------------------------------------------|
   | `--config`    | Source config (default `./dnsec.json`)                        |
   | `--init`      | Init system to manage: `systemd`, `openrc`, `runit`, `sysv` or `none` (auto-detected by default) |
   | `--prefix`    | Install prefix (default `/usr/local`)                         |
   | `--uninstall` | Remove dnsec and restore system resolver settings             |
   | `--dry-run`   | Print planned actions, execute nothing                        |
   | `--purge`     | Also remove resolver packages via the detected package manager |
   | `--with-dbus` | Build with `--features dbus`, install D-Bus policy files      |
   | `--no-build`  | Skip cargo build, use existing `target/release` artifacts     |
   | `--immutable` | `chattr +i /etc/resolv.conf` after writing it                 |

5. **What `install.sh` does**:
   1. Builds and validates the config (`dnsec --check`).
   2. Disables/masks competing resolvers: systemd-resolved, dnsmasq, unbound,
      named/bind9, coredns, pdns.
   3. Sets NetworkManager to `dns=none`, `rc-manager=unmanaged`.
   4. Writes `/etc/resolv.conf` (`nameserver 127.0.0.1` + `::1`,
      `timeout:1 attempts:2`; backup at `/etc/resolv.conf.dnsec.bak`).
   5. Sets the nsswitch hosts line to
      `hosts: dnsec[!UNAVAIL=return] files dns` (backup kept).
   6. Creates the system `dnsec` user; installs the binary with
      `setcap cap_net_bind_service=+ep`; copies config to
      `/etc/dnsec/dnsec.json`.
   7. Installs the service unit for the init system (auto-detected or forced
      with `--init`): systemd `/etc/systemd/system/dnsec.service` (hardened:
      `ProtectSystem=strict`, `RuntimeDirectory=dnsec`,
      `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `NoNewPrivileges=yes`),
      an OpenRC runscript, a runit run script or a SysV init.d script.
   8. Installs the NSS lib to the multiarch libdir as `libnss_dnsec.so.2`
      and runs `ldconfig`.
   9. Enables and starts `dnsec` via the init system's service manager;
      verifies with a service status check, `dnsec query example.com A`,
      `dig @127.0.0.1` and `dnsec stats`.
6. **Uninstall**: `sudo ./install.sh --uninstall` restores the nsswitch and
   resolv.conf backups, unmasks systemd-resolved, and removes the service
   unit/script, binary and NSS libs.
7. **Manual run without install**: `dnsec run --config dnsec.json` (needs
   `cap_net_bind_service` or a port > 1024).

## Configuration

The config file is JSON or TOML, selected by extension (`.json` / `.toml`;
other extensions parse as TOML unless the content starts with `{`). Search
order: `--config` flag → `DNSEC_CONFIG` env → `/etc/dnsec/dnsec.toml`
(installed default). `SIGHUP` hot-reloads the file without restarting;
components are rebuilt and swapped behind `ArcSwap`, and an invalid reload is
rejected while the current config keeps serving.

### `[server]`

| Field                  | Type     | Default            | Purpose                                   |
|------------------------|----------|--------------------|-------------------------------------------|
| `listen_udp`           | string[] | `["0.0.0.0:53"]`   | UDP listen sockets                        |
| `listen_tcp`           | string[] | `["0.0.0.0:53"]`   | TCP listen sockets                        |
| `uds`                  | string?  | unset              | Unix socket path (CLI / NSS control plane)|
| `edns_buffer_size`     | u16      | `1232`             | Advertised EDNS buffer size (512..=4096)  |
| `tcp_idle_timeout_secs`| u64      | `30`               | Idle timeout for TCP connections          |
| `manager_timeout_secs` | u64      | `5`                | Total deadline for one upstream walk      |

### `[cache]`

| Field           | Type | Default | Purpose                                  |
|-----------------|------|---------|------------------------------------------|
| `enabled`       | bool | `true`  | Turn the response cache on/off           |
| `max_entries`   | u64  | `10000` | Total capacity across 32 shards          |
| `min_ttl`       | u32  | `30`    | TTL floor for cached records (s)         |
| `max_ttl`       | u32  | `3600`  | TTL ceiling for cached records (s)       |
| `negative_ttl`  | u32  | `60`    | TTL for NXDOMAIN/NODATA responses (s)    |
| `serve_stale`   | bool | `false` | Serve expired entries while refreshing   |

### `[[upstream]]` (array)

| Field    | Type   | Default | Purpose                                        |
|----------|--------|---------|------------------------------------------------|
| `name`   | string | — (required, unique) | Label for logs and metrics    |
| `url`    | string | — (required) | `udp://`, `tcp://`, `tls://` (DoT), `https://` (DoH) or `quic://`/`h3://` (DoQ, e.g. `quic://dns.quad9.net`) |
| `weight` | u32    | `1`     | Relative weight for load balancing + failover  |
| `pin`    | string | unset   | Optional SHA-256 cert pin (hex or base64) for tls/https/quic upstreams |

Default ports: udp/tcp `53`, tls `853`, quic `853`, https `443`. DoQ uses
ALPN `doq` (RFC 9250); `h3://` is an alias of `quic://`.

### `[security]`

| Field                | Type | Default | Purpose                                      |
|----------------------|------|---------|----------------------------------------------|
| `rate_limit_rps`     | u32  | `20`    | Sustained queries-per-second limit per client (`0` = unlimited) |
| `rate_limit_burst`   | u32  | `40`    | Burst capacity per client bucket             |
| `spoof_protection`   | bool | `false` | Enforce 0x20 encoding (random-case query name matching) |
| `[security.dnssec] enabled` | bool | `false` | Enable DNSSEC validation        |

DNSSEC anchors (`[[security.dnssec.anchors]]`): `domain`, `flags` (default
`257`), `protocol` (default `3`), `algorithm`, `public_key` (base64); configured
anchors replace the system root, else four built-in root DNSKEYs (RFC 5011
initial key set, RSA/SHA-256) are baked in.

### `[[block]]` (array)

| Field    | Type   | Default | Purpose                                          |
|----------|--------|---------|--------------------------------------------------|
| `domain` | string | —       | Domain or suffix; subdomains match too           |
| `action` | string | —       | `nxdomain`, `nodata`, `refuse` or `customip`     |

`customip` requires a valid IP address (IPv4 or IPv6) via the rule's `ip`
field or the map form `{ customip = "10.0.0.1" }`; an address family that
does not match the query type (A vs AAAA) is answered NODATA. Blocked answers
are synthesized, not cached.

### `[logging]`

| Field   | Type   | Default | Purpose                                          |
|---------|--------|---------|--------------------------------------------------|
| `level` | string | `info`  | `trace`, `debug`, `info`, `warn` or `error`; env `DNSEC_LOG_LEVEL` overrides |

### Adding your own settings

**(a) A Cloudflare DoH upstream:**

```json
{ "name": "cloudflare-doh", "url": "https://cloudflare-dns.com/dns-query", "weight": 3 }
```
```toml
[[upstream]]
name = "cloudflare-doh"
url = "https://cloudflare-dns.com/dns-query"
weight = 3
```
**(b) A block rule:**

```json
{ "domain": "ads.example.com", "action": "customip", "ip": "0.0.0.0" }
```
```toml
[[block]]
domain = "ads.example.com"
action = "customip"
ip = "0.0.0.0"
```
**(c) A DNSSEC trust anchor:**

```json
{ "dnssec": { "enabled": true, "anchors": [
    { "domain": ".", "flags": 257, "protocol": 3, "algorithm": 8,
      "public_key": "<base64 DNSKEY>" } ] } }
```
```toml
[security.dnssec]
enabled = true

[[security.dnssec.anchors]]
domain = "."
flags = 257
protocol = 3
algorithm = 8
public_key = "<base64 DNSKEY>"
```
**A minimal complete config** (JSON / TOML):

```json
{
  "server": { "listen_udp": ["127.0.0.1:53"], "uds": "/run/dnsec/dnsec.sock" },
  "upstream": [
    { "name": "cloudflare", "url": "udp://1.1.1.1:53", "weight": 2 },
    { "name": "google-doh", "url": "https://dns.google/dns-query", "weight": 1 }
  ],
  "security": { "spoof_protection": true },
  "block": [ { "domain": "ads.example.com", "action": "nxdomain" } ]
}
```
```toml
[server]
listen_udp = ["127.0.0.1:53"]
uds = "/run/dnsec/dnsec.sock"

[[upstream]]
name = "cloudflare"
url = "udp://1.1.1.1:53"
weight = 2

[[upstream]]
name = "google-doh"
url = "https://dns.google/dns-query"
weight = 1

[security]
spoof_protection = true

[[block]]
domain = "ads.example.com"
action = "nxdomain"
```

## CLI

Global flags: `--config PATH`, `--check`, `--log-level LEVEL`.

- `dnsec run [--config PATH]` — foreground daemon (default subcommand).
- `dnsec --check --config PATH` — validate the config and exit without
  starting listeners.
- `dnsec query <name> [qtype]` — resolve via the daemon over UDS. `qtype`
  defaults to `A` and accepts `A`, `NS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`,
  `AAAA`, `SRV`, `DS`, `RRSIG`, `NSEC`, `DNSKEY`, `NSEC3`, `ANY` or a numeric
  code. `-s/--socket` (default `/run/dnsec/dnsec.sock`).

  ```text
  $ dnsec query example.com A
  ;; example.com A IN -> NOERROR (id 4711, rd true, ra true, ad false)
  ;; ANSWER:
  example.com                                 300  IN A      93.184.216.34
  ```

- `dnsec stats [--json]` — daemon counters: `queries_total`, `cache_hits`,
  `cache_misses`, `upstream_errors`, `parse_errors_total`, `dnssec_secure`,
  `dnssec_bogus`.
- `dnsec flush [-s socket]` — clear the response cache; prints `cleared N`.

Exit codes: `2` config failure, `3` runtime failure. The admin commands exit
`1` when the daemon socket is unreachable. Signals: `SIGHUP` reloads config;
`SIGINT`/`SIGTERM` drain workers and shut down gracefully.

## Architecture

Query path:

```text
client ──► listener ──► handler ──► upstream manager ──► transport ──► dnssec
(UDP/TCP      (anti-spoof   (weighted picker,   (UDP, TCP,       (ring,
 :53, UDS     echo check,   circuit breaker,     DoT TLS, DoQ,    NSEC/
 NDJSON,      rate limiter, health decay,        HTTP/1.1+2)     NSEC3)
 NSS)         cache lookup       │                    │
              per plane) ◄── response re-serialize ◄──┘
              (compression, TTL clamps, EDNS, truncate-to-bufsize;
               TC responses never cached)
```

Modules:

| Module                          | Responsibility                                       |
|---------------------------------|--------------------------------------------------------|
| `wire`                          | RFC 1035/6891/9460 codec, compression pointers, HTTPS/SVCB records |
| `cache`                         | 32 shards, LRU eviction, transport-plane keys, TTL clamps (`CachePolicy`) |
| `transport/{udp,tcp,dot,doh,doq}` | UDP, TCP, DoT (TLS), DoH (HTTP/1.1+2) and DoQ (QUIC, quinn client) wire transports |
| `upstream`                      | Weighted failover, circuit breaker, health decay, TC=1 → TCP retry |
| `dnssec`                        | Validation, trust anchors, NSEC/NSEC3 denial proofs   |
| `server`                        | UDP/TCP/UDS/D-Bus listeners, shared state, query handler pipeline |
| `ratelimit`                     | Per-client token bucket                               |
| `metrics`                       | Atomic counters surfaced by `dnsec stats`             |
| `block`                         | Suffix domain block rules                             |
| `config`                        | JSON/TOML schema, loading, validation, hot reload (`ArcSwap`) |

`nss/` crate: C ABI `getaddrinfo`/`gethostbyname*_r` exports → UDS query →
fallback chain (system resolver via `dlsym(RTLD_NEXT, ...)`, per-thread
recursion guard, `DNSEC_NSS_FALLBACK=system`).

`client/` crate: UDS NDJSON protocol used by the CLI admin commands.

## Linux-only notes

- Port 53 binding uses `setcap cap_net_bind_service=+ep` (or root).
- `getaddrinfo` integration requires `nsswitch.conf` and the NSS library in
  the multiarch libdir (detected via `dpkg-architecture`).
- The systemd unit applies hardening (`ProtectSystem=strict`,
  `RuntimeDirectory=dnsec`, capability bounding); OpenRC/runit/SysV service
  scripts run the same binary as the `dnsec` system user.
- The UDS lives under `/run/dnsec/`.
- No Windows or macOS builds are provided or supported.

## Troubleshooting

- Check counters and errors: `dnsec stats` (`parse_errors_total`,
  `upstream_errors`), then `journalctl -u dnsec`.
- Reproduce a resolution: `dnsec query example.com A`.
- Verify integration: the `hosts:` line in `/etc/nsswitch.conf` and the
  `nameserver` entries in `/etc/resolv.conf`.
- If applications seem to bypass dnsec, check Flatpak sandboxing: the host NSS
  library is generally not visible inside the sandbox, but the sandbox falls
  back to `/etc/resolv.conf` → `127.0.0.1` → dnsec UDP anyway.
