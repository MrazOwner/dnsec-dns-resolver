//! glibc NSS module `dnsec`: resolves names through the dnsec daemon
//! over a Unix domain socket.
//!
//! Enable it in `/etc/nsswitch.conf`:
//!
//! ```text
//! hosts:      dnsec [SUCCESS=return] files dns
//! ```
//!
//! Environment knobs (read on every call):
//!
//! - `DNSEC_NSS_SOCKET` — daemon socket path (default `/run/dnsec/dnsec.sock`).
//! - `DNSEC_NSS_TIMEOUT_MS` — per-query timeout in ms (default 2000).
//! - `DNSEC_NSS_FALLBACK=system` — when the daemon cannot be reached
//!   (connect failure, timeout, or an unusable reply), delegate to the
//!   system resolver via `dlsym(RTLD_NEXT, ...)`. A per-thread guard keeps
//!   the delegation from re-entering this module. Without it, `getaddrinfo`
//!   surfaces `EAI_FAIL` and the `gethostbyname*` hooks return NULL.
//!
//! The A and AAAA families are queried independently: a SERVFAIL or
//! timeout on one family does not discard results already collected for
//! the other. A call fails only when both families yield nothing.

use std::cell::Cell;
use std::ffi::CStr;
use std::mem::{size_of, transmute, zeroed};
use std::net::IpAddr;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr::{self, null_mut};
use std::time::Duration;

use client::Client;
use dnsec::wire::{qtype, Message, RData};
use libc::{
    addrinfo, dlsym, free, hostent, malloc, size_t, sockaddr, sockaddr_in, sockaddr_in6, AF_INET,
    AF_INET6, EAFNOSUPPORT, EAI_BADFLAGS, EAI_FAIL, EAI_FAMILY, EAI_MEMORY, EAI_NONAME,
    EAI_SOCKTYPE, EAI_SYSTEM, ENOENT, ERANGE, RTLD_NEXT, SOCK_DGRAM, SOCK_SEQPACKET, SOCK_STREAM,
};

const DEFAULT_TIMEOUT_MS: u64 = 2000;

/// Flag bits the module understands; anything else is `EAI_BADFLAGS`.
const SUPPORTED_FLAGS: c_int = libc::AI_PASSIVE
    | libc::AI_CANONNAME
    | libc::AI_NUMERICHOST
    | libc::AI_NUMERICSERV
    | libc::AI_ADDRCONFIG
    | libc::AI_V4MAPPED
    | libc::AI_ALL;

// glibc NSS status values (<nss.h>; the libc crate defines none of these).
const NSS_TRYAGAIN: c_int = -2;
const NSS_UNAVAIL: c_int = -1;
const NSS_NOTFOUND: c_int = 0;
const NSS_SUCCESS: c_int = 1;

// h_errno values (<netdb.h>).
const HOST_NOT_FOUND: c_int = 1;
const NO_RECOVERY: c_int = 3;
const NETDB_SUCCESS: c_int = 0;
const NETDB_INTERNAL: c_int = -1;

/// DNS rcode signalling NXDOMAIN.
const RCODE_NXDOMAIN: u8 = 3;

// ---------------------------------------------------------------- config

fn socket_path() -> String {
    std::env::var("DNSEC_NSS_SOCKET").unwrap_or_else(|_| client::DEFAULT_SOCKET.to_string())
}

fn query_timeout() -> Duration {
    let ms = std::env::var("DNSEC_NSS_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_TIMEOUT_MS);
    Duration::from_millis(ms)
}

fn fallback_to_system() -> bool {
    matches!(
        std::env::var("DNSEC_NSS_FALLBACK").as_deref(),
        Ok("system") | Ok("SYSTEM")
    )
}

// ------------------------------------------------------------- utilities

/// Copy a `str` into a freshly malloc'd, NUL-terminated C string.
///
/// The caller owns the buffer and must `free` it.
unsafe fn dup_cstring(s: &str) -> *mut c_char {
    let n = s.len() + 1;
    let p = malloc(n) as *mut c_char;
    if p.is_null() {
        return null_mut();
    }
    ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, p, s.len());
    *p.add(s.len()) = 0;
    p
}

unsafe fn c_to_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        CStr::from_ptr(p).to_str().ok()
    }
}

/// Protocol name used for `getservbyname` lookups, derived from socktype.
fn service_proto_name(socktype: c_int) -> &'static CStr {
    if socktype == SOCK_DGRAM as c_int {
        c"udp"
    } else if socktype == SOCK_SEQPACKET as c_int {
        c"sctp"
    } else {
        c"tcp"
    }
}

/// Resolve a service string to a host-order port number.
///
/// Numeric strings are parsed directly; named services fall back to
/// `getservbyname(3)` for the protocol implied by `socktype`
/// (`udp` / `sctp` / `tcp`). Returns 0 when absent or unknown.
fn parse_service(service: *const c_char, socktype: c_int) -> u16 {
    unsafe { c_to_str(service) }
        .and_then(|s| unsafe {
            if let Ok(p) = s.parse::<u16>() {
                return Some(p);
            }
            let se = libc::getservbyname(
                s.as_ptr() as *const c_char,
                service_proto_name(socktype).as_ptr() as *const c_char,
            );
            if se.is_null() {
                None
            } else {
                Some(libc::ntohs((*se).s_port as u16))
            }
        })
        .unwrap_or(0)
}

/// Pure `AI_ADDRCONFIG` gate: which family may be queried given the
/// interface snapshot.
fn addrconfig_allowed(af: c_int, has_v4: bool, has_v6: bool) -> bool {
    if af == AF_INET6 as c_int {
        has_v6
    } else {
        has_v4
    }
}

/// Which address families the host has interfaces for, via `getifaddrs`.
/// On failure both are reported present so queries are never silently
/// dropped.
fn interface_families() -> (bool, bool) {
    unsafe {
        let mut list: *mut libc::ifaddrs = null_mut();
        if libc::getifaddrs(&mut list) != 0 {
            return (true, true);
        }
        let mut has_v4 = false;
        let mut has_v6 = false;
        let mut cur = list;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() {
                match (*ifa.ifa_addr).sa_family as c_int {
                    f if f == AF_INET as c_int => has_v4 = true,
                    f if f == AF_INET6 as c_int => has_v6 = true,
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(list);
        (has_v4, has_v6)
    }
}

/// True when `node` is a valid numeric IP literal (v4 or v6).
fn is_numeric_host(node: &str) -> bool {
    node.parse::<IpAddr>().is_ok()
}

/// True when `flags` contains no bits outside `SUPPORTED_FLAGS`.
fn flags_supported(flags: c_int) -> bool {
    flags & !SUPPORTED_FLAGS == 0
}

/// `struct gaih_addrtuple` (<nss.h>): the libc crate has no definition.
#[repr(C)]
pub struct GaihAddrtuple {
    next: *mut GaihAddrtuple,
    name: *mut c_char,
    family: c_int,
    /// Address words in network byte order (the first four are used).
    addr: [u32; 4],
    scopeid: u32,
}

/// Lightweight stand-in for `__res_hnok`: reject names that can never
/// produce a usable answer (empty, oversized, or empty/oversized labels).
fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let body = name.strip_suffix('.').unwrap_or(name);
    if body.is_empty() {
        return false;
    }
    body.split('.')
        .all(|label| !label.is_empty() && label.len() <= 63)
}

/// Convert a 4-byte IPv4 address to its IPv4-mapped IPv6 form.
fn map_v4_to_v6(v4: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[10] = 0xff;
    out[11] = 0xff;
    out[12..16].copy_from_slice(v4);
    out
}

fn qtype_for_family(af: c_int) -> u16 {
    if af == AF_INET6 as c_int {
        qtype::AAAA
    } else {
        qtype::A
    }
}

/// Query the daemon. `None` means the daemon could not be reached or the
/// reply was unusable; callers decide between fallback and hard failure.
fn query_daemon(name: &str, qt: u16) -> Option<Vec<u8>> {
    let mut c = Client::new(socket_path()).with_timeout(query_timeout());
    c.query(name, qt).ok()
}

// ------------------------------------------------- family combine logic

/// Outcome of one family's daemon round trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FamilyResult {
    /// Not queried (filtered out by hints or `AI_ADDRCONFIG`).
    Skipped,
    /// The daemon replied with a usable message; addresses may be empty.
    Answered,
    /// The daemon answered authoritatively that the name does not exist.
    NotFound,
    /// The daemon could not be reached or the reply was unusable.
    Unreachable,
}

/// Decision after collecting both families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CombineOutcome {
    /// At least one address was collected.
    Ok,
    /// Every queried family answered but yielded no addresses.
    NotFound,
    /// No addresses and at least one queried family was unreachable.
    DaemonFailed,
}

/// Combine per-family results independently: a success on one family is
/// returned even when the other failed; only a total failure fails.
fn combine_families(v4: FamilyResult, v6: FamilyResult, any_addr: bool) -> CombineOutcome {
    if any_addr {
        return CombineOutcome::Ok;
    }
    let queried = v4 != FamilyResult::Skipped || v6 != FamilyResult::Skipped;
    let unreachable = v4 == FamilyResult::Unreachable || v6 == FamilyResult::Unreachable;
    if queried && unreachable {
        CombineOutcome::DaemonFailed
    } else {
        CombineOutcome::NotFound
    }
}

// -------------------------------------------------------------- addrinfo

/// Build one malloc'd `struct addrinfo` node with a malloc'd sockaddr.
unsafe fn make_addrinfo(
    af: c_int,
    socktype: c_int,
    port: u16,
    addr: &[u8],
    node: &str,
    want_canon: bool,
) -> Option<*mut addrinfo> {
    let p = malloc(size_of::<addrinfo>()) as *mut addrinfo;
    if p.is_null() {
        return None;
    }
    ptr::write(p, zeroed::<addrinfo>());
    let ai = &mut *p;
    ai.ai_family = af;
    ai.ai_socktype = if socktype != 0 { socktype } else { SOCK_STREAM };
    ai.ai_protocol = 0;
    if want_canon {
        ai.ai_flags |= libc::AI_CANONNAME;
        ai.ai_canonname = dup_cstring(node);
        if ai.ai_canonname.is_null() {
            free(p as *mut c_void);
            return None;
        }
    }
    match make_sockaddr(af, port, addr) {
        Some(sa) => {
            ai.ai_addr = sa;
            ai.ai_addrlen = if af == AF_INET as c_int {
                size_of::<sockaddr_in>()
            } else {
                size_of::<sockaddr_in6>()
            } as libc::socklen_t;
            Some(p)
        }
        None => {
            free(p as *mut c_void);
            None
        }
    }
}

/// Build a malloc'd, filled `sockaddr_in`/`sockaddr_in6` for `addr`.
unsafe fn make_sockaddr(af: c_int, port: u16, addr: &[u8]) -> Option<*mut sockaddr> {
    if af == AF_INET as c_int {
        if addr.len() != 4 {
            return None;
        }
        let mut sa: sockaddr_in = zeroed();
        sa.sin_family = AF_INET as libc::sa_family_t;
        sa.sin_port = port.to_be();
        // Keep the wire bytes in memory order (network byte order) on any
        // endianness; from_be_bytes would byte-swap the field on little-endian.
        sa.sin_addr.s_addr = u32::from_ne_bytes([addr[0], addr[1], addr[2], addr[3]]);
        let p = malloc(size_of::<sockaddr_in>()) as *mut sockaddr_in;
        if p.is_null() {
            return None;
        }
        ptr::write(p, sa);
        Some(p as *mut sockaddr)
    } else {
        if addr.len() != 16 {
            return None;
        }
        let mut sa: sockaddr_in6 = zeroed();
        sa.sin6_family = AF_INET6 as libc::sa_family_t;
        sa.sin6_port = port.to_be();
        sa.sin6_addr.s6_addr.copy_from_slice(addr);
        let p = malloc(size_of::<sockaddr_in6>()) as *mut sockaddr_in6;
        if p.is_null() {
            return None;
        }
        ptr::write(p, sa);
        Some(p as *mut sockaddr)
    }
}

unsafe fn free_addrinfo_list(mut p: *mut addrinfo) {
    while !p.is_null() {
        let next = (*p).ai_next;
        if !(*p).ai_addr.is_null() {
            free((*p).ai_addr as *mut c_void);
        }
        if !(*p).ai_canonname.is_null() {
            free((*p).ai_canonname as *mut c_void);
        }
        free(p as *mut c_void);
        p = next;
    }
}

// -------------------------------------------------------------- hostent

/// `struct hostent` extended with the BSD-compatible `h_proto` tail; the
/// first five fields match the `libc` crate's `hostent`.
#[repr(C)]
struct HostentStorage {
    h_name: *mut c_char,
    h_aliases: *mut *mut c_char,
    h_addrtype: c_int,
    h_length: c_int,
    h_addr_list: *mut *mut c_char,
    h_proto: c_int,
}

/// Build a malloc'd `struct hostent` with a single address entry.
unsafe fn make_hostent(af: c_int, name: &str, addr: &[u8]) -> *mut hostent {
    let he = malloc(size_of::<HostentStorage>()) as *mut hostent;
    if he.is_null() {
        return null_mut();
    }
    ptr::write(he, zeroed::<hostent>());
    let h = &mut *he;

    h.h_name = dup_cstring(name);
    if h.h_name.is_null() {
        free(he as *mut c_void);
        return null_mut();
    }

    let aliases = malloc(size_of::<*mut c_char>()) as *mut *mut c_char;
    if aliases.is_null() {
        free(h.h_name as *mut c_void);
        free(he as *mut c_void);
        return null_mut();
    }
    ptr::write(aliases, null_mut());
    h.h_aliases = aliases;

    h.h_addrtype = af;
    h.h_length = if af == AF_INET as c_int { 4 } else { 16 };

    // `h_addr_list` entries point at the bare network-order address bytes
    // (gethostbyname(3) convention), not at a sockaddr.
    let addr_len = if af == AF_INET as c_int { 4usize } else { 16 };
    let addr_buf = malloc(addr_len) as *mut c_char;
    if addr_buf.is_null() {
        free(h.h_aliases as *mut c_void);
        free(h.h_name as *mut c_void);
        free(he as *mut c_void);
        return null_mut();
    }
    ptr::copy_nonoverlapping(addr.as_ptr() as *const c_char, addr_buf, addr_len);

    let list = malloc(2 * size_of::<*mut c_char>()) as *mut *mut c_char;
    if list.is_null() {
        free(addr_buf as *mut c_void);
        free(h.h_aliases as *mut c_void);
        free(h.h_name as *mut c_void);
        free(he as *mut c_void);
        return null_mut();
    }
    ptr::write(list, addr_buf);
    ptr::write(list.add(1), null_mut());
    h.h_addr_list = list;

    (*(he as *mut HostentStorage)).h_proto = libc::htons(af as u16) as c_int;

    he
}

// ------------------------------------------------- reentrant `_r` support

/// Why one family lookup could not produce address records.
enum LookupError {
    /// The daemon could not be reached or the reply was unusable.
    Daemon,
    /// The daemon answered NXDOMAIN.
    NxDomain,
    /// NOERROR, but no address record matched the name.
    NoData,
}

/// One family's lookup outcome for the reentrant `_r` hooks.
struct Lookup {
    /// Alias chain: the queried name followed by each CNAME target. The
    /// last entry is the canonical name.
    aliases: Vec<String>,
    /// Raw network-order address bytes, in answer order.
    addrs: Vec<Vec<u8>>,
    /// Smallest TTL across the CNAME and address records of the answer.
    ttl: u32,
}

/// Query the daemon for one address family and collect the matching
/// address records, following the CNAME chain for the canonical name.
fn lookup_family(name: &str, af: c_int) -> Result<Lookup, LookupError> {
    let want_v4 = af == AF_INET as c_int;
    let bytes = query_daemon(name, qtype_for_family(af)).ok_or(LookupError::Daemon)?;
    let msg = Message::parse(&bytes).map_err(|_| LookupError::Daemon)?;
    if msg.header.rcode == RCODE_NXDOMAIN {
        return Err(LookupError::NxDomain);
    }
    if msg.header.rcode != 0 {
        return Err(LookupError::Daemon);
    }
    let mut expected = name.to_ascii_lowercase();
    let mut aliases = vec![name.to_string()];
    let mut addrs: Vec<Vec<u8>> = Vec::new();
    let mut ttl = u32::MAX;
    for rec in &msg.answers {
        match &rec.rdata {
            RData::Cname(c) => {
                ttl = ttl.min(rec.ttl);
                let target = c.0.as_string();
                expected = target.to_ascii_lowercase();
                aliases.push(target);
            }
            RData::A(a) if want_v4 => {
                ttl = ttl.min(rec.ttl);
                if rec.name_string() == expected {
                    addrs.push(a.0.clone());
                }
            }
            RData::AAAA(a) if !want_v4 => {
                ttl = ttl.min(rec.ttl);
                if rec.name_string() == expected {
                    addrs.push(a.0.clone());
                }
            }
            _ => {}
        }
    }
    if addrs.is_empty() {
        return Err(LookupError::NoData);
    }
    Ok(Lookup {
        aliases,
        addrs,
        ttl,
    })
}

/// Fill `result` from a successful lookup using the caller's buffer.
///
/// Layout inside `buffer`: address bytes, then the alias strings, then the
/// NULL-terminated `h_addr_list` array, then the alias array (its last slot
/// is NULL; the last alias goes to `h_name`). Returns false when the buffer
/// is too small, which triggers the ERANGE retry protocol.
unsafe fn fill_hostent(
    result: *mut hostent,
    buffer: *mut c_char,
    buflen: size_t,
    lookup: &Lookup,
    af: c_int,
) -> bool {
    let ptr_size = size_of::<*mut c_char>();
    let addr_len: usize = if af == AF_INET as c_int { 4 } else { 16 };
    let n = lookup.addrs.len();
    let a = lookup.aliases.len();

    let mut off: usize = n * addr_len;
    let mut string_offs: Vec<usize> = Vec::with_capacity(a);
    for alias in &lookup.aliases {
        string_offs.push(off);
        off += alias.len() + 1;
    }
    let addr_list_off = off.div_ceil(ptr_size) * ptr_size;
    let alias_arr_off = addr_list_off + (n + 1) * ptr_size;
    if alias_arr_off + a * ptr_size > buflen {
        return false;
    }

    for (i, addr) in lookup.addrs.iter().enumerate() {
        ptr::copy_nonoverlapping(addr.as_ptr(), buffer.add(i * addr_len) as *mut u8, addr_len);
    }
    for (i, alias) in lookup.aliases.iter().enumerate() {
        let dst = buffer.add(string_offs[i]) as *mut u8;
        ptr::copy_nonoverlapping(alias.as_ptr(), dst, alias.len());
        *dst.add(alias.len()) = 0;
    }
    let list = buffer.add(addr_list_off) as *mut *mut c_char;
    for i in 0..n {
        *list.add(i) = buffer.add(i * addr_len);
    }
    *list.add(n) = null_mut();
    let aliases = buffer.add(alias_arr_off) as *mut *mut c_char;
    for (i, off) in string_offs.iter().take(a - 1).enumerate() {
        *aliases.add(i) = buffer.add(*off);
    }
    *aliases.add(a - 1) = null_mut();

    let h = &mut *result;
    h.h_name = buffer.add(string_offs[a - 1]);
    h.h_aliases = aliases;
    h.h_addr_list = list;
    h.h_addrtype = af;
    h.h_length = addr_len as c_int;
    (*(result as *mut HostentStorage)).h_proto = libc::htons(af as u16) as c_int;
    true
}

/// Fill the tuple chain from both family lookups into the caller's buffer.
///
/// Tuple slots (40 bytes each, 8-aligned) occupy the start of `buffer`,
/// followed by the canonical-name string stored with the first tuple. The
/// chain links through `next`; the last tuple's `next` is NULL. Returns
/// false when the buffer is too small.
unsafe fn fill_tuples(
    pat: *mut *mut GaihAddrtuple,
    buffer: *mut c_char,
    buflen: size_t,
    v4: Option<&Lookup>,
    v6: Option<&Lookup>,
) -> bool {
    let tuple_size = size_of::<GaihAddrtuple>();
    let n = v4.map_or(0, |l| l.addrs.len()) + v6.map_or(0, |l| l.addrs.len());
    let canon: Option<&str> = v4.or(v6).and_then(|l| l.aliases.last()).map(|s| s.as_str());
    let canon_len = canon.map_or(0, |c| c.len() + 1);
    if n * tuple_size + canon_len > buflen {
        return false;
    }

    let mut slot = 0usize;
    let mut prev: *mut GaihAddrtuple = null_mut();
    for lookup in v4.into_iter().chain(v6) {
        for addr in &lookup.addrs {
            let t = buffer.add(slot * tuple_size) as *mut GaihAddrtuple;
            ptr::write(
                t,
                GaihAddrtuple {
                    next: null_mut(),
                    name: null_mut(),
                    family: if addr.len() == 4 {
                        AF_INET as c_int
                    } else {
                        AF_INET6 as c_int
                    },
                    addr: [0u32; 4],
                    scopeid: 0,
                },
            );
            for (chunk, word) in addr.chunks(4).zip((*t).addr.iter_mut()) {
                *word = u32::from_ne_bytes(chunk.try_into().unwrap());
            }
            if prev.is_null() {
                *pat = t;
                if let Some(c) = canon {
                    let dst = buffer.add(n * tuple_size) as *mut u8;
                    ptr::copy_nonoverlapping(c.as_ptr(), dst, c.len());
                    *dst.add(c.len()) = 0;
                    (*t).name = dst as *mut c_char;
                }
            } else {
                (*prev).next = t;
            }
            prev = t;
            slot += 1;
        }
    }
    true
}

/// Shared backend for the `gethostbyname2_r` / `gethostbyname3_r` hooks.
///
/// `ttlp` and `canonp` are null for the 2_r entry point and honoured by
/// 3_r. Status mapping follows glibc's `_nss_dns`: NXDOMAIN and invalid
/// names are `NOTFOUND` + `HOST_NOT_FOUND`; NOERROR without address
/// records is `TRYAGAIN` + `NO_RECOVERY` (the historical quirk); daemon
/// failures are `UNAVAIL` + `NETDB_INTERNAL`; an exhausted buffer is
/// `TRYAGAIN` + `ERANGE` + `NETDB_INTERNAL`.
#[allow(clippy::too_many_arguments)]
unsafe fn _hostent_r(
    name: *const c_char,
    af: c_int,
    result: *mut hostent,
    buffer: *mut c_char,
    buflen: size_t,
    errnop: *mut c_int,
    h_errnop: *mut c_int,
    ttlp: *mut i32,
    canonp: *mut *mut c_char,
) -> c_int {
    if result.is_null() || buffer.is_null() || h_errnop.is_null() {
        return NSS_UNAVAIL;
    }
    let name_str = match c_to_str(name) {
        Some(s) => s,
        None => {
            *h_errnop = HOST_NOT_FOUND;
            return NSS_NOTFOUND;
        }
    };
    if !valid_dns_name(name_str) {
        *h_errnop = HOST_NOT_FOUND;
        return NSS_NOTFOUND;
    }
    if af != AF_INET as c_int && af != AF_INET6 as c_int {
        *h_errnop = 2; // NO_DATA
        if !errnop.is_null() {
            *errnop = EAFNOSUPPORT;
        }
        return NSS_UNAVAIL;
    }

    // glibc fills these before querying.
    (*result).h_addrtype = af;
    (*result).h_length = if af == AF_INET as c_int { 4 } else { 16 };

    match lookup_family(name_str, af) {
        Err(LookupError::Daemon) => {
            *h_errnop = NETDB_INTERNAL;
            NSS_UNAVAIL
        }
        Err(LookupError::NxDomain) => {
            if !ttlp.is_null() {
                *ttlp = 0;
            }
            *h_errnop = HOST_NOT_FOUND;
            if !errnop.is_null() {
                *errnop = ENOENT;
            }
            NSS_NOTFOUND
        }
        Err(LookupError::NoData) => {
            if !ttlp.is_null() {
                *ttlp = 0;
            }
            *h_errnop = NO_RECOVERY;
            if !errnop.is_null() {
                *errnop = ENOENT;
            }
            NSS_TRYAGAIN
        }
        Ok(lookup) => {
            if !fill_hostent(result, buffer, buflen, &lookup, af) {
                if !errnop.is_null() {
                    *errnop = ERANGE;
                }
                *h_errnop = NETDB_INTERNAL;
                return NSS_TRYAGAIN;
            }
            if !ttlp.is_null() {
                *ttlp = lookup.ttl as i32;
            }
            if !canonp.is_null() {
                *canonp = (*result).h_name;
            }
            *h_errnop = NETDB_SUCCESS;
            NSS_SUCCESS
        }
    }
}

// ------------------------------------------------- system fallback (dlsym)

thread_local! {
    /// Re-entrancy guard: the delegated libc resolvers walk
    /// `nsswitch.conf`, which would call this module again.
    static IN_SYSTEM_FALLBACK: Cell<bool> = const { Cell::new(false) };
}

unsafe fn system_getaddrinfo(
    node: *const c_char,
    service: *const c_char,
    hints: *const addrinfo,
    res: *mut *mut addrinfo,
) -> c_int {
    if IN_SYSTEM_FALLBACK.with(|c| c.get()) {
        return EAI_FAIL;
    }
    IN_SYSTEM_FALLBACK.with(|c| c.set(true));
    let sym = dlsym(
        RTLD_NEXT as *mut c_void,
        c"getaddrinfo".as_ptr() as *const c_char,
    );
    let rc = if sym.is_null() {
        EAI_FAIL
    } else {
        let f: extern "C" fn(
            *const c_char,
            *const c_char,
            *const addrinfo,
            *mut *mut addrinfo,
        ) -> c_int = transmute(sym);
        f(node, service, hints, res)
    };
    IN_SYSTEM_FALLBACK.with(|c| c.set(false));
    rc
}

unsafe fn system_gethostbyname2(name: *const c_char, af: c_int) -> *mut hostent {
    if IN_SYSTEM_FALLBACK.with(|c| c.get()) {
        return null_mut();
    }
    IN_SYSTEM_FALLBACK.with(|c| c.set(true));
    let sym = dlsym(
        RTLD_NEXT as *mut c_void,
        c"gethostbyname2".as_ptr() as *const c_char,
    );
    let he = if sym.is_null() {
        null_mut()
    } else {
        let f: extern "C" fn(*const c_char, c_int) -> *mut hostent = transmute(sym);
        f(name, af)
    };
    IN_SYSTEM_FALLBACK.with(|c| c.set(false));
    he
}

// ------------------------------------------------------- exported hooks

/// `getaddrinfo(3)` backend for the `dnsec` NSS module.
///
/// Queries the daemon for A and/or AAAA records depending on
/// `hints->ai_family`, validates `ai_flags`/`ai_family`/`ai_socktype`
/// (returning `EAI_BADFLAGS`, `EAI_FAMILY` or `EAI_SOCKTYPE` for values it
/// cannot honour) and chains the results through `res`. The two families
/// are collected independently: a failure on one does not discard the
/// other's results, and a daemon that cannot be reached at all maps to the
/// system resolver when `DNSEC_NSS_FALLBACK=system` is set, else `EAI_FAIL`.
/// An authoritative NXDOMAIN from the daemon maps to `EAI_NONAME`, never
/// `EAI_FAIL`.
///
/// # Safety
///
/// `node` must be a valid NUL-terminated C string (or null); `service` and
/// `hints` may be null; `res` must be a writable pointer to a pointer.
#[no_mangle]
pub unsafe extern "C" fn _nss_dnsec_getaddrinfo(
    node: *const c_char,
    service: *const c_char,
    hints: *const addrinfo,
    res: *mut *mut addrinfo,
) -> c_int {
    if res.is_null() {
        return EAI_SYSTEM;
    }
    unsafe { *res = null_mut() };
    if node.is_null() {
        return EAI_BADFLAGS;
    }

    let default_hints = addrinfo {
        ai_flags: 0,
        ai_family: 0,
        ai_socktype: 0,
        ai_protocol: 0,
        ai_addrlen: 0,
        ai_addr: null_mut(),
        ai_canonname: null_mut(),
        ai_next: null_mut(),
    };
    let hints = if hints.is_null() {
        &default_hints
    } else {
        unsafe { &*hints }
    };

    if !flags_supported(hints.ai_flags) {
        return EAI_BADFLAGS;
    }
    if hints.ai_family != 0
        && hints.ai_family != AF_INET as c_int
        && hints.ai_family != AF_INET6 as c_int
    {
        return EAI_FAMILY;
    }
    if hints.ai_socktype != 0 && hints.ai_socktype != SOCK_STREAM && hints.ai_socktype != SOCK_DGRAM
    {
        return EAI_SOCKTYPE;
    }

    let node_str = match unsafe { c_to_str(node) } {
        Some(s) if !s.is_empty() => s,
        _ => return EAI_NONAME,
    };

    // AI_NUMERICHOST: reject non-literal hosts without a DNS query.
    if hints.ai_flags & libc::AI_NUMERICHOST != 0 && !is_numeric_host(node_str) {
        return EAI_NONAME;
    }

    let port = parse_service(service, hints.ai_socktype);
    // AI_NUMERICSERV: only numeric service strings are honoured.
    if hints.ai_flags & libc::AI_NUMERICSERV != 0
        && unsafe { c_to_str(service) }
            .map(|s| s.parse::<u16>().is_err())
            .unwrap_or(false)
    {
        return EAI_NONAME;
    }

    let want_canon = hints.ai_flags & libc::AI_CANONNAME != 0;

    // Numeric literal: answer directly without a daemon round trip.
    if let Ok(ip) = node_str.parse::<IpAddr>() {
        let af = match ip {
            IpAddr::V4(_) => AF_INET as c_int,
            IpAddr::V6(_) => AF_INET6 as c_int,
        };
        if hints.ai_family != 0 && hints.ai_family != af {
            return EAI_NONAME;
        }
        let addr_bytes: Vec<u8> = match ip {
            IpAddr::V4(v) => v.octets().to_vec(),
            IpAddr::V6(v) => v.octets().to_vec(),
        };
        let p = match unsafe {
            make_addrinfo(
                af,
                hints.ai_socktype,
                port,
                &addr_bytes,
                node_str,
                want_canon,
            )
        } {
            Some(p) => p,
            None => return EAI_MEMORY,
        };
        unsafe { *res = p };
        return 0;
    }

    let addrconfig = hints.ai_flags & libc::AI_ADDRCONFIG != 0;
    let (has_v4, has_v6) = if addrconfig {
        interface_families()
    } else {
        (true, true)
    };

    // AI_V4MAPPED maps collected A records into ::ffff:a.b.c.d when the
    // caller asked for IPv6; AI_ALL additionally pulls A records in for an
    // IPv6-only hint.
    let v4_mapped = hints.ai_family == AF_INET6 as c_int && hints.ai_flags & libc::AI_V4MAPPED != 0;
    let want_v4 = addrconfig_allowed(AF_INET as c_int, has_v4, has_v6)
        && (hints.ai_family != AF_INET6 as c_int || hints.ai_flags & libc::AI_ALL != 0);
    let want_v6 = addrconfig_allowed(AF_INET6 as c_int, has_v4, has_v6)
        && hints.ai_family != AF_INET as c_int;

    let mut v4_nodes: Vec<*mut addrinfo> = Vec::new();
    let mut v6_nodes: Vec<*mut addrinfo> = Vec::new();
    let mut v4_status = FamilyResult::Skipped;
    let mut v6_status = FamilyResult::Skipped;
    let mut oom = false;

    for (af, qt) in [
        (AF_INET as c_int, qtype::A),
        (AF_INET6 as c_int, qtype::AAAA),
    ] {
        let is_v4 = af == AF_INET as c_int;
        let want = if is_v4 { want_v4 } else { want_v6 };
        let status = if is_v4 {
            &mut v4_status
        } else {
            &mut v6_status
        };
        if !want {
            continue;
        }
        let bytes = match query_daemon(node_str, qt) {
            Some(b) => b,
            None => {
                *status = FamilyResult::Unreachable;
                continue;
            }
        };
        let msg = match Message::parse(&bytes) {
            Ok(m) => m,
            Err(_) => {
                *status = FamilyResult::Unreachable;
                continue;
            }
        };
        if msg.header.rcode != 0 {
            *status = if msg.header.rcode == RCODE_NXDOMAIN {
                FamilyResult::NotFound
            } else {
                FamilyResult::Unreachable
            };
            continue;
        }
        *status = FamilyResult::Answered;
        let nodes = if is_v4 { &mut v4_nodes } else { &mut v6_nodes };
        for rec in &msg.answers {
            let addr_bytes: Option<&[u8]> = match &rec.rdata {
                RData::A(a) if is_v4 => Some(&a.0),
                RData::AAAA(a) if !is_v4 => Some(&a.0),
                _ => None,
            };
            let addr = match addr_bytes {
                Some(a) => a,
                None => continue,
            };
            let (out_af, mapped): (c_int, Option<[u8; 16]>) = if is_v4 && v4_mapped {
                (AF_INET6 as c_int, Some(map_v4_to_v6(addr)))
            } else {
                (af, None)
            };
            let addr_slice: &[u8] = match &mapped {
                Some(m) => m,
                None => addr,
            };
            match unsafe {
                make_addrinfo(
                    out_af,
                    hints.ai_socktype,
                    port,
                    addr_slice,
                    node_str,
                    want_canon,
                )
            } {
                Some(p) => nodes.push(p),
                None => {
                    oom = true;
                    break;
                }
            }
        }
        if oom {
            break;
        }
    }

    if oom {
        for p in v4_nodes.into_iter().chain(v6_nodes) {
            unsafe { free_addrinfo_list(p) };
        }
        return EAI_MEMORY;
    }

    match combine_families(
        v4_status,
        v6_status,
        !v4_nodes.is_empty() || !v6_nodes.is_empty(),
    ) {
        CombineOutcome::DaemonFailed => {
            if fallback_to_system() {
                return unsafe { system_getaddrinfo(node, service, hints, res) };
            }
            return EAI_FAIL;
        }
        CombineOutcome::NotFound => return EAI_NONAME,
        CombineOutcome::Ok => {}
    }

    let mut head: *mut addrinfo = null_mut();
    let mut tail: *mut addrinfo = null_mut();
    for p in v4_nodes.into_iter().chain(v6_nodes) {
        if head.is_null() {
            head = p;
        } else {
            unsafe { (*tail).ai_next = p };
        }
        tail = p;
    }
    unsafe { *res = head };
    0
}

/// `gethostbyname(3)` backend: IPv4 only.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string (or null).
#[no_mangle]
pub unsafe extern "C" fn _nss_dnsec_gethostbyname(name: *const c_char) -> *mut hostent {
    unsafe { _nss_dnsec_gethostbyname2(name, AF_INET as c_int) }
}

/// `gethostbyname2(3)` backend: honours `AF_INET` / `AF_INET6`.
///
/// NXDOMAIN from the daemon maps to `HOST_NOT_FOUND`; daemon failures map
/// to `NO_RECOVERY` so nsswitch falls through to the next source.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string (or null).
#[no_mangle]
pub unsafe extern "C" fn _nss_dnsec_gethostbyname2(name: *const c_char, af: c_int) -> *mut hostent {
    if name.is_null() {
        return null_mut();
    }
    let af = match af {
        a if a == AF_INET as c_int || a == AF_INET6 as c_int => a,
        _ => AF_INET as c_int,
    };
    let name_str = match unsafe { c_to_str(name) } {
        Some(s) if !s.is_empty() => s,
        _ => return null_mut(),
    };

    if let Ok(ip) = name_str.parse::<IpAddr>() {
        let ip_af = match ip {
            IpAddr::V4(_) => AF_INET as c_int,
            IpAddr::V6(_) => AF_INET6 as c_int,
        };
        if ip_af != af {
            return null_mut();
        }
        let addr_bytes: Vec<u8> = match ip {
            IpAddr::V4(v) => v.octets().to_vec(),
            IpAddr::V6(v) => v.octets().to_vec(),
        };
        return unsafe { make_hostent(af, name_str, &addr_bytes) };
    }

    let bytes = match query_daemon(name_str, qtype_for_family(af)) {
        Some(b) => b,
        None => {
            if fallback_to_system() {
                return unsafe { system_gethostbyname2(name, af) };
            }
            return null_mut();
        }
    };
    let msg = match Message::parse(&bytes) {
        Ok(m) => m,
        Err(_) => {
            if fallback_to_system() {
                return unsafe { system_gethostbyname2(name, af) };
            }
            return null_mut();
        }
    };
    if msg.header.rcode != 0 {
        if fallback_to_system() {
            return unsafe { system_gethostbyname2(name, af) };
        }
        return null_mut();
    }
    for rec in &msg.answers {
        let addr_bytes: Option<&[u8]> = match &rec.rdata {
            RData::A(a) if af == AF_INET as c_int => Some(&a.0),
            RData::AAAA(a) if af == AF_INET6 as c_int => Some(&a.0),
            _ => None,
        };
        if let Some(addr) = addr_bytes {
            return unsafe { make_hostent(af, &rec.name_string(), addr) };
        }
    }
    null_mut()
}

/// `gethostbyname2_r(3)` backend.
///
/// Fills `result` from the caller's `buffer` (ERANGE retry protocol when
/// too small). NXDOMAIN maps to `NOTFOUND` + `HOST_NOT_FOUND`; daemon
/// failures to `UNAVAIL` + `NETDB_INTERNAL`, letting nsswitch fall through
/// to the next source.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string; `result`, `buffer` and
/// `h_errnop` must be writable; `errnop` may be null.
#[no_mangle]
pub unsafe extern "C" fn _nss_dnsec_gethostbyname2_r(
    name: *const c_char,
    af: c_int,
    result: *mut hostent,
    buffer: *mut c_char,
    buflen: size_t,
    errnop: *mut c_int,
    h_errnop: *mut c_int,
) -> c_int {
    _hostent_r(
        name,
        af,
        result,
        buffer,
        buflen,
        errnop,
        h_errnop,
        null_mut(),
        null_mut(),
    )
}

/// `gethostbyname3_r(3)` backend: like 2_r plus `*ttlp` (smallest TTL of
/// the answer's CNAME/address records) and `*canonp` (canonical name).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string; `result`, `buffer` and
/// `h_errnop` must be writable; `errnop`, `ttlp` and `canonp` may be null.
#[no_mangle]
pub unsafe extern "C" fn _nss_dnsec_gethostbyname3_r(
    name: *const c_char,
    af: c_int,
    result: *mut hostent,
    buffer: *mut c_char,
    buflen: size_t,
    errnop: *mut c_int,
    h_errnop: *mut c_int,
    ttlp: *mut i32,
    canonp: *mut *mut c_char,
) -> c_int {
    _hostent_r(
        name, af, result, buffer, buflen, errnop, h_errnop, ttlp, canonp,
    )
}

/// `gethostbyname4_r(3)` backend for `getaddrinfo`'s tuple path.
///
/// Queries both families (A then AAAA) and links the tuples through
/// `*pat`; the first tuple carries the canonical name. Follows glibc's
/// two-slice combine: a success on either family wins, `UNAVAIL` beats
/// `NOTFOUND`, and two `NOTFOUND`s yield `NOTFOUND` + `HOST_NOT_FOUND`.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string; `pat`, `buffer` and
/// `h_errnop` must be writable; `errnop` and `ttlp` may be null.
#[no_mangle]
pub unsafe extern "C" fn _nss_dnsec_gethostbyname4_r(
    name: *const c_char,
    pat: *mut *mut GaihAddrtuple,
    buffer: *mut c_char,
    buflen: size_t,
    errnop: *mut c_int,
    h_errnop: *mut c_int,
    ttlp: *mut i32,
) -> c_int {
    if pat.is_null() || buffer.is_null() || h_errnop.is_null() {
        return NSS_UNAVAIL;
    }
    unsafe { *pat = null_mut() };
    let name_str = match c_to_str(name) {
        Some(s) => s,
        None => {
            *h_errnop = HOST_NOT_FOUND;
            return NSS_NOTFOUND;
        }
    };
    if !valid_dns_name(name_str) {
        *h_errnop = HOST_NOT_FOUND;
        return NSS_NOTFOUND;
    }

    let v4 = lookup_family(name_str, AF_INET as c_int);
    let v6 = lookup_family(name_str, AF_INET6 as c_int);

    let status_of = |r: &Result<Lookup, LookupError>| match r {
        Ok(_) => NSS_SUCCESS,
        Err(LookupError::Daemon) => NSS_UNAVAIL,
        Err(_) => NSS_NOTFOUND,
    };
    let s1 = status_of(&v4);
    let mut status = s1;
    if s1 == NSS_SUCCESS || s1 == NSS_NOTFOUND {
        let s2 = status_of(&v6);
        if s1 != NSS_SUCCESS && s2 != NSS_NOTFOUND {
            status = s2;
        }
    }

    match status {
        NSS_SUCCESS => {
            let v4_ref = v4.as_ref().ok();
            let v6_ref = v6.as_ref().ok();
            if !fill_tuples(pat, buffer, buflen, v4_ref, v6_ref) {
                if !errnop.is_null() {
                    *errnop = ERANGE;
                }
                *h_errnop = NETDB_INTERNAL;
                return NSS_TRYAGAIN;
            }
            if !ttlp.is_null() {
                let min_ttl = v4_ref
                    .map(|l| l.ttl)
                    .into_iter()
                    .chain(v6_ref.map(|l| l.ttl))
                    .min()
                    .unwrap_or(0);
                *ttlp = min_ttl as i32;
            }
            *h_errnop = NETDB_SUCCESS;
            NSS_SUCCESS
        }
        NSS_NOTFOUND => {
            if !ttlp.is_null() {
                *ttlp = 0;
            }
            *h_errnop = HOST_NOT_FOUND;
            NSS_NOTFOUND
        }
        _ => {
            *h_errnop = NETDB_INTERNAL;
            NSS_UNAVAIL
        }
    }
}

/// `getcanonname_r(3)` backend: the canonical name of `name` via the
/// daemon's CNAME chain.
///
/// On success copies the name into `buffer` (NUL-terminated) and points
/// `*result` at it; `buflen` must hold the name plus the terminator, else
/// `TRYAGAIN` + `ERANGE`. NXDOMAIN and invalid names are `NOTFOUND` +
/// `HOST_NOT_FOUND`; daemon failures are `UNAVAIL` + `NETDB_INTERNAL`.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string; `buffer` and `result`
/// must be writable; `errnop` and `h_errnop` must be writable.
#[no_mangle]
pub unsafe extern "C" fn _nss_dnsec_getcanonname_r(
    name: *const c_char,
    buffer: *mut c_char,
    buflen: size_t,
    result: *mut *mut c_char,
    errnop: *mut c_int,
    h_errnop: *mut c_int,
) -> c_int {
    if buffer.is_null() || result.is_null() || h_errnop.is_null() {
        return NSS_UNAVAIL;
    }
    let name_str = match c_to_str(name) {
        Some(s) => s,
        None => {
            *h_errnop = HOST_NOT_FOUND;
            return NSS_NOTFOUND;
        }
    };
    if !valid_dns_name(name_str) {
        *h_errnop = HOST_NOT_FOUND;
        return NSS_NOTFOUND;
    }

    // The canonical name comes from the A query's CNAME chain (or the
    // AAAA query when no A record exists).
    let mut canon: Option<String> = None;
    let mut daemon_err = false;
    for af in [AF_INET as c_int, AF_INET6 as c_int] {
        match lookup_family(name_str, af) {
            Ok(l) => {
                if canon.is_none() {
                    canon = l.aliases.last().cloned();
                }
            }
            Err(LookupError::NxDomain) | Err(LookupError::NoData) => {}
            Err(LookupError::Daemon) => daemon_err = true,
        }
        if canon.is_some() {
            break;
        }
    }

    match canon {
        Some(c) => {
            if c.len() + 1 > buflen {
                if !errnop.is_null() {
                    *errnop = ERANGE;
                }
                *h_errnop = NETDB_INTERNAL;
                return NSS_TRYAGAIN;
            }
            ptr::copy_nonoverlapping(c.as_ptr() as *const c_char, buffer, c.len());
            *buffer.add(c.len()) = 0;
            *result = buffer;
            *h_errnop = NETDB_SUCCESS;
            NSS_SUCCESS
        }
        None => {
            if daemon_err {
                *h_errnop = NETDB_INTERNAL;
                return NSS_UNAVAIL;
            }
            *h_errnop = HOST_NOT_FOUND;
            NSS_NOTFOUND
        }
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    unsafe fn free_hostent(he: *mut hostent) {
        if he.is_null() {
            return;
        }
        free((*he).h_name as *mut c_void);
        let mut alias = (*he).h_aliases;
        while !(*alias).is_null() {
            free(*alias as *mut c_void);
            alias = alias.add(1);
        }
        free((*he).h_aliases as *mut c_void);
        let mut a = (*he).h_addr_list;
        while !(*a).is_null() {
            free(*a as *mut c_void);
            a = a.add(1);
        }
        free((*he).h_addr_list as *mut c_void);
        free(he as *mut c_void);
    }

    #[test]
    fn parse_service_numeric_and_named() {
        let https = CString::new("https").unwrap();
        assert_eq!(parse_service(https.as_ptr(), SOCK_STREAM as c_int), 443);
        let http = CString::new("http").unwrap();
        assert_eq!(parse_service(http.as_ptr(), SOCK_STREAM as c_int), 80);
        let n443 = CString::new("443").unwrap();
        assert_eq!(parse_service(n443.as_ptr(), SOCK_DGRAM as c_int), 443);
        assert_eq!(parse_service(null_mut(), SOCK_STREAM as c_int), 0);
        let bogus = CString::new("no-such-service").unwrap();
        assert_eq!(parse_service(bogus.as_ptr(), SOCK_STREAM as c_int), 0);
    }

    #[test]
    fn flags_mask_accepts_supported_bits() {
        assert!(flags_supported(libc::AI_V4MAPPED));
        assert!(flags_supported(libc::AI_ALL));
        assert!(flags_supported(libc::AI_ADDRCONFIG));
        assert!(flags_supported(libc::AI_NUMERICHOST));
        assert!(flags_supported(
            libc::AI_PASSIVE
                | libc::AI_CANONNAME
                | libc::AI_NUMERICHOST
                | libc::AI_NUMERICSERV
                | libc::AI_ADDRCONFIG
                | libc::AI_V4MAPPED
                | libc::AI_ALL
        ));
        assert!(!flags_supported(1 << 30));
        assert!(!flags_supported(libc::AI_V4MAPPED | (1 << 29)));
    }

    #[test]
    fn numeric_host_detection() {
        assert!(is_numeric_host("127.0.0.1"));
        assert!(is_numeric_host("::1"));
        assert!(is_numeric_host("2001:db8::1"));
        assert!(!is_numeric_host("example.com"));
        assert!(!is_numeric_host("999.1.1.1"));
        assert!(!is_numeric_host(""));
    }

    #[test]
    fn v4_mapped_conversion() {
        assert_eq!(
            map_v4_to_v6(&[1, 2, 3, 4]),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4]
        );
    }

    #[test]
    fn addrconfig_family_gate() {
        assert!(addrconfig_allowed(AF_INET6 as c_int, true, true));
        assert!(!addrconfig_allowed(AF_INET6 as c_int, true, false));
        assert!(addrconfig_allowed(AF_INET as c_int, true, false));
        assert!(!addrconfig_allowed(AF_INET as c_int, false, true));
    }

    #[test]
    fn family_tolerance_combine() {
        // A succeeded with addresses, AAAA failed -> still return A.
        assert_eq!(
            combine_families(FamilyResult::Answered, FamilyResult::Unreachable, true),
            CombineOutcome::Ok
        );
        // AAAA succeeded with addresses, A failed -> return AAAA.
        assert_eq!(
            combine_families(FamilyResult::Unreachable, FamilyResult::Answered, true),
            CombineOutcome::Ok
        );
        // Both failed -> daemon failure (fallback / EAI_FAIL).
        assert_eq!(
            combine_families(FamilyResult::Unreachable, FamilyResult::Unreachable, false),
            CombineOutcome::DaemonFailed
        );
        // Both answered but empty -> not found.
        assert_eq!(
            combine_families(FamilyResult::Answered, FamilyResult::Answered, false),
            CombineOutcome::NotFound
        );
        // Nothing queried (e.g. AI_ADDRCONFIG filtered both) -> not found.
        assert_eq!(
            combine_families(FamilyResult::Skipped, FamilyResult::Skipped, false),
            CombineOutcome::NotFound
        );
        // NXDOMAIN on one family, unreachable on the other -> daemon failure.
        assert_eq!(
            combine_families(FamilyResult::NotFound, FamilyResult::Unreachable, false),
            CombineOutcome::DaemonFailed
        );
        // NXDOMAIN with the other family skipped -> not found.
        assert_eq!(
            combine_families(FamilyResult::NotFound, FamilyResult::Skipped, false),
            CombineOutcome::NotFound
        );
    }

    #[test]
    fn numeric_host_flag_blocks_dns_query() {
        unsafe {
            let node = CString::new("example.invalid").unwrap();
            let hints = addrinfo {
                ai_flags: libc::AI_NUMERICHOST,
                ..zeroed()
            };
            let mut res: *mut addrinfo = null_mut();
            let rc = _nss_dnsec_getaddrinfo(node.as_ptr(), null_mut(), &hints, &mut res);
            assert_eq!(rc, EAI_NONAME);
            assert!(res.is_null());
        }
    }

    #[test]
    fn numeric_host_flag_passes_literal() {
        unsafe {
            let node = CString::new("127.0.0.1").unwrap();
            let hints = addrinfo {
                ai_flags: libc::AI_NUMERICHOST,
                ..zeroed()
            };
            let mut res: *mut addrinfo = null_mut();
            let rc = _nss_dnsec_getaddrinfo(node.as_ptr(), null_mut(), &hints, &mut res);
            assert_eq!(rc, 0);
            assert!(!res.is_null());
            let sa = (*res).ai_addr as *const sockaddr_in;
            let s_addr_bytes: &[u8] =
                std::slice::from_raw_parts(&(*sa).sin_addr.s_addr as *const u32 as *const u8, 4);
            assert_eq!(s_addr_bytes, &[127, 0, 0, 1]);
            free_addrinfo_list(res);
        }
    }

    #[test]
    fn named_service_resolves_to_port() {
        unsafe {
            let node = CString::new("127.0.0.1").unwrap();
            let svc = CString::new("https").unwrap();
            let mut res: *mut addrinfo = null_mut();
            let rc = _nss_dnsec_getaddrinfo(node.as_ptr(), svc.as_ptr(), null_mut(), &mut res);
            assert_eq!(rc, 0);
            let sa = (*res).ai_addr as *const sockaddr_in;
            assert_eq!(u16::from_be((*sa).sin_port), 443);
            free_addrinfo_list(res);
        }
    }

    #[test]
    fn hostent_proto_and_family() {
        unsafe {
            let name = CString::new("10.0.0.1").unwrap();
            let he = _nss_dnsec_gethostbyname(name.as_ptr());
            assert!(!he.is_null());
            assert_eq!((*he).h_addrtype, AF_INET as c_int);
            assert_eq!((*he).h_length, 4);
            assert_eq!(
                (*(he as *const HostentStorage)).h_proto,
                libc::htons(AF_INET as u16) as c_int
            );
            free_hostent(he);

            let name6 = CString::new("::1").unwrap();
            let he6 = _nss_dnsec_gethostbyname2(name6.as_ptr(), AF_INET6 as c_int);
            assert!(!he6.is_null());
            assert_eq!((*he6).h_addrtype, AF_INET6 as c_int);
            assert_eq!((*he6).h_length, 16);
            assert_eq!(
                (*(he6 as *const HostentStorage)).h_proto,
                libc::htons(AF_INET6 as u16) as c_int
            );
            free_hostent(he6);
        }
    }

    /// Builds a DNS response wire: question section for `name`/`qtype`,
    /// plus one answer per entry `(qtype, ttl, rdata, owner)`. `owner`
    /// `None` encodes a compression pointer to the question name; `Some`
    /// writes the full name.
    fn build_response(
        name: &str,
        qtype: u16,
        rcode: u8,
        answers: &[(u16, u32, Vec<u8>, Option<&str>)],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes()); // id
        out.extend_from_slice(&(rcode as u16).to_be_bytes()); // flags
        out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ancount
        out.extend_from_slice(&0u16.to_be_bytes()); // nscount
        out.extend_from_slice(&0u16.to_be_bytes()); // arcount
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // qclass: IN
        for (atype, ttl, rdata, owner) in answers {
            match owner {
                None => out.extend_from_slice(&[0xC0, 0x0C]),
                Some(o) => {
                    for label in o.split('.') {
                        out.push(label.len() as u8);
                        out.extend_from_slice(label.as_bytes());
                    }
                    out.push(0);
                }
            }
            out.extend_from_slice(&atype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // class: IN
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    /// Crude JSON extraction: value of a string field.
    fn field_str(json: &str, key: &str) -> String {
        let pat = format!("\"{}\":\"", key);
        let start = json.find(&pat).expect("field missing") + pat.len();
        let end = json[start..].find('"').expect("unterminated string") + start;
        json[start..end].to_string()
    }

    /// Crude JSON extraction: value of an integer field.
    fn field_u16(json: &str, key: &str) -> u16 {
        let pat = format!("\"{}\":", key);
        let start = json.find(&pat).expect("field missing") + pat.len();
        let mut end = start;
        while json[end..]
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
        {
            end += 1;
        }
        json[start..end].parse().expect("bad number")
    }

    /// Spawns a minimal NDJSON DNS daemon answering from `rules`
    /// `(name, qtype, wire)`; unmatched queries get an empty wire.
    fn spawn_daemon_stub(rules: Vec<(String, u16, Vec<u8>)>) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let sock = std::env::temp_dir().join(format!(
            "dnsec-nss-stub-{}-{}.sock",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_file(&sock);
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let listener2 = listener.try_clone().unwrap();
        std::thread::spawn(move || {
            use std::io::{BufRead, Write};
            for stream in listener2.incoming() {
                let stream = match stream {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let mut reader = std::io::BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let wire = rules
                    .iter()
                    .find(|(n, qt, _)| {
                        n == &field_str(&line, "name") && qt == &field_u16(&line, "qtype")
                    })
                    .map(|(_, _, w)| w.clone())
                    .unwrap_or_default();
                let resp = format!(r#"{{"wire":{wire:?}}}"#);
                let out = reader.get_mut();
                let _ = out.write_all(resp.as_bytes());
                let _ = out.write_all(b"\n");
                let _ = out.flush();
            }
        });
        sock
    }

    #[test]
    fn reentrant_r_hooks_against_daemon_stub() {
        let aaaa1 = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let aaaa2 = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let cname_rdata = {
            let mut v = vec![5];
            v.extend_from_slice(b"canon");
            v.push(4);
            v.extend_from_slice(b"test");
            v.push(0);
            v
        };
        let rules = vec![
            (
                "ok.test".to_string(),
                1,
                build_response("ok.test", 1, 0, &[(1, 300, vec![1, 2, 3, 4], None)]),
            ),
            (
                "ok.test".to_string(),
                28,
                build_response("ok.test", 28, 0, &[(28, 200, aaaa1, None)]),
            ),
            (
                "nx.test".to_string(),
                1,
                build_response("nx.test", 1, 3, &[]),
            ),
            (
                "nx.test".to_string(),
                28,
                build_response("nx.test", 28, 3, &[]),
            ),
            (
                "nodata.test".to_string(),
                1,
                build_response("nodata.test", 1, 0, &[]),
            ),
            (
                "nodata.test".to_string(),
                28,
                build_response("nodata.test", 28, 0, &[]),
            ),
            (
                "cname.test".to_string(),
                1,
                build_response(
                    "cname.test",
                    1,
                    0,
                    &[
                        (5, 100, cname_rdata, None),
                        (1, 50, vec![9, 9, 9, 9], Some("canon.test")),
                    ],
                ),
            ),
            (
                "cname.test".to_string(),
                28,
                build_response("cname.test", 28, 0, &[(28, 60, aaaa2, None)]),
            ),
        ];
        let sock = spawn_daemon_stub(rules);
        std::env::set_var("DNSEC_NSS_SOCKET", &sock);

        unsafe {
            let ok = CString::new("ok.test").unwrap();
            let nx = CString::new("nx.test").unwrap();
            let nodata = CString::new("nodata.test").unwrap();
            let cname = CString::new("cname.test").unwrap();

            let mut result: hostent = zeroed();
            let mut buffer = vec![0u8; 1024];
            let mut errnop = 0;
            let mut h_errnop = 0;
            let mut ttl: i32 = -1;
            let mut canon: *mut c_char = null_mut();

            // 2_r success.
            let st = _nss_dnsec_gethostbyname2_r(
                ok.as_ptr(),
                AF_INET as c_int,
                &mut result,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
            );
            assert_eq!(st, NSS_SUCCESS);
            assert_eq!(h_errnop, NETDB_SUCCESS);
            assert_eq!(result.h_addrtype, AF_INET as c_int);
            assert_eq!(result.h_length, 4);
            assert_eq!(c_to_str(result.h_name).unwrap(), "ok.test");
            let a0 = *result.h_addr_list;
            assert_eq!(
                std::slice::from_raw_parts(a0 as *const u8, 4),
                &[1, 2, 3, 4]
            );
            assert!((*result.h_addr_list.add(1)).is_null());
            assert!((*result.h_aliases).is_null());

            // 3_r success: TTL and canonical name.
            let st = _nss_dnsec_gethostbyname3_r(
                ok.as_ptr(),
                AF_INET as c_int,
                &mut result,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
                &mut ttl,
                &mut canon,
            );
            assert_eq!(st, NSS_SUCCESS);
            assert_eq!(ttl, 300);
            assert!(!canon.is_null());
            assert_eq!(c_to_str(canon).unwrap(), "ok.test");

            // 2_r buffer too small -> ERANGE retry protocol.
            let mut small = vec![0u8; 8];
            let st = _nss_dnsec_gethostbyname2_r(
                ok.as_ptr(),
                AF_INET as c_int,
                &mut result,
                small.as_mut_ptr() as *mut c_char,
                small.len(),
                &mut errnop,
                &mut h_errnop,
            );
            assert_eq!(st, NSS_TRYAGAIN);
            assert_eq!(errnop, ERANGE);
            assert_eq!(h_errnop, NETDB_INTERNAL);

            // 2_r NXDOMAIN.
            let st = _nss_dnsec_gethostbyname2_r(
                nx.as_ptr(),
                AF_INET as c_int,
                &mut result,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
            );
            assert_eq!(st, NSS_NOTFOUND);
            assert_eq!(h_errnop, HOST_NOT_FOUND);

            // 3_r NXDOMAIN zeroes the TTL.
            let st = _nss_dnsec_gethostbyname3_r(
                nx.as_ptr(),
                AF_INET as c_int,
                &mut result,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
                &mut ttl,
                &mut canon,
            );
            assert_eq!(st, NSS_NOTFOUND);
            assert_eq!(h_errnop, HOST_NOT_FOUND);
            assert_eq!(ttl, 0);

            // 2_r NOERROR with no addresses.
            let st = _nss_dnsec_gethostbyname2_r(
                nodata.as_ptr(),
                AF_INET as c_int,
                &mut result,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
            );
            assert_eq!(st, NSS_TRYAGAIN);
            assert_eq!(errnop, ENOENT);
            assert_eq!(h_errnop, NO_RECOVERY);

            // 4_r success: two tuples linked, raw wire bytes, min TTL.
            let mut pat: *mut GaihAddrtuple = null_mut();
            let st = _nss_dnsec_gethostbyname4_r(
                ok.as_ptr(),
                &mut pat,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
                &mut ttl,
            );
            assert_eq!(st, NSS_SUCCESS);
            assert_eq!(h_errnop, NETDB_SUCCESS);
            assert!(!pat.is_null());
            let t1 = &*pat;
            assert_eq!(t1.family, AF_INET as c_int);
            assert_eq!(t1.scopeid, 0);
            assert_eq!(c_to_str(t1.name).unwrap(), "ok.test");
            let addr_bytes = std::slice::from_raw_parts(&t1.addr[0] as *const u32 as *const u8, 4);
            assert_eq!(addr_bytes, &[1, 2, 3, 4]);
            assert!(!t1.next.is_null());
            let t2 = &*t1.next;
            assert_eq!(t2.family, AF_INET6 as c_int);
            assert!(t2.name.is_null());
            assert!(t2.next.is_null());
            assert_eq!(ttl, 200);

            // 4_r NXDOMAIN.
            let st = _nss_dnsec_gethostbyname4_r(
                nx.as_ptr(),
                &mut pat,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
                &mut ttl,
            );
            assert_eq!(st, NSS_NOTFOUND);
            assert_eq!(h_errnop, HOST_NOT_FOUND);
            assert!(pat.is_null());
            assert_eq!(ttl, 0);

            // 4_r NOERROR with no addresses is also NOTFOUND on the tuple path.
            let st = _nss_dnsec_gethostbyname4_r(
                nodata.as_ptr(),
                &mut pat,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
                null_mut(),
            );
            assert_eq!(st, NSS_NOTFOUND);
            assert_eq!(h_errnop, HOST_NOT_FOUND);

            // 3_r CNAME chain: canonical name, alias array, min TTL.
            let st = _nss_dnsec_gethostbyname3_r(
                cname.as_ptr(),
                AF_INET as c_int,
                &mut result,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
                &mut ttl,
                &mut canon,
            );
            assert_eq!(st, NSS_SUCCESS);
            assert_eq!(c_to_str(result.h_name).unwrap(), "canon.test");
            assert_eq!(c_to_str(*result.h_aliases).unwrap(), "cname.test");
            assert!((*result.h_aliases.add(1)).is_null());
            let a0 = *result.h_addr_list;
            assert_eq!(
                std::slice::from_raw_parts(a0 as *const u8, 4),
                &[9, 9, 9, 9]
            );
            assert_eq!(ttl, 50);
            assert_eq!(c_to_str(canon).unwrap(), "canon.test");

            // getaddrinfo: NXDOMAIN maps to EAI_NONAME, success yields a chain.
            let mut res: *mut addrinfo = null_mut();
            let rc = _nss_dnsec_getaddrinfo(nx.as_ptr(), null_mut(), null_mut(), &mut res);
            assert_eq!(rc, EAI_NONAME);
            assert!(res.is_null());
            let rc = _nss_dnsec_getaddrinfo(ok.as_ptr(), null_mut(), null_mut(), &mut res);
            assert_eq!(rc, 0);
            assert!(!res.is_null());
            assert!(!(*res).ai_next.is_null());
            free_addrinfo_list(res);

            // getcanonname_r.
            let mut cres: *mut c_char = null_mut();
            let mut cbuf = vec![0u8; 256];
            let st = _nss_dnsec_getcanonname_r(
                cname.as_ptr(),
                cbuf.as_mut_ptr() as *mut c_char,
                cbuf.len(),
                &mut cres,
                &mut errnop,
                &mut h_errnop,
            );
            assert_eq!(st, NSS_SUCCESS);
            assert_eq!(cres, cbuf.as_mut_ptr() as *mut c_char);
            assert_eq!(c_to_str(cres).unwrap(), "canon.test");
            let st = _nss_dnsec_getcanonname_r(
                nx.as_ptr(),
                cbuf.as_mut_ptr() as *mut c_char,
                cbuf.len(),
                &mut cres,
                &mut errnop,
                &mut h_errnop,
            );
            assert_eq!(st, NSS_NOTFOUND);
            assert_eq!(h_errnop, HOST_NOT_FOUND);
            let mut small2 = vec![0u8; 4];
            let st = _nss_dnsec_getcanonname_r(
                cname.as_ptr(),
                small2.as_mut_ptr() as *mut c_char,
                small2.len(),
                &mut cres,
                &mut errnop,
                &mut h_errnop,
            );
            assert_eq!(st, NSS_TRYAGAIN);
            assert_eq!(errnop, ERANGE);
        }

        // Unreachable daemon -> UNAVAIL, letting nsswitch fall through.
        std::env::set_var("DNSEC_NSS_SOCKET", "/nonexistent-dnsec-test.sock");
        unsafe {
            let ok = CString::new("ok.test").unwrap();
            let mut result: hostent = zeroed();
            let mut buffer = vec![0u8; 1024];
            let mut errnop = 0;
            let mut h_errnop = 0;
            let st = _nss_dnsec_gethostbyname2_r(
                ok.as_ptr(),
                AF_INET as c_int,
                &mut result,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
            );
            assert_eq!(st, NSS_UNAVAIL);
            assert_eq!(h_errnop, NETDB_INTERNAL);
            let mut pat: *mut GaihAddrtuple = null_mut();
            let st = _nss_dnsec_gethostbyname4_r(
                ok.as_ptr(),
                &mut pat,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
                &mut errnop,
                &mut h_errnop,
                null_mut(),
            );
            assert_eq!(st, NSS_UNAVAIL);
            assert_eq!(h_errnop, NETDB_INTERNAL);
        }
        std::env::remove_var("DNSEC_NSS_SOCKET");
        let _ = std::fs::remove_file(&sock);
    }
}
