//! `dnsec query <name> <type>` — resolve via the daemon and print a table.

use std::process::ExitCode;

use crate::wire::{qtype, rtype, Message, RData};
use client::Client;

/// Map a type name (case-insensitive) or numeric code to a qtype value.
pub fn parse_qtype(s: &str) -> Option<u16> {
    match s.to_ascii_uppercase().as_str() {
        "A" => Some(qtype::A),
        "NS" => Some(qtype::NS),
        "CNAME" => Some(qtype::CNAME),
        "SOA" => Some(qtype::SOA),
        "PTR" => Some(qtype::PTR),
        "MX" => Some(qtype::MX),
        "TXT" => Some(qtype::TXT),
        "AAAA" => Some(qtype::AAAA),
        "SRV" => Some(qtype::SRV),
        "DS" => Some(qtype::DS),
        "RRSIG" => Some(qtype::RRSIG),
        "NSEC" => Some(qtype::NSEC),
        "DNSKEY" => Some(qtype::DNSKEY),
        "NSEC3" => Some(qtype::NSEC3),
        "ANY" => Some(255),
        other => other.parse().ok(),
    }
}

fn type_name(t: u16) -> String {
    match t {
        rtype::A => "A".into(),
        rtype::NS => "NS".into(),
        rtype::CNAME => "CNAME".into(),
        rtype::SOA => "SOA".into(),
        rtype::PTR => "PTR".into(),
        rtype::MX => "MX".into(),
        rtype::TXT => "TXT".into(),
        rtype::AAAA => "AAAA".into(),
        rtype::SRV => "SRV".into(),
        rtype::OPT => "OPT".into(),
        rtype::DS => "DS".into(),
        rtype::RRSIG => "RRSIG".into(),
        rtype::NSEC => "NSEC".into(),
        rtype::DNSKEY => "DNSKEY".into(),
        rtype::NSEC3 => "NSEC3".into(),
        other => format!("TYPE{other}"),
    }
}

fn rcode_name(rc: u8) -> &'static str {
    match rc {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "RCODE?",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn fmt_rdata(rd: &RData) -> String {
    match rd {
        RData::A(a) => a.to_ip(),
        RData::AAAA(a) => match <[u8; 16]>::try_from(a.0.as_slice()) {
            Ok(octets) => std::net::Ipv6Addr::from(octets).to_string(),
            Err(_) => "<invalid>".into(),
        },
        RData::Cname(c) => c.0.to_lower().as_string(),
        RData::Ns(n) => n.0.to_lower().as_string(),
        RData::Ptr(p) => p.0.to_lower().as_string(),
        RData::Mx(m) => format!("{} {}", m.pref, m.exchange.to_lower().as_string()),
        RData::Txt(t) => t.to_string_lossy(),
        RData::Soa(s) => format!(
            "{} {} {} {} {} {} {}",
            s.mname.to_lower().as_string(),
            s.rname.to_lower().as_string(),
            s.serial,
            s.refresh,
            s.retry,
            s.expire,
            s.minimum
        ),
        RData::Srv(v) => format!(
            "{} {} {} {}",
            v.priority,
            v.weight,
            v.port,
            v.target.to_lower().as_string()
        ),
        RData::Dnskey(k) => format!(
            "{} {} {} {}",
            k.flags,
            k.protocol,
            k.algorithm,
            b64(&k.public_key)
        ),
        RData::Ds(d) => format!(
            "{} {} {} {}",
            d.key_tag,
            d.algorithm,
            d.digest_type,
            hex(&d.digest)
        ),
        RData::Rrsig(r) => format!(
            "{} {} {} {} {} {} {} {} {}",
            r.type_covered,
            r.algorithm,
            r.labels,
            r.original_ttl,
            r.expiration,
            r.inception,
            r.key_tag,
            r.signers_name.to_lower().as_string(),
            b64(&r.signature)
        ),
        RData::Nsec(n) => format!(
            "{} {}",
            n.next.to_lower().as_string(),
            n.type_bitmaps
                .iter()
                .map(|tb| format!("{}:{}", tb.window, hex(&tb.bitmap)))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        RData::Nsec3(n) => format!(
            "{} {} {} {} {} {}",
            n.hash_alg,
            n.flags,
            n.iterations,
            hex(&n.salt),
            hex(&n.hash),
            n.type_bitmaps
                .iter()
                .map(|tb| format!("{}:{}", tb.window, hex(&tb.bitmap)))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        RData::Opt(e) => format!(
            "opts[{}]",
            e.options
                .iter()
                .map(|o| format!("{}={}", o.code, hex(&o.data)))
                .collect::<Vec<_>>()
                .join(",")
        ),
        RData::Https(s) | RData::Svcb(s) => format!(
            "{} [{}]",
            s.priority,
            s.params
                .iter()
                .map(|p| format!(
                    "{}={}",
                    p.key,
                    match &p.value {
                        crate::wire::rdata::SvcParamValue::Name(n) => n.to_lower().as_string(),
                        crate::wire::rdata::SvcParamValue::Raw(v) => hex(v),
                    }
                ))
                .collect::<Vec<_>>()
                .join(",")
        ),
        RData::Unknown(t, data) => format!("TYPE{t} {}", hex(data)),
    }
}

fn print_section(label: &str, records: &[crate::wire::Record]) {
    if records.is_empty() {
        return;
    }
    println!(";; {label}:");
    let class = "IN";
    for r in records {
        println!(
            "{:<40} {:>6}  {:<4} {:<8} {}",
            r.name_string(),
            r.ttl,
            class,
            type_name(r.rtype),
            fmt_rdata(&r.rdata)
        );
    }
}

/// Run `dnsec query <name> <qtype>` against the daemon socket.
pub fn run(socket: &str, name: &str, qtype_str: &str) -> ExitCode {
    let qt = match parse_qtype(qtype_str) {
        Some(qt) => qt,
        None => {
            eprintln!("dnsec: unknown query type '{qtype_str}'");
            return ExitCode::from(2);
        }
    };

    let mut client = Client::new(socket);
    let bytes = match client.query(name, qt) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("dnsec: query failed: {e}");
            return ExitCode::from(1);
        }
    };

    let msg = match Message::parse(&bytes) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("dnsec: could not parse daemon response: {e}");
            return ExitCode::from(1);
        }
    };

    let h = &msg.header;
    let class = "IN";
    println!(
        ";; {} {} {} -> {} (id {}, rd {}, ra {}, ad {})",
        msg.questions
            .first()
            .map(|q| q.qname_string())
            .unwrap_or_default(),
        type_name(qt),
        class,
        rcode_name(h.rcode),
        h.id,
        h.rd,
        h.ra,
        h.ad
    );
    print_section("ANSWER", &msg.answers);
    print_section("AUTHORITY", &msg.authority);
    print_section("ADDITIONAL", &msg.additional);

    if h.rcode == 0 && msg.answers.is_empty() {
        println!(";; (no answer records)");
    }
    ExitCode::SUCCESS
}
