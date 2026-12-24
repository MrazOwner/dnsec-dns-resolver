use criterion::{black_box, criterion_group, criterion_main, Criterion};
use dnsec::wire::question::qclass;
use dnsec::wire::rdata::option_code;
use dnsec::wire::{rtype, Header, Message, Name};

fn push_ptr(out: &mut Vec<u8>, offset: usize) {
    out.push(0xC0 | ((offset >> 8) as u8 & 0x3F));
    out.push((offset & 0xFF) as u8);
}

fn nm(s: &str) -> Name {
    Name::from_string(s).unwrap()
}

fn push_txt(out: &mut Vec<u8>, s: &str) {
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

/// Realistic large response (~600 bytes): header + question + two-hop CNAME
/// chain (www.roblox.com -> edge -> cdn) + 12 A / 6 AAAA + HTTPS whose alias
/// rdata is a compression pointer + TXT + OPT with a CLIENT_SUBNET option.
fn large_response() -> Vec<u8> {
    let mut msg = Vec::new();
    Header {
        id: 0x1234,
        qr: true,
        rd: true,
        ra: true,
        qdcount: 1,
        ancount: 21, // 2 CNAME + 12 A + 6 AAAA + HTTPS + TXT
        arcount: 1,
        ..Header::default()
    }
    .write(&mut msg);

    let qoff = msg.len();
    nm("www.roblox.com").write(&mut msg);
    msg.extend_from_slice(&rtype::A.to_be_bytes());
    msg.extend_from_slice(&qclass::IN.to_be_bytes());

    for target in ["edge.roblox.com", "cdn.roblox.com"] {
        push_ptr(&mut msg, qoff);
        msg.extend_from_slice(&rtype::CNAME.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        nm(target).write(&mut rdata);
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.append(&mut rdata);
    }

    for i in 0..12u8 {
        push_ptr(&mut msg, qoff);
        msg.extend_from_slice(&rtype::A.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&60u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[93, 184, 216, i]);
    }

    for i in 0..6u8 {
        push_ptr(&mut msg, qoff);
        msg.extend_from_slice(&rtype::AAAA.to_be_bytes());
        msg.extend_from_slice(&qclass::IN.to_be_bytes());
        msg.extend_from_slice(&60u32.to_be_bytes());
        msg.extend_from_slice(&16u16.to_be_bytes());
        msg.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, i, 0, 0, 1]);
    }

    // HTTPS: alias parameter value is a compression pointer to the question
    // name (pointer-containing rdata), plus raw ipv6hint and alpn params.
    push_ptr(&mut msg, qoff);
    msg.extend_from_slice(&rtype::HTTPS.to_be_bytes());
    msg.extend_from_slice(&qclass::IN.to_be_bytes());
    msg.extend_from_slice(&300u32.to_be_bytes());
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&1u16.to_be_bytes()); // priority
    rdata.extend_from_slice(&1u16.to_be_bytes()); // key = alias
    rdata.extend_from_slice(&2u16.to_be_bytes()); // value = 2-byte pointer
    push_ptr(&mut rdata, qoff);
    rdata.extend_from_slice(&3u16.to_be_bytes()); // key = ipv6hint
    rdata.extend_from_slice(&16u16.to_be_bytes());
    rdata.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0xbb, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    rdata.extend_from_slice(&2u16.to_be_bytes()); // key = alpn
    rdata.extend_from_slice(&10u16.to_be_bytes());
    rdata.extend_from_slice(b"\x02h2\x08http/1.1");
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.append(&mut rdata);

    push_ptr(&mut msg, qoff);
    msg.extend_from_slice(&rtype::TXT.to_be_bytes());
    msg.extend_from_slice(&qclass::IN.to_be_bytes());
    msg.extend_from_slice(&300u32.to_be_bytes());
    let mut rdata = Vec::new();
    push_txt(&mut rdata, "v=spf1 include:_spf.roblox.com ~all");
    push_txt(&mut rdata, "second realistic txt string value here");
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.append(&mut rdata);

    // OPT: bufsize 1232, DO bit set, one CLIENT_SUBNET option.
    msg.push(0);
    msg.extend_from_slice(&rtype::OPT.to_be_bytes());
    msg.extend_from_slice(&1232u16.to_be_bytes());
    msg.extend_from_slice(&0x8000_0000u32.to_be_bytes());
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&option_code::CLIENT_SUBNET.to_be_bytes());
    rdata.extend_from_slice(&4u16.to_be_bytes());
    rdata.extend_from_slice(&[0x2a, 0x00, 0x18, 0x00]);
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.append(&mut rdata);

    msg
}

fn bench_wire(c: &mut Criterion) {
    let fixture = large_response();
    let parsed = Message::parse(&fixture).unwrap();

    let mut group = c.benchmark_group("wire");
    group.bench_function("parse", |b| {
        b.iter(|| Message::parse(black_box(&fixture)).unwrap());
    });
    group.bench_function("serialize_to_bytes", |b| {
        b.iter(|| black_box(&parsed).to_bytes());
    });
    group.bench_function("serialize_compressed", |b| {
        b.iter(|| black_box(&parsed).to_bytes_compressed());
    });
    group.bench_function("truncate_udp_512", |b| {
        b.iter(|| dnsec::server::handler::truncate_udp_datagram(black_box(&fixture), 512));
    });
    group.bench_function("truncate_udp_1232", |b| {
        b.iter(|| dnsec::server::handler::truncate_udp_datagram(black_box(&fixture), 1232));
    });
    group.finish();
}

criterion_group!(benches, bench_wire);
criterion_main!(benches);
