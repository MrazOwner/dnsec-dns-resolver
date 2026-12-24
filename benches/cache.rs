use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use dnsec::cache::{Cache, CacheKey, TRANSPORT_UDP};
use dnsec::config::{Config, UpstreamConfig};
use dnsec::server::handler::{handle_query, ClientInfo};
use dnsec::server::{State, Transport};
use dnsec::wire::question::qclass;
use dnsec::wire::rdata::{rtype, ARecord, AaaaRecord, Cname, SvcFieldData, SvcParam, SvcParamValue, Txt};
use dnsec::wire::{response_for, Edns, Header, Message, Name, Question, RData, Record};

fn nm(s: &str) -> Name {
    Name::from_string(s).unwrap()
}

/// Realistic ~760-byte serialized response used as the cache payload.
fn payload() -> Vec<u8> {
    let mut answers = vec![Record::new(
        nm("www.roblox.com"),
        rtype::CNAME,
        qclass::IN,
        300,
        RData::Cname(Cname(nm("edge.roblox.com"))),
    )];
    for i in 0..10u8 {
        answers.push(Record::new(
            nm("cdn.roblox.com"),
            rtype::A,
            qclass::IN,
            60,
            RData::A(ARecord(vec![93, 184, 216, i])),
        ));
    }
    for i in 0..5u8 {
        answers.push(Record::new(
            nm("cdn.roblox.com"),
            rtype::AAAA,
            qclass::IN,
            60,
            RData::AAAA(AaaaRecord(vec![
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, i, 0, 0, 1,
            ])),
        ));
    }
    answers.push(Record::new(
        nm("cdn.roblox.com"),
        rtype::HTTPS,
        qclass::IN,
        300,
        RData::Https(SvcFieldData {
            priority: 1,
            params: vec![
                SvcParam {
                    key: 1,
                    value: SvcParamValue::Name(nm("edge.roblox.com")),
                },
                SvcParam {
                    key: 2,
                    value: SvcParamValue::Raw(b"\x02h2\x08http/1.1".to_vec()),
                },
            ],
            trailing: Vec::new(),
        }),
    ));
    answers.push(Record::new(
        nm("cdn.roblox.com"),
        rtype::TXT,
        qclass::IN,
        300,
        RData::Txt(Txt(vec![
            b"v=spf1 include:_spf.roblox.com ~all".to_vec(),
            b"second realistic txt string value here".to_vec(),
        ])),
    ));

    Message {
        header: Header {
            id: 0x1234,
            qr: true,
            rd: true,
            ra: true,
            qdcount: 1,
            ancount: answers.len() as u16,
            ..Header::default()
        },
        questions: vec![Question::new(nm("www.roblox.com"), rtype::A, qclass::IN)],
        answers,
        authority: Vec::new(),
        additional: vec![Record::new(
            Name::root(),
            rtype::OPT,
            1232,
            0x8000_0000,
            RData::Opt(Edns::default()),
        )],
    }
    .to_bytes()
}

fn bench_cache(c: &mut Criterion) {
    let payload = payload();
    let cache = Cache::default();
    let key = CacheKey::new("www.roblox.com", rtype::A, true, 1232, TRANSPORT_UDP);
    cache.insert(key.clone(), payload.clone(), 300, true);
    let miss_key = CacheKey::new("www.missing.example", rtype::A, true, 1232, TRANSPORT_UDP);

    let mut group = c.benchmark_group("cache");
    group.bench_function("get_hit", |b| {
        b.iter(|| cache.get(black_box(&key)));
    });
    group.bench_function("get_miss", |b| {
        b.iter(|| cache.get(black_box(&miss_key)));
    });
    // Cycle through 256 distinct keys so most iterations take the
    // new-entry insert path (LRU push + map insert), not the replace path.
    let pool: Vec<CacheKey> = (0..256)
        .map(|i| {
            CacheKey::new(
                format!("host{i}.roblox.com"),
                rtype::A,
                true,
                1232,
                TRANSPORT_UDP,
            )
        })
        .collect();
    group.bench_function("insert", |b| {
        let mut i = 0usize;
        b.iter(|| {
            let k = pool[i % pool.len()].clone();
            i += 1;
            cache.insert(k, payload.clone(), 300, true);
        });
    });
    group.finish();
}

/// Full query pipeline against a stubbed UDP upstream: every iteration is a
/// cache miss (cache cleared first), so the bench covers parse -> rate limit
/// -> blocklist -> cache miss -> upstream round trip -> anti-spoof -> cache
/// store -> truncate -> serialize.
fn bench_handle_query(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let sock = rt.block_on(tokio::net::UdpSocket::bind("127.0.0.1:0")).unwrap();
    let addr = sock.local_addr().unwrap();

    // Stub upstream: echo the question back with a small fixed answer set.
    let responder = rt.spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Ok(q) = Message::parse(&buf[..n]) else {
                continue;
            };
            let mut resp = response_for(&q);
            let qname = q.question().unwrap().name.clone();
            resp.answers.push(Record::new(
                qname,
                rtype::CNAME,
                qclass::IN,
                300,
                RData::Cname(Cname(nm("edge.roblox.com"))),
            ));
            resp.answers.push(Record::new(
                nm("edge.roblox.com"),
                rtype::A,
                qclass::IN,
                60,
                RData::A(ARecord(vec![93, 184, 216, 1])),
            ));
            let out = resp.to_bytes_compressed();
            let _ = sock.send_to(&out, peer).await;
        }
    });

    let mut cfg = Config::default();
    cfg.upstream.push(UpstreamConfig {
        name: "stub".into(),
        url: format!("udp://{addr}"),
        weight: 1,
        pin: None,
    });
    cfg.security.rate_limit_rps = 10_000_000;
    cfg.security.rate_limit_burst = 10_000_000;
    let state = Arc::new(State::new(cfg).unwrap());

    // 64 distinct query names, each with an OPT record (bufsize 1232).
    let queries: Arc<Vec<Vec<u8>>> = Arc::new(
        (0..64)
            .map(|i| {
                let mut msg = Vec::new();
                Header {
                    id: 0x1000 + i,
                    rd: true,
                    qdcount: 1,
                    arcount: 1,
                    ..Header::default()
                }
                .write(&mut msg);
                nm(&format!("bench{i}.roblox.com")).write(&mut msg);
                msg.extend_from_slice(&rtype::A.to_be_bytes());
                msg.extend_from_slice(&qclass::IN.to_be_bytes());
                msg.push(0); // OPT root owner
                msg.extend_from_slice(&rtype::OPT.to_be_bytes());
                msg.extend_from_slice(&1232u16.to_be_bytes());
                msg.extend_from_slice(&0u32.to_be_bytes());
                msg.extend_from_slice(&0u16.to_be_bytes());
                msg
            })
            .collect(),
    );
    let counter = Arc::new(AtomicUsize::new(0));
    let client = ClientInfo {
        addr: "127.0.0.1:0".parse().unwrap(),
        transport: Transport::Udp,
    };

    c.bench_function("handler/handle_query", |b| {
        b.to_async(&rt).iter({
            let queries = queries.clone();
            let state = state.clone();
            let counter = counter.clone();
            move || {
                let state = state.clone();
                let n = counter.fetch_add(1, Ordering::Relaxed);
                let wire = queries[n % queries.len()].clone();
                async move {
                    // Force the cold (upstream) path on every iteration.
                    state.cache.clear();
                    let out = handle_query(state, client, &wire).await;
                    black_box(out.unwrap())
                }
            }
        });
    });

    responder.abort();
}

criterion_group!(benches, bench_cache, bench_handle_query);
criterion_main!(benches);
