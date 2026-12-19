//! Integration tests ported from the Go daemon's parser tests
//! (parse_test.go, quic_test.go) plus malformed-packet coverage
//! for every r37-r61 differential the parsers guard.

mod fixtures;

use nora_packet::*;
use std::collections::BTreeMap;
use std::net::IpAddr;

// ---------- builders ----------

fn dns_name_wire(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    if !name.is_empty() {
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out
}

fn build_dns_query(name: &str) -> Vec<u8> {
    build_dns_query_qtype(name, 1)
}

fn build_dns_query_qtype(name: &str, qtype: u16) -> Vec<u8> {
    let mut msg = vec![0u8; 12];
    msg[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
    msg[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD
    msg[4..6].copy_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&dns_name_wire(name));
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg
}

fn sn_ext(names: &[&str]) -> Vec<u8> {
    let mut entry = Vec::new();
    for name in names {
        entry.push(0u8);
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
    }
    let mut sn = (entry.len() as u16).to_be_bytes().to_vec();
    sn.extend_from_slice(&entry);
    let mut ext = vec![0u8, 0];
    ext.extend_from_slice(&(sn.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sn);
    ext
}

fn raw_ext(etype: u16, body: &[u8]) -> Vec<u8> {
    let mut ext = etype.to_be_bytes().to_vec();
    ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
    ext.extend_from_slice(body);
    ext
}

/// ClientHello handshake message with the given extension bytes.
fn client_hello(exts: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0); // session id
    body.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[1, 0]); // compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(exts);
    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    hs
}

fn tls_record(hs: &[u8]) -> Vec<u8> {
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(hs);
    rec
}

fn build_client_hello_record(sni: &str) -> Vec<u8> {
    tls_record(&client_hello(&sn_ext(&[sni])))
}

fn build_ipv4(proto: u8, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut trans = Vec::new();
    if proto == PROTO_UDP {
        trans.extend_from_slice(&sport.to_be_bytes());
        trans.extend_from_slice(&dport.to_be_bytes());
        trans.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        trans.extend_from_slice(&[0, 0]);
    } else {
        trans.extend_from_slice(&sport.to_be_bytes());
        trans.extend_from_slice(&dport.to_be_bytes());
        trans.extend_from_slice(&1000u32.to_be_bytes()); // seq
        trans.extend_from_slice(&[0; 4]); // ack
        trans.push(5 << 4);
        trans.extend_from_slice(&[0; 7]);
    }
    trans.extend_from_slice(payload);
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&((20 + trans.len()) as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
    pkt[16..20].copy_from_slice(&[223, 5, 5, 5]);
    pkt.extend_from_slice(&trans);
    pkt
}

fn build_ipv6(next: u8, body: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
    pkt[6] = next;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    pkt[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    pkt.extend_from_slice(body);
    pkt
}

fn udp_datagram(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    u
}

// ---------- IP layer ----------

#[test]
fn parse_packet_ipv4_udp_tcp() {
    let dns = build_dns_query("ads.example.com");
    let p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    let pi = parse_packet(&p).unwrap();
    assert!(pi.udp && pi.family == 4 && pi.dst_port == 53);
    assert_eq!(pi.src, "10.0.0.2".parse::<IpAddr>().unwrap());
    assert_eq!(parse_dns_query_name(pi.payload).unwrap(), "ads.example.com");

    let hello = build_client_hello_record("tracker.example.net");
    let p2 = build_ipv4(PROTO_TCP, 44000, 443, &hello);
    let pi2 = parse_packet(&p2).unwrap();
    assert!(pi2.tcp && pi2.dst_port == 443 && pi2.seq == 1000);
    assert_eq!(parse_tls_server_name(pi2.payload).unwrap(), "tracker.example.net");

    assert!(parse_packet(&[0x99, 0x00]).is_none());
    assert!(parse_packet(&[]).is_none());
}

#[test]
fn parse_packet_ipv4_malformed_total_and_frag() {
    let dns = build_dns_query("ads.example.com");
    // total < ihl (fix54r3 panic case)
    let mut p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    p[2..4].copy_from_slice(&10u16.to_be_bytes());
    assert!(parse_packet(&p).is_none());
    // total > captured
    let mut p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    p[2..4].copy_from_slice(&60000u16.to_be_bytes());
    assert!(parse_packet(&p).is_none());
    // total == 0: use captured length
    let mut p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    p[2..4].copy_from_slice(&0u16.to_be_bytes());
    assert!(parse_packet(&p).is_some());
    // trailing padding beyond total is trimmed
    let mut p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    let real = p.len();
    p.extend_from_slice(&[0xee; 10]);
    let pi = parse_packet(&p).unwrap();
    assert_eq!(pi.payload.len(), real - 28);
    // first fragment (MF): parses, flagged
    let mut p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    p[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    let pi = parse_packet(&p).unwrap();
    assert!(pi.frag);
    // non-first fragment: fail open
    let mut p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    p[6..8].copy_from_slice(&0x2001u16.to_be_bytes());
    assert!(parse_packet(&p).is_none());
    // ihl with options
    let mut p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    p[0] = 0x46;
    p.splice(20..20, [1, 1, 1, 0]);
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    assert_eq!(parse_packet(&p).unwrap().dst_port, 53);
    // ihl < 20
    let mut p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    p[0] = 0x44;
    assert!(parse_packet(&p).is_none());
    // TCP data offset too small / beyond packet
    let mut p = build_ipv4(PROTO_TCP, 44000, 443, b"hello");
    p[20 + 12] = 4 << 4;
    assert!(parse_packet(&p).is_none());
    let mut p = build_ipv4(PROTO_TCP, 44000, 443, b"hello");
    p[20 + 12] = 15 << 4;
    assert!(parse_packet(&p).is_none());
    // UDP header truncated
    let p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    assert!(parse_packet(&p[..24]).is_none());
}

#[test]
fn parse_packet_ipv6_ext_headers() {
    let dns = build_dns_query("ads.example.com");
    let udp = udp_datagram(53000, 53, &dns);
    // Hop-by-Hop then UDP
    let mut body = vec![PROTO_UDP, 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&udp);
    let pkt = build_ipv6(0, &body);
    let pi = parse_packet(&pkt).unwrap();
    assert!(pi.udp && pi.family == 6 && pi.dst_port == 53);
    assert_eq!(parse_dns_query_name(pi.payload).unwrap(), "ads.example.com");
    // Routing(43) -> DestOpts(60) -> AH(51, (1+2)*4=12) -> UDP
    let mut body = vec![60, 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&[51, 0, 0, 0, 0, 0, 0, 0]);
    body.extend_from_slice(&[PROTO_UDP, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    body.extend_from_slice(&udp);
    assert_eq!(parse_packet(&build_ipv6(43, &body)).unwrap().dst_port, 53);
    // Fragment first (offset 0, M=1): parses flagged
    let mut body = vec![PROTO_UDP, 0, 0, 1, 0, 0, 0, 1];
    body.extend_from_slice(&udp);
    let pkt = build_ipv6(44, &body);
    let pi = parse_packet(&pkt).unwrap();
    assert!(pi.frag && pi.udp);
    // Fragment non-first (offset 1): fail open
    let mut body = vec![PROTO_UDP, 0, 0, 8, 0, 0, 0, 1];
    body.extend_from_slice(&udp);
    assert!(parse_packet(&build_ipv6(44, &body)).is_none());
    // ESP: fail open
    assert!(parse_packet(&build_ipv6(50, &udp)).is_none());
    // Ext header overrunning body
    assert!(parse_packet(&build_ipv6(0, &[PROTO_UDP, 10, 0, 0])).is_none());
    // plen trims trailing bytes
    let mut pkt = build_ipv6(PROTO_UDP, &udp);
    pkt.extend_from_slice(&[0xee; 8]);
    let pi = parse_packet(&pkt).unwrap();
    assert_eq!(pi.payload.len(), dns.len());
}

// ---------- DNS query ----------

#[test]
fn dns_query_names() {
    for name in ["ads.example.com", "a.b.tracker.net", "example.org"] {
        assert_eq!(parse_dns_query_name(&build_dns_query(name)).unwrap(), name);
    }
    assert!(parse_dns_query_name(&[1, 2, 3]).is_none());
    assert!(parse_dns_query_name(&[0u8; 12]).is_none()); // qd=0
    // uppercase normalised
    assert_eq!(
        parse_dns_query_name(&build_dns_query("ADS.Example.COM")).unwrap(),
        "ads.example.com"
    );
    // wildcard label kept
    assert_eq!(
        parse_dns_query_name(&build_dns_query("*.ads.example.com")).unwrap(),
        "*.ads.example.com"
    );
    // star elsewhere invalidates that question only
    assert!(parse_dns_query_name(&build_dns_query("ads.*.example.com")).is_none());
    assert!(parse_dns_query_name(&build_dns_query("a*.example.com")).is_none());
    // forged names rejected (stats-file injection)
    for name in ["ads.exa mple.com", "ads.exa\nmple.com", ".ads.example.com"] {
        assert!(parse_dns_query_name(&build_dns_query(name)).is_none(), "{name:?}");
    }
    assert!(valid_parsed_name("ads.example.com"));
    assert!(valid_parsed_name("xn--fiqs8s.example"));
    assert!(!valid_parsed_name(""));
    assert!(!valid_parsed_name("bad name"));
    assert!(!valid_parsed_name("a..b"));
    assert!(!valid_parsed_name(&"a".repeat(254)));
}

#[test]
fn dns_query_multi_question_differentials() {
    // Two questions
    let mut msg = build_dns_query("ads.example.com");
    msg[4..6].copy_from_slice(&2u16.to_be_bytes());
    msg.extend_from_slice(&dns_name_wire("tracker.example.net"));
    msg.extend_from_slice(&[0, 1, 0, 1]);
    assert_eq!(
        parse_dns_query_names(&msg),
        vec!["ads.example.com", "tracker.example.net"]
    );
    // Invalid first question skipped, second still judged (r37)
    let mut msg = build_dns_query("bad name.example.com");
    msg[4..6].copy_from_slice(&2u16.to_be_bytes());
    msg.extend_from_slice(&dns_name_wire("tracker.example.net"));
    msg.extend_from_slice(&[0, 1, 0, 1]);
    assert_eq!(parse_dns_query_names(&msg), vec!["tracker.example.net"]);
    // Broken (truncated) second question: first kept
    let mut msg = build_dns_query("ads.example.com");
    msg[4..6].copy_from_slice(&2u16.to_be_bytes());
    msg.extend_from_slice(&[10, b'a', b'b']);
    assert_eq!(parse_dns_query_names(&msg), vec!["ads.example.com"]);
    // Complete name, truncated QTYPE/QCLASS tail: still returned (r50)
    let msg = build_dns_query("ads.example.com");
    let msg = &msg[..msg.len() - 3];
    assert_eq!(parse_dns_query_names(msg), vec!["ads.example.com"]);
    // Compression pointer in QNAME to a name parked later (r50)
    let mut msg = vec![0u8; 12];
    msg[4..6].copy_from_slice(&1u16.to_be_bytes());
    let ptr_at = 12 + 2 + 4;
    msg.extend_from_slice(&[0xc0, ptr_at as u8]);
    msg.extend_from_slice(&[0, 1, 0, 1]);
    msg.extend_from_slice(&dns_name_wire("parked.example.com"));
    assert_eq!(parse_dns_query_names(&msg), vec!["parked.example.com"]);
    // Pointer loop: broken, nothing collected, no hang
    let mut msg = vec![0u8; 12];
    msg[4..6].copy_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    assert!(parse_dns_query_names(&msg).is_empty());
    // QDCOUNT cap 64
    let mut msg = vec![0u8; 12];
    msg[4..6].copy_from_slice(&100u16.to_be_bytes());
    for i in 0..100 {
        msg.extend_from_slice(&dns_name_wire(&format!("q{i}.example.com")));
        msg.extend_from_slice(&[0, 1, 0, 1]);
    }
    assert_eq!(parse_dns_query_names(&msg).len(), 64);
    // each() early stop
    let mut seen = Vec::new();
    parse_dns_query_names_each(&msg, |n| {
        seen.push(n.to_string());
        seen.len() < 2
    });
    assert_eq!(seen.len(), 2);
    // 127 one-char labels (253 chars) legal; 128 broken
    let name127 = vec!["a"; 127].join(".");
    assert_eq!(parse_dns_query_name(&build_dns_query(&name127)).unwrap(), name127);
    let name128 = vec!["a"; 128].join(".");
    assert!(parse_dns_query_name(&build_dns_query(&name128)).is_none());
    // label >63 structural break
    let mut msg = vec![0u8; 12];
    msg[4..6].copy_from_slice(&1u16.to_be_bytes());
    msg.push(64);
    msg.extend_from_slice(&[b'a'; 64]);
    msg.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert!(parse_dns_query_names(&msg).is_empty());
    // dot inside label creating empty label rejected, single dot
    // inside label without empty part is kept (Go semantics)
    let mut msg = vec![0u8; 12];
    msg[4..6].copy_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&[3, b'a', b'.', b'b', 0, 0, 1, 0, 1]);
    assert_eq!(parse_dns_query_names(&msg), vec!["a.b"]);
    let mut msg = vec![0u8; 12];
    msg[4..6].copy_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&[2, b'a', b'.', 0, 0, 1, 0, 1]);
    assert!(parse_dns_query_names(&msg).is_empty());
}

#[test]
fn dns_tcp_frames() {
    let raw = build_dns_query("ads.example.com");
    let raw2 = build_dns_query("tracker.example.net");
    let mut framed = (raw.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&raw);
    framed.extend_from_slice(&(raw2.len() as u16).to_be_bytes());
    framed.extend_from_slice(&raw2);
    assert_eq!(parse_dns_query_name(strip_tcp_frame(&framed)).unwrap(), "ads.example.com");
    let frames = split_tcp_frames(&framed);
    assert_eq!(frames.len(), 2);
    assert_eq!(parse_dns_query_name(frames[1]).unwrap(), "tracker.example.net");
    // zero-length frame prefix does not fail-open the rest (r61)
    let mut z = vec![0, 0];
    z.extend_from_slice(&framed);
    assert_eq!(split_tcp_frames(&z).len(), 2);
    // incomplete trailing frame dropped
    let mut inc = framed.clone();
    inc.extend_from_slice(&[0, 100, 1, 2, 3]);
    assert_eq!(split_tcp_frames(&inc).len(), 2);
    assert!(split_tcp_frames(&[0, 100, 1]).is_empty());
    assert_eq!(strip_tcp_frame(&[0, 100, 1]), &[0, 100, 1]);
    // frame cap 16
    let mut many = Vec::new();
    for _ in 0..20 {
        many.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        many.extend_from_slice(&raw);
    }
    assert_eq!(split_tcp_frames(&many).len(), 16);
}

// ---------- DNS response / CNAME / SVCB ----------

struct RespBuilder {
    msg: Vec<u8>,
    an: u16,
    ns: u16,
    ar: u16,
}

impl RespBuilder {
    fn new(qname: &str, qtype: u16) -> Self {
        let mut msg = vec![0u8; 12];
        msg[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        msg[2..4].copy_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA
        msg[4..6].copy_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&dns_name_wire(qname));
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        RespBuilder { msg, an: 0, ns: 0, ar: 0 }
    }
    fn rr(&mut self, section: u8, owner: &[u8], rtype: u16, rdata: &[u8]) {
        self.msg.extend_from_slice(owner);
        self.msg.extend_from_slice(&rtype.to_be_bytes());
        self.msg.extend_from_slice(&1u16.to_be_bytes());
        self.msg.extend_from_slice(&300u32.to_be_bytes());
        self.msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        self.msg.extend_from_slice(rdata);
        match section {
            0 => self.an += 1,
            1 => self.ns += 1,
            _ => self.ar += 1,
        }
    }
    fn build(mut self) -> Vec<u8> {
        self.msg[6..8].copy_from_slice(&self.an.to_be_bytes());
        self.msg[8..10].copy_from_slice(&self.ns.to_be_bytes());
        self.msg[10..12].copy_from_slice(&self.ar.to_be_bytes());
        self.msg
    }
}

const PTR_QNAME: &[u8] = &[0xc0, 0x0c]; // compression pointer to question name

#[test]
fn dns_response_cname_chain() {
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_CNAME, &dns_name_wire("cdn.tracker.net"));
    b.rr(0, &dns_name_wire("cdn.tracker.net"), DNS_TYPE_A, &[1, 2, 3, 4]);
    let r = parse_dns_response(&b.build()).unwrap();
    assert_eq!(r.qnames, vec!["www.example.com"]);
    assert_eq!(r.qtypes, vec![1]);
    assert_eq!(r.targets.len(), 1);
    assert_eq!(r.targets[0].kind, ChainKind::Cname);
    assert_eq!(r.targets[0].owner, "www.example.com");
    assert_eq!(r.targets[0].name, "cdn.tracker.net");
    assert_eq!(r.addrs, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
    // A-only answer: fast path, no targets
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_A, &[5, 6, 7, 8]);
    let r = parse_dns_response(&b.build()).unwrap();
    assert!(r.targets.is_empty() && r.addrs.len() == 1);
    // AAAA
    let mut b = RespBuilder::new("www.example.com", 28);
    b.rr(0, PTR_QNAME, DNS_TYPE_AAAA, &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let r = parse_dns_response(&b.build()).unwrap();
    assert_eq!(r.addrs, vec!["2001:db8::1".parse::<IpAddr>().unwrap()]);
    // wrong rdlen A ignored, not malformed
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_A, &[1, 2, 3]);
    let r = parse_dns_response(&b.build()).unwrap();
    assert!(r.addrs.is_empty());
}

#[test]
fn dns_response_svcb_https() {
    // ServiceMode priority=1, TargetName=svc.tracker.net, alpn param
    let mut rdata = 1u16.to_be_bytes().to_vec();
    rdata.extend_from_slice(&dns_name_wire("svc.tracker.net"));
    rdata.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']); // alpn=h2
    let mut b = RespBuilder::new("www.example.com", DNS_TYPE_HTTPS);
    b.rr(0, PTR_QNAME, DNS_TYPE_HTTPS, &rdata);
    let r = parse_dns_response(&b.build()).unwrap();
    assert_eq!(r.targets.len(), 1);
    assert_eq!(r.targets[0].kind, ChainKind::Svcb);
    assert_eq!(r.targets[0].name, "svc.tracker.net");
    // AliasMode priority=0
    let mut rdata = 0u16.to_be_bytes().to_vec();
    rdata.extend_from_slice(&dns_name_wire("alias.tracker.net"));
    let mut b = RespBuilder::new("www.example.com", DNS_TYPE_SVCB);
    b.rr(0, PTR_QNAME, DNS_TYPE_SVCB, &rdata);
    assert_eq!(parse_dns_response(&b.build()).unwrap().targets[0].name, "alias.tracker.net");
    // TargetName="." -> owner itself
    let mut rdata = 1u16.to_be_bytes().to_vec();
    rdata.push(0);
    let mut b = RespBuilder::new("www.example.com", DNS_TYPE_HTTPS);
    b.rr(0, PTR_QNAME, DNS_TYPE_HTTPS, &rdata);
    let r = parse_dns_response(&b.build()).unwrap();
    assert_eq!(r.targets[0].name, "www.example.com");
    // rdlen < 3 malformed
    let mut b = RespBuilder::new("www.example.com", DNS_TYPE_HTTPS);
    b.rr(0, PTR_QNAME, DNS_TYPE_HTTPS, &[0, 1]);
    assert!(parse_dns_response(&b.build()).is_none());
}

#[test]
fn dns_response_https_ech_public_name_and_hints_r189() {
    // ECHConfig: config_id=1 kem=0x0020 pk=[0xaa;4]
    // suites=[0x0001,0x0001] max_name=0 public=ech.tracker.net
    let mut cfg = vec![1u8, 0x00, 0x20, 0, 4, 0xaa, 0xaa, 0xaa, 0xaa];
    cfg.extend_from_slice(&[0, 4, 0, 1, 0, 1, 0]);
    cfg.push(15);
    cfg.extend_from_slice(b"ech.tracker.net");
    cfg.extend_from_slice(&[0, 0]);
    let mut ech_list = ((4 + cfg.len()) as u16).to_be_bytes().to_vec();
    ech_list.extend_from_slice(&0xfe0du16.to_be_bytes());
    ech_list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
    ech_list.extend_from_slice(&cfg);
    let mut rdata = 1u16.to_be_bytes().to_vec();
    rdata.push(0); // TargetName "."
    // ipv4hint=9.9.9.9 (key4), ech (key5), ipv6hint (key6)
    rdata.extend_from_slice(&[0, 4, 0, 4, 9, 9, 9, 9]);
    rdata.extend_from_slice(&5u16.to_be_bytes());
    rdata.extend_from_slice(&(ech_list.len() as u16).to_be_bytes());
    rdata.extend_from_slice(&ech_list);
    rdata.extend_from_slice(&[0, 6, 0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let mut b = RespBuilder::new("www.example.com", DNS_TYPE_HTTPS);
    b.rr(0, PTR_QNAME, DNS_TYPE_HTTPS, &rdata);
    let r = parse_dns_response(&b.build()).unwrap();
    assert!(r.targets.iter().any(|t| t.kind == ChainKind::Ech && t.name == "ech.tracker.net"), "{:?}", r.targets);
    assert!(r.addrs.contains(&"9.9.9.9".parse::<IpAddr>().unwrap()));
    assert!(r.addrs.contains(&"2001:db8::2".parse::<IpAddr>().unwrap()));
    // 坏 ech 参数不拖垮整响应
    let mut rdata = 1u16.to_be_bytes().to_vec();
    rdata.push(0);
    rdata.extend_from_slice(&[0, 5, 0, 3, 0xff, 0xff, 0xff]);
    let mut b = RespBuilder::new("www.example.com", DNS_TYPE_HTTPS);
    b.rr(0, PTR_QNAME, DNS_TYPE_HTTPS, &rdata);
    let r = parse_dns_response(&b.build()).unwrap();
    assert!(!r.targets.iter().any(|t| t.kind == ChainKind::Ech));
}

#[test]
fn dns_response_reachability_r61() {
    // Parked records under unrelated owner: neither target nor
    // addr counts.
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_A, &[1, 1, 1, 1]);
    b.rr(2, &dns_name_wire("unrelated.example.org"), DNS_TYPE_CNAME, &dns_name_wire("ads.tracker.net"));
    b.rr(2, &dns_name_wire("ads.tracker.net"), DNS_TYPE_A, &[6, 6, 6, 6]);
    let r = parse_dns_response(&b.build()).unwrap();
    assert!(r.targets.is_empty(), "{:?}", r.targets);
    assert_eq!(r.addrs, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
    // Two-hop chain reachable through intermediate target
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_CNAME, &dns_name_wire("mid.example.net"));
    b.rr(0, &dns_name_wire("mid.example.net"), DNS_TYPE_CNAME, &dns_name_wire("ads.tracker.net"));
    b.rr(0, &dns_name_wire("ads.tracker.net"), DNS_TYPE_A, &[2, 2, 2, 2]);
    let r = parse_dns_response(&b.build()).unwrap();
    assert_eq!(r.targets.len(), 2);
    assert_eq!(r.addrs.len(), 1);
    // DNAME at parent rewrites suffix
    let mut b = RespBuilder::new("a.b.example.com", 1);
    b.rr(1, &dns_name_wire("b.example.com"), DNS_TYPE_DNAME, &dns_name_wire("c.tracker.net"));
    b.rr(0, &dns_name_wire("a.c.tracker.net"), DNS_TYPE_A, &[3, 3, 3, 3]);
    let r = parse_dns_response(&b.build()).unwrap();
    assert_eq!(r.targets.len(), 1);
    assert!(r.targets[0].dname);
    assert_eq!(r.addrs, vec!["3.3.3.3".parse::<IpAddr>().unwrap()]);
}

#[test]
fn dns_response_malformed_fail_open() {
    // QR=0 query is not a response
    assert!(parse_dns_response(&build_dns_query("www.example.com")).is_none());
    assert!(parse_dns_response(&[0u8; 11]).is_none());
    // absurd counts
    let mut msg = build_dns_query("www.example.com");
    msg[2] |= 0x80;
    msg[6..8].copy_from_slice(&300u16.to_be_bytes());
    assert!(parse_dns_response(&msg).is_none());
    let mut msg = build_dns_query("www.example.com");
    msg[2] |= 0x80;
    msg[4..6].copy_from_slice(&65u16.to_be_bytes());
    assert!(parse_dns_response(&msg).is_none());
    // rdlen overrun
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_A, &[1, 2, 3, 4]);
    let mut msg = b.build();
    msg.truncate(msg.len() - 2);
    assert!(parse_dns_response(&msg).is_none());
    // CNAME target root -> malformed
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_CNAME, &[0]);
    assert!(parse_dns_response(&b.build()).is_none());
    // compression pointer loop in owner
    let mut b = RespBuilder::new("www.example.com", 1);
    let loop_at = b.msg.len();
    b.rr(0, &[0xc0, loop_at as u8], DNS_TYPE_A, &[1, 2, 3, 4]);
    assert!(parse_dns_response(&b.build()).is_none());
    // read_dns_name root vs malformed
    assert_eq!(read_dns_name(&[0], 0), Some((String::new(), 1)));
    assert_eq!(read_dns_name(&[3, b'a'], 0), None);
    assert_eq!(read_dns_name(&[1, b'a', 0], 0), Some(("a".to_string(), 3)));
}

#[test]
fn nxdomain_crafting() {
    let dns = build_dns_query("ads.example.com");
    let p = build_ipv4(PROTO_UDP, 53000, 53, &dns);
    let pi = parse_packet(&p).unwrap();
    let resp = build_nxdomain_response(&p, &pi).unwrap();
    let rpi = parse_packet(&resp).unwrap();
    assert_eq!(rpi.src, pi.dst);
    assert_eq!(rpi.dst, pi.src);
    assert_eq!(rpi.src_port, 53);
    assert_eq!(rpi.dst_port, 53000);
    let m = rpi.payload;
    assert_eq!(&m[0..2], &0x1234u16.to_be_bytes());
    let flags = u16::from_be_bytes([m[2], m[3]]);
    assert_eq!(flags & 0x8000, 0x8000); // QR
    assert_eq!(flags & 0x000f, 3); // NXDOMAIN
    assert_eq!(flags & 0x0080, 0x0080); // RA
    assert_eq!(parse_dns_query_name(m).unwrap(), "ads.example.com");
    // IPv6
    let udp = udp_datagram(53000, 5353, &dns);
    let p6 = build_ipv6(PROTO_UDP, &udp);
    let pi6 = parse_packet(&p6).unwrap();
    let resp6 = build_nxdomain_response(&p6, &pi6).unwrap();
    let rpi6 = parse_packet(&resp6).unwrap();
    assert_eq!(rpi6.src_port, 5353);
    assert_ne!(&resp6[46..48], &[0, 0]); // UDP checksum set
    // TCP / wrong port rejected
    let pt = build_ipv4(PROTO_TCP, 53000, 53, &dns);
    let pit = parse_packet(&pt).unwrap();
    assert!(build_nxdomain_response(&pt, &pit).is_none());
    let pw = build_ipv4(PROTO_UDP, 53000, 9999, &dns);
    let piw = parse_packet(&pw).unwrap();
    assert!(build_nxdomain_response(&pw, &piw).is_none());
    assert_eq!(dns_question_len(&dns, 1), Some(dns.len() - 12));
    assert_eq!(dns_question_len(&dns, 0), None);
    assert_eq!(dns_question_len(&dns, 17), None);
}

// ---------- TLS SNI ----------

#[test]
fn tls_sni_basic_states() {
    let rec = build_client_hello_record("tracker.example.net");
    assert_eq!(parse_tls_server_name(&rec).unwrap(), "tracker.example.net");
    let (name, st) = parse_tls_server_name_state(&rec[..rec.len() - 5]);
    assert_eq!(st, SniState::NeedMore);
    assert!(name.is_empty());
    assert!(parse_tls_server_name(b"GET / HTTP/1.1\r\n\r\n").is_none());
    assert_eq!(parse_tls_server_name_state(b"GET /").1, SniState::None);
    assert_eq!(parse_tls_server_name_state(b"").1, SniState::NeedMore);
    assert_eq!(parse_tls_server_name_state(&[0x16, 0x03]).1, SniState::NeedMore);
    assert_eq!(parse_tls_server_name_state(&[0x17, 0x03]).1, SniState::None);
    // complete hello, no SNI extension
    let rec = tls_record(&client_hello(&raw_ext(43, &[2, 3, 4])));
    assert_eq!(parse_tls_server_name_state(&rec).1, SniState::None);
    // uppercase + trailing dot + wildcard + port differentials
    for (wire, want) in [
        ("ADS.Example.COM", "ads.example.com"),
        ("ads.example.com.", "ads.example.com"),
        ("ads.example.com...", "ads.example.com"),
        ("*.ads.example.com", "ads.example.com"),
        ("ads.example.com:443", "ads.example.com"),
    ] {
        assert_eq!(
            parse_tls_server_name(&build_client_hello_record(wire)).unwrap(),
            want,
            "{wire}"
        );
    }
    // invalid names unusable
    for wire in ["bad name.com", ".ads.example.com", "ads..example.com", "ads.example.com:abc"] {
        assert!(parse_tls_server_name(&build_client_hello_record(wire)).is_none(), "{wire}");
    }
}

#[test]
fn tls_sni_ech_and_differentials() {
    // ECH after server_name: outer name kept, state Ech
    let mut exts = sn_ext(&["public.example.com"]);
    exts.extend_from_slice(&raw_ext(ECH_EXTENSION_TYPE, &[0, 1, 2, 3]));
    let (cands, st) = parse_tls_server_names_state(&tls_record(&client_hello(&exts)));
    assert_eq!(st, SniState::Ech);
    assert_eq!(cands.first, "public.example.com");
    // ECH before server_name
    let mut exts = raw_ext(ECH_EXTENSION_TYPE, &[0, 1, 2, 3]);
    exts.extend_from_slice(&sn_ext(&["public.example.com"]));
    assert_eq!(parse_tls_server_names_state(&tls_record(&client_hello(&exts))).1, SniState::Ech);
    // duplicate server_name extensions: both candidates (r49)
    let mut exts = sn_ext(&["allowed.example.com"]);
    exts.extend_from_slice(&sn_ext(&["ads.tracker.net"]));
    let (cands, st) = parse_tls_server_names_state(&tls_record(&client_hello(&exts)));
    assert_eq!(st, SniState::Found);
    assert_eq!(cands.iter().collect::<Vec<_>>(), vec!["allowed.example.com", "ads.tracker.net"]);
    // multiple entries, invalid first hides nothing
    let (cands, _) = parse_tls_server_names_state(&tls_record(&client_hello(&sn_ext(&[
        "bad name.com",
        "ads.tracker.net",
    ]))));
    assert_eq!(cands.first, "ads.tracker.net");
    // duplicate same name deduped; candidate cap 8
    let names: Vec<String> = (0..12).map(|i| format!("n{i}.example.com")).collect();
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    let (cands, _) = parse_tls_server_names_state(&tls_record(&client_hello(&sn_ext(&refs))));
    assert_eq!(cands.iter().count(), 8);
    // malformed extension tail keeps name already read (r48)
    let mut exts = sn_ext(&["ads.example.com"]);
    exts.extend_from_slice(&[0, 43, 0xff, 0xff, 1, 2]);
    let (cands, st) = parse_tls_server_names_state(&tls_record(&client_hello(&exts)));
    assert_eq!((cands.first.as_str(), st), ("ads.example.com", SniState::Found));
    // extension block overclaims in complete hello: clamp (r49)
    let mut hs = client_hello(&sn_ext(&["ads.example.com"]));
    let ext_len_at = hs.len() - sn_ext(&["ads.example.com"]).len() - 2;
    hs[ext_len_at..ext_len_at + 2].copy_from_slice(&0xffffu16.to_be_bytes());
    assert_eq!(parse_tls_server_name(&tls_record(&hs)).unwrap(), "ads.example.com");
}

#[test]
fn tls_sni_multi_record_and_second_hello() {
    let hs = client_hello(&sn_ext(&["split.example.com"]));
    let half = hs.len() / 2;
    // split across two records
    let mut buf = tls_record(&hs[..half]);
    buf.extend_from_slice(&tls_record(&hs[half..]));
    assert_eq!(parse_tls_server_name(&buf).unwrap(), "split.example.com");
    // CCS record interleaved (r49)
    let mut buf = tls_record(&hs[..half]);
    buf.extend_from_slice(&[0x14, 0x03, 0x03, 0, 1, 1]);
    buf.extend_from_slice(&tls_record(&hs[half..]));
    assert_eq!(parse_tls_server_name(&buf).unwrap(), "split.example.com");
    // first record alone: NeedMore
    assert_eq!(parse_tls_server_name_state(&tls_record(&hs[..half])).1, SniState::NeedMore);
    // second complete ClientHello in same flight contributes (r50)
    let mut buf = build_client_hello_record("allowed.example.com");
    buf.extend_from_slice(&build_client_hello_record("ads.tracker.net"));
    let (cands, st) = parse_tls_server_names_state(&buf);
    assert_eq!(st, SniState::Found);
    assert_eq!(cands.iter().collect::<Vec<_>>(), vec!["allowed.example.com", "ads.tracker.net"]);
    // oversized record length: None, not NeedMore
    let mut rec = build_client_hello_record("ads.example.com");
    rec[3..5].copy_from_slice(&20000u16.to_be_bytes());
    assert_eq!(parse_tls_server_name_state(&rec).1, SniState::None);
}

// ---------- HTTP Host ----------

#[test]
fn http_host_basic() {
    let req = b"GET /x HTTP/1.1\r\nHost: Ads.Example.COM:8080\r\nUser-Agent: t\r\n\r\n";
    assert_eq!(parse_http_host(req).unwrap(), "ads.example.com");
    assert!(parse_http_host(b"garbage in garbage out").is_none());
    assert_eq!(parse_http_host_state(b"GET /x HTTP/1.1\r\n").1, HttpHostState::NeedMore);
    assert_eq!(parse_http_host_state(b"GET").1, HttpHostState::NeedMore);
    assert_eq!(parse_http_host_state(b"XYZ / HTTP/1.1\r\n\r\n").1, HttpHostState::None);
    // complete headers, no host
    assert_eq!(
        parse_http_host_state(b"GET /x HTTP/1.1\r\nUser-Agent: t\r\n\r\n").1,
        HttpHostState::None
    );
    // HTTP/0.9 style + Host
    assert_eq!(
        parse_http_host(b"GET /x\r\nHost: ads.example.com\r\n\r\n").unwrap(),
        "ads.example.com"
    );
    // TAB separator, whitespace before colon, obs-fold, lowercase method
    assert_eq!(
        parse_http_host(b"get\t/x\tHTTP/1.1\r\nHost : ads.example.com\r\n\r\n").unwrap(),
        "ads.example.com"
    );
    assert_eq!(
        parse_http_host(b"GET /x HTTP/1.1\r\nHost:\r\n ads.example.com\r\n\r\n").unwrap(),
        "ads.example.com"
    );
    // userinfo-shaped and wildcard hosts
    assert_eq!(
        parse_http_host(b"GET /x HTTP/1.1\r\nHost: x@ads.example.com\r\n\r\n").unwrap(),
        "ads.example.com"
    );
    assert_eq!(
        parse_http_host(b"GET /x HTTP/1.1\r\nHost: *.ads.example.com.\r\n\r\n").unwrap(),
        "ads.example.com"
    );
    // WebDAV method
    assert_eq!(
        parse_http_host(b"PROPFIND /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n").unwrap(),
        "ads.example.com"
    );
    assert!(looks_http_prefix(b"GE"));
    assert!(looks_http_prefix(b"get /x"));
    // r191 通用 token: XYZ 是合法方法形态 (可能分段到达)
    assert!(looks_http_prefix(b"XYZ"));
    assert!(!looks_http_prefix(b""));
    assert!(!looks_http_prefix(b"SSH-2.0-OpenSSH_9.6\r\n"));
    assert!(!looks_http_prefix(b"\x00\x01\x02"));
}

#[test]
fn http_host_differentials() {
    // absolute-form authority AND Host both judged (r49)
    let req = b"GET http://ads.tracker.net/x HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n";
    let (cands, st) = parse_http_hosts_state(req);
    assert_eq!(st, HttpHostState::Found);
    assert_eq!(cands.iter().collect::<Vec<_>>(), vec!["ads.tracker.net", "allowed.example.com"]);
    // CONNECT authority-form
    let req = b"CONNECT ads.tracker.net:443 HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n";
    let (cands, _) = parse_http_hosts_state(req);
    assert_eq!(cands.iter().collect::<Vec<_>>(), vec!["ads.tracker.net", "allowed.example.com"]);
    // duplicate Host headers
    let req = b"GET /x HTTP/1.1\r\nHost: allowed.example.com\r\nHost: ads.tracker.net\r\n\r\n";
    let (cands, _) = parse_http_hosts_state(req);
    assert_eq!(cands.iter().collect::<Vec<_>>(), vec!["allowed.example.com", "ads.tracker.net"]);
    // absolute-form with userinfo + long scheme
    let req = b"GET websocket://user@ads.tracker.net:8443/x HTTP/1.1\r\n\r\n";
    assert_eq!(parse_http_host(req).unwrap(), "ads.tracker.net");
    // pipelined second request (r50)
    let req = b"GET /a HTTP/1.1\r\nHost: allowed.example.com\r\nContent-Length: 3\r\n\r\nabcGET /b HTTP/1.1\r\nHost: ads.tracker.net\r\n\r\n";
    let (cands, _) = parse_http_hosts_state(req);
    assert_eq!(cands.iter().collect::<Vec<_>>(), vec!["allowed.example.com", "ads.tracker.net"]);
    // chunked body not scanned
    let req = b"POST /a HTTP/1.1\r\nHost: allowed.example.com\r\nTransfer-Encoding: chunked\r\n\r\nGET /b HTTP/1.1\r\nHost: ads.tracker.net\r\n\r\n";
    let (cands, _) = parse_http_hosts_state(req);
    assert_eq!(cands.iter().collect::<Vec<_>>(), vec!["allowed.example.com"]);
    // pipelined without version token not judged as request
    let req = b"POST /a HTTP/1.1\r\nHost: allowed.example.com\r\nContent-Length: 0\r\n\r\nGET /b\r\nHost: ads.tracker.net\r\n\r\n";
    let (cands, _) = parse_http_hosts_state(req);
    assert_eq!(cands.iter().collect::<Vec<_>>(), vec!["allowed.example.com"]);
    // incomplete headers: NeedMore with candidates riding along
    let req = b"GET http://ads.tracker.net/x HTTP/1.1\r\nUser-Agent: t\r\n";
    let (cands, st) = parse_http_hosts_state(req);
    assert_eq!(st, HttpHostState::NeedMore);
    assert_eq!(cands.first, "ads.tracker.net");
    // >8KB head forces decision on collected candidates
    let mut req = b"GET /x HTTP/1.1\r\nHost: ads.example.com\r\nX-Pad: ".to_vec();
    req.extend_from_slice(&vec![b'a'; 9000]);
    let (cands, st) = parse_http_hosts_state(&req);
    assert_eq!((cands.first.as_str(), st), ("ads.example.com", HttpHostState::Found));
}

// ---------- QUIC ----------

#[test]
fn quic_initial_fixtures() {
    // OpenSSL-generated fixtures (see fixtures.rs provenance).
    let (sni, err) = parse_initial_sni(&fixtures::unhex(fixtures::V1_PN4));
    assert_eq!((sni.as_str(), err), ("ads.example.com", None));
    let (sni, err) = parse_initial_sni(&fixtures::unhex(fixtures::V1_PN1));
    assert_eq!((sni.as_str(), err), ("tracker.example.net", None));
    let (sni, err) = parse_initial_sni(&fixtures::unhex(fixtures::V2));
    assert_eq!((sni.as_str(), err), ("v2.example.org", None));
    let (sni, err) = parse_initial_sni(&fixtures::unhex(fixtures::ACK));
    assert_eq!((sni.as_str(), err), ("ack.example.com", None));
    // ECH: outer name + Ech error / Ech outcome
    let pkt = fixtures::unhex(fixtures::ECH);
    let (sni, err) = parse_initial_sni(&pkt);
    assert_eq!((sni.as_str(), err), ("public.example.com", Some(QuicError::Ech)));
    match parse_initial_crypto_all(&pkt) {
        QuicParse::Ech { candidates, segs } => {
            assert_eq!(candidates.first, "public.example.com");
            assert!(!segs.is_empty());
        }
        other => panic!("want Ech, got {other:?}"),
    }
    // ClientHello split across two coalesced Initials
    let mut pkt = fixtures::unhex(fixtures::SPLIT_A);
    pkt.extend_from_slice(&fixtures::unhex(fixtures::SPLIT_B));
    let (sni, err) = parse_initial_sni(&pkt);
    assert_eq!((sni.as_str(), err), ("ads.example.com", None));
    // First half alone: NoSni with segments for reassembly
    match parse_initial_crypto_all(&fixtures::unhex(fixtures::SPLIT_A)) {
        QuicParse::NoSni { segs } => {
            assert!(!segs.is_empty());
            let assembled = assemble_crypto(&segs, crypto_max_end(&segs));
            assert!(!client_hello_complete(&assembled));
        }
        other => panic!("want NoSni, got {other:?}"),
    }
}

#[test]
fn quic_rejects_and_kinds() {
    assert_eq!(parse_initial_sni(&[]).1, Some(QuicError::Short));
    assert_eq!(parse_initial_sni(&[0xc0]).1, Some(QuicError::Short));
    assert_eq!(parse_initial_sni(&[0x00, 0, 0, 0, 1]).1, Some(QuicError::NotQuic));
    // version negotiation (ver=0)
    let mut vn = vec![0xc0, 0, 0, 0, 0, 8];
    vn.extend_from_slice(&[1; 8]);
    vn.push(0);
    assert_eq!(parse_initial_sni(&vn).1, Some(QuicError::BadVersion));
    // unknown version
    let mut pkt = fixtures::unhex(fixtures::V1_PN4);
    pkt[4] = 0x02;
    assert_eq!(parse_initial_sni(&pkt).1, Some(QuicError::BadVersion));
    // tampered ciphertext
    let mut pkt = fixtures::unhex(fixtures::V1_PN4);
    let last = pkt.len() - 1;
    pkt[last] ^= 0xff;
    assert_eq!(parse_initial_sni(&pkt).1, Some(QuicError::DecryptFail));
    // truncated Initial
    let pkt = fixtures::unhex(fixtures::V1_PN4);
    assert!(parse_initial_sni(&pkt[..40]).1.is_some());
    // datagram kinds: Initial present
    assert_eq!(quic_datagram_kinds(&pkt), (true, false));
    // fake 0-RTT (v1 type 1) coalesced before Initial
    let mut zrtt = vec![0xd0, 0, 0, 0, 1, 8];
    zrtt.extend_from_slice(&[1; 8]);
    zrtt.push(0); // scid len
    zrtt.push(4); // length
    zrtt.extend_from_slice(&[0xaa; 4]);
    assert_eq!(quic_datagram_kinds(&zrtt), (false, true));
    let mut both = zrtt.clone();
    both.extend_from_slice(&pkt);
    assert_eq!(quic_datagram_kinds(&both), (true, true));
    // ...and the Initial behind 0-RTT still parses (r37 skip)
    assert_eq!(parse_initial_sni(&both).0, "ads.example.com");
    // Retry (v1 type 3): neither initial nor 0-RTT
    let mut retry = vec![0xf0, 0, 0, 0, 1, 8];
    retry.extend_from_slice(&[1; 8]);
    retry.push(0);
    retry.extend_from_slice(&[0xbb; 20]);
    assert_eq!(quic_datagram_kinds(&retry), (false, false));
    // short header / garbage
    assert_eq!(quic_datagram_kinds(&[0x40, 1, 2, 3]), (false, false));
    assert_eq!(quic_is_initial(1, 0), (true, false));
    assert_eq!(quic_is_initial(1, 3), (false, true));
    assert_eq!(quic_is_initial(QUIC_V2_VERSION, 1), (true, false));
    assert_eq!(quic_is_initial(QUIC_V2_VERSION, 0), (false, true));
    // varint
    assert_eq!(read_varint(&[0x00]), Ok((0, 1)));
    assert_eq!(read_varint(&[0x3f]), Ok((63, 1)));
    assert_eq!(read_varint(&[0x40, 0x40]), Ok((64, 2)));
    assert_eq!(read_varint(&[0x80, 0x00, 0x01, 0x00]), Ok((256, 4)));
    assert_eq!(read_varint(&[]), Err(QuicError::Short));
    assert_eq!(read_varint(&[0x80, 0x00]), Err(QuicError::Short));
}

#[test]
fn quic_crypto_merge_first_wins() {
    let mut dst: CryptoSegs = BTreeMap::from([(0, b"hello".to_vec())]);
    let src: CryptoSegs = BTreeMap::from([(3, b"LOworld".to_vec())]);
    merge_crypto_segs(&mut dst, &src);
    // overlapping bytes keep first copy; only uncovered tail added
    assert_eq!(assemble_crypto(&dst, crypto_max_end(&dst)), b"helloworld");
    // gap: prefix stops at gap
    let segs: CryptoSegs = BTreeMap::from([(0, b"ab".to_vec()), (5, b"cd".to_vec())]);
    assert_eq!(assemble_crypto(&segs, crypto_max_end(&segs)), b"ab");
    // absurd max_end / empty
    assert!(assemble_crypto(&segs, 70000).is_empty());
    assert!(assemble_crypto(&CryptoSegs::new(), 0).is_empty());
    // client_hello_complete
    let hs = client_hello(&sn_ext(&["ads.example.com"]));
    assert!(client_hello_complete(&hs));
    assert!(!client_hello_complete(&hs[..hs.len() - 1]));
    assert!(!client_hello_complete(&[0x02, 0, 0, 0]));
}

// ---------- fresh / DoT ----------

fn pkt_info<'a>(dst_port: u16, payload: &'a [u8]) -> PktInfo<'a> {
    PktInfo {
        family: 4,
        proto: PROTO_TCP,
        src: "10.0.0.2".parse().unwrap(),
        dst: "1.2.3.4".parse().unwrap(),
        src_port: 44000,
        dst_port,
        seq: 0,
        payload,
        tcp: true,
        udp: false,
        frag: false,
    }
}

#[test]
fn fresh_and_dot() {
    assert!(is_dot_port(853) && is_dot_port(784) && !is_dot_port(443));
    assert!(is_sni_port(443) && is_sni_port(80) && !is_sni_port(853));
    assert!(is_https_port(8443) && !is_https_port(80));
    // DoT ClientHello judged by SNI
    let hello = build_client_hello_record("dns.example.com");
    let fp = fresh_parse(&pkt_info(853, &hello));
    assert_eq!(fp.kind, FreshKind::Got);
    assert_eq!(fp.candidates.first, "dns.example.com");
    let (cands, st) = parse_dot_sni(&hello);
    assert_eq!((cands.first.as_str(), st), ("dns.example.com", SniState::Found));
    // plain HTTP on 853/784 not judged
    let http = b"GET /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n";
    assert_eq!(fresh_parse(&pkt_info(853, http)).kind, FreshKind::NoName);
    assert_eq!(fresh_parse(&pkt_info(784, http)).kind, FreshKind::NoName);
    // HTTP on 80 judged
    let fp = fresh_parse(&pkt_info(80, http));
    assert_eq!((fp.kind, fp.candidates.first.as_str()), (FreshKind::Got, "ads.example.com"));
    // split ClientHello: NeedMore + incomplete
    let fp = fresh_parse(&pkt_info(443, &hello[..20]));
    assert_eq!((fp.kind, fp.incomplete), (FreshKind::NeedMore, true));
    assert!(fresh_incomplete_start(&pkt_info(443, &hello[..20])));
    // split record header
    assert!(fresh_incomplete_start(&pkt_info(443, &[0x16, 0x03])));
    // encrypted mid-stream record: not incomplete
    let appdata = [0x17, 0x03, 0x03, 0, 5, 1, 2, 3, 4, 5];
    let fp = fresh_parse(&pkt_info(443, &appdata));
    assert_eq!((fp.kind, fp.incomplete), (FreshKind::NoName, false));
    // ECH kind
    let mut exts = sn_ext(&["public.example.com"]);
    exts.extend_from_slice(&raw_ext(ECH_EXTENSION_TYPE, &[0]));
    let rec = tls_record(&client_hello(&exts));
    let (cands, ech, got) = fresh_candidates(&pkt_info(443, &rec));
    assert!(ech && got && cands.first == "public.example.com");
    // empty payload
    assert_eq!(fresh_parse(&pkt_info(443, &[])).kind, FreshKind::NoName);
}

// ---------- reassembly ----------

#[test]
fn dns_tcp_reassembly() {
    let raw = build_dns_query("ads.example.com");
    let mut framed = (raw.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&raw);
    let mut buf = DnsTcpBuffer::new();
    // split across segments, 1-byte first write
    let (frames, give_up) = buf.append(b"f", 100, &framed[..1], 0);
    assert!(frames.is_empty() && !give_up);
    let (frames, _) = buf.append(b"f", 101, &framed[1..10], 0);
    assert!(frames.is_empty());
    let (frames, _) = buf.append(b"f", 110, &framed[10..], 0);
    assert_eq!(frames.len(), 1);
    assert_eq!(parse_dns_query_name(&frames[0]).unwrap(), "ads.example.com");
    // pure retransmit ignored
    let seq = 100 + framed.len() as u32;
    let (frames, give_up) = buf.append(b"f", 100, &framed, 0);
    assert!(frames.is_empty() && !give_up);
    // pipelined second frame in one segment
    let raw2 = build_dns_query("tracker.example.net");
    let mut framed2 = (raw2.len() as u16).to_be_bytes().to_vec();
    framed2.extend_from_slice(&raw2);
    let mut both = framed2.clone();
    both.extend_from_slice(&framed2);
    let (frames, _) = buf.append(b"f", seq, &both, 0);
    assert_eq!(frames.len(), 2);
    // zero-length frame smuggling (r61)
    let mut buf = DnsTcpBuffer::new();
    let mut z = vec![0, 0];
    z.extend_from_slice(&framed);
    let (frames, _) = buf.append(b"f", 0, &z, 0);
    assert_eq!(frames.len(), 1);
    // sequence gap: give up, next segment fresh
    let mut buf = DnsTcpBuffer::new();
    buf.append(b"f", 100, &framed[..5], 0);
    let (frames, give_up) = buf.append(b"f", 200, &framed[5..], 0);
    assert!(frames.is_empty() && give_up);
    let (frames, give_up) = buf.append(b"f", 200, &framed, 0);
    assert_eq!(frames.len(), 1);
    assert!(!give_up);
    // expired entry: give up
    let mut buf = DnsTcpBuffer::new();
    buf.append(b"f", 0, &framed[..5], 0);
    let (_, give_up) = buf.append(b"f", 5, &framed[5..], 100);
    assert!(give_up);
    // over-cap frame skipped byte-counted, next frame judged
    let mut buf = DnsTcpBuffer::new();
    let big_len = 20000u16;
    let mut stream = big_len.to_be_bytes().to_vec();
    stream.extend_from_slice(&vec![0u8; big_len as usize]);
    stream.extend_from_slice(&framed);
    let (frames, _) = buf.append(b"f", 0, &stream[..100], 0);
    assert!(frames.is_empty());
    let (frames, _) = buf.append(b"f", 100, &stream[100..], 0);
    assert_eq!(frames.len(), 1);
    assert_eq!(parse_dns_query_name(&frames[0]).unwrap(), "ads.example.com");
    // overlap retransmit: only new tail consumed
    let mut buf = DnsTcpBuffer::new();
    buf.append(b"f", 0, &framed[..10], 0);
    let (frames, _) = buf.append(b"f", 5, &framed[5..], 0);
    assert_eq!(frames.len(), 1);
    // drop_flow: retransmit re-judged
    buf.drop_flow(b"f");
    let (frames, _) = buf.append(b"f", 0, &framed, 0);
    assert_eq!(frames.len(), 1);
}

#[test]
fn quic_probe_reassembly() {
    let hs = client_hello(&sn_ext(&["ads.example.com"]));
    let half = hs.len() / 2;
    let mut buf = QuicProbeBuffer::new();
    let segs_a: CryptoSegs = BTreeMap::from([(0, hs[..half].to_vec())]);
    let assembled = buf.add(b"f", &segs_a, 0);
    assert!(!client_hello_complete(&assembled));
    assert!(buf.has(b"f", 1));
    let segs_b: CryptoSegs = BTreeMap::from([(half as u64, hs[half..].to_vec())]);
    let assembled = buf.add(b"f", &segs_b, 1);
    assert!(client_hello_complete(&assembled));
    assert_eq!(
        sni_candidates_from_client_hello(&assembled).unwrap().first,
        "ads.example.com"
    );
    // first-received wins: repaint attempt ignored
    let evil = client_hello(&sn_ext(&["allowed.example.com"]));
    let segs_evil: CryptoSegs = BTreeMap::from([(0, evil)]);
    let assembled = buf.add(b"f", &segs_evil, 2);
    assert_eq!(
        sni_candidates_from_client_hello(&assembled).unwrap().first,
        "ads.example.com"
    );
    // expiry resets
    assert!(!buf.has(b"f", 100));
    let assembled = buf.add(b"f", &segs_b, 100);
    assert!(assembled.is_empty()); // only second half, prefix missing
    buf.sweep(1000);
    assert!(buf.is_empty());
}

// ---------- malformed-input robustness ----------

#[test]
fn parsers_never_panic_on_garbage() {
    // Deterministic LCG garbage + mutations/truncations of real
    // fixtures through every parser entry point.
    let mut state = 0x12345678u32;
    let mut rnd = move || {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        (state >> 24) as u8
    };
    let seeds: Vec<Vec<u8>> = vec![
        build_ipv4(PROTO_UDP, 53000, 53, &build_dns_query("ads.example.com")),
        build_ipv4(PROTO_TCP, 44000, 443, &build_client_hello_record("ads.example.com")),
        fixtures::unhex(fixtures::V1_PN4),
        b"GET http://ads.example.com/x HTTP/1.1\r\nHost: a.example.com\r\n\r\n".to_vec(),
    ];
    let mut dns_buf = DnsTcpBuffer::new();
    let mut quic_buf = QuicProbeBuffer::new();
    for round in 0..3000 {
        let mut buf: Vec<u8> = if round % 3 == 0 {
            (0..(rnd() as usize % 200)).map(|_| rnd()).collect()
        } else {
            let seed = &seeds[round % seeds.len()];
            let mut b = seed.clone();
            for _ in 0..(rnd() % 8) {
                if !b.is_empty() {
                    let i = rnd() as usize % b.len();
                    b[i] = rnd();
                }
            }
            if rnd() % 2 == 0 && !b.is_empty() {
                b.truncate(rnd() as usize % b.len());
            }
            b
        };
        if buf.is_empty() {
            buf.push(rnd());
        }
        let _ = parse_packet(&buf);
        if let Some(pi) = parse_packet(&buf) {
            let _ = fresh_parse(&pi);
            let _ = build_nxdomain_response(&buf, &pi);
        }
        let _ = parse_dns_query_names(&buf);
        let _ = parse_dns_response(&buf);
        let _ = split_tcp_frames(&buf);
        let _ = parse_tls_server_names_state(&buf);
        let _ = parse_http_hosts_state(&buf);
        let _ = parse_initial_crypto_all(&buf);
        let _ = quic_datagram_kinds(&buf);
        let _ = sni_candidates_from_client_hello(&buf);
        let _ = dns_buf.append(b"g", round as u32, &buf, round as u64 % 50);
        if let Some(segs) = parse_initial_crypto_all(&buf).segs() {
            let segs = segs.clone();
            let _ = quic_buf.add(b"g", &segs, round as u64 % 50);
        }
    }
}

#[test]
fn tcp_probe_reassembly() {
    let hello = build_client_hello_record("split.example.com");
    let mut buf = TcpProbeBuffer::new();
    let (data, give_up) = buf.append_flow(b"f", 1000, &hello[..30], true, 0);
    assert!(!give_up && data.len() == 30);
    assert_eq!(parse_tls_server_name_state(&data).1, SniState::NeedMore);
    // retransmit of first segment ignored
    let (data, _) = buf.append_flow(b"f", 1000, &hello[..30], true, 0);
    assert_eq!(data.len(), 30);
    // overlapping segment appends only new tail
    let (data, give_up) = buf.append_flow(b"f", 1020, &hello[20..], true, 0);
    assert!(!give_up);
    assert_eq!(parse_tls_server_name(&data).unwrap(), "split.example.com");
    assert!(buf.has(b"f", 1));
    // gap: give up (entry survives, Go semantics)
    let mut buf = TcpProbeBuffer::new();
    buf.append_flow(b"f", 1000, &hello[..30], true, 0);
    let (data, give_up) = buf.append_flow(b"f", 2000, &hello[30..], true, 0);
    assert!(give_up && data.is_empty());
    // expired entry: give up and drop
    let (_, give_up) = buf.append_flow(b"f", 1030, &hello[30..], true, 100);
    assert!(give_up);
    assert!(!buf.has(b"f", 100));
    // legacy arrival-order mode ignores sequence
    let mut buf = TcpProbeBuffer::new();
    buf.append_flow(b"f", 9999, &hello[..30], false, 0);
    let (data, give_up) = buf.append_flow(b"f", 1, &hello[30..], false, 0);
    assert!(!give_up);
    assert_eq!(parse_tls_server_name(&data).unwrap(), "split.example.com");
    // cap at PROBE_MAX_BYTES
    let mut buf = TcpProbeBuffer::new();
    let (data, _) = buf.append_flow(b"f", 0, &vec![0x16u8; 20000], true, 0);
    assert_eq!(data.len(), PROBE_MAX_BYTES);
}

// ---------- r191 补漏 ----------

fn ech_config(version: u16, public_name: &str) -> Vec<u8> {
    let mut cfg = vec![1u8, 0x00, 0x20, 0, 4, 0xaa, 0xaa, 0xaa, 0xaa];
    cfg.extend_from_slice(&[0, 4, 0, 1, 0, 1, 0]);
    cfg.push(public_name.len() as u8);
    cfg.extend_from_slice(public_name.as_bytes());
    cfg.extend_from_slice(&[0, 0]);
    let mut entry = version.to_be_bytes().to_vec();
    entry.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
    entry.extend_from_slice(&cfg);
    entry
}

fn ech_list(entries: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = entries.iter().flatten().copied().collect();
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

#[test]
fn dns_response_partial_parse_r191() {
    // CNAME 已收集 + 尾部 rdlen 超界 RR: 保留照判, 不整包丢
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_CNAME, &dns_name_wire("ads.tracker.net"));
    b.rr(0, &dns_name_wire("ads.tracker.net"), DNS_TYPE_A, &[1, 2, 3, 4]);
    let mut msg = b.build();
    msg.truncate(msg.len() - 2); // 末条 A rdlen 超界
    let r = parse_dns_response(&msg).unwrap();
    assert_eq!(r.targets.len(), 1);
    assert_eq!(r.targets[0].name, "ads.tracker.net");
    // 坏 RR 在中间 (CNAME 目标 root) 跳过, 后面的好 CNAME 照判
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_CNAME, &[0]);
    b.rr(0, PTR_QNAME, DNS_TYPE_CNAME, &dns_name_wire("ads.tracker.net"));
    let r = parse_dns_response(&b.build()).unwrap();
    assert_eq!(r.targets.len(), 1);
    assert_eq!(r.targets[0].name, "ads.tracker.net");
    // owner 非法字符 (空格) 的 RR 跳过, 后面的照判
    let mut b2 = RespBuilder::new("www.example.com", 1);
    b2.rr(0, &[3, b'b', b' ', b'd', 0], DNS_TYPE_A, &[9, 9, 9, 9]);
    b2.rr(0, PTR_QNAME, DNS_TYPE_CNAME, &dns_name_wire("ads.tracker.net"));
    let r = parse_dns_response(&b2.build()).unwrap();
    assert_eq!(r.targets.len(), 1);
    assert!(r.addrs.is_empty());
    // 计数超限 (an=300): 前 256 条照判, CNAME 在首条保留
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_CNAME, &dns_name_wire("ads.tracker.net"));
    for _ in 0..299 {
        b.rr(0, &dns_name_wire("ads.tracker.net"), DNS_TYPE_A, &[1, 2, 3, 4]);
    }
    let r = parse_dns_response(&b.build()).unwrap();
    assert_eq!(r.targets.len(), 1);
    assert_eq!(r.targets[0].name, "ads.tracker.net");
    assert!(!r.addrs.is_empty());
    // qd=65: 问题收集钳 64, RR 区仍定位得到
    let mut msg = vec![0u8; 12];
    msg[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    msg[4..6].copy_from_slice(&65u16.to_be_bytes());
    msg[6..8].copy_from_slice(&1u16.to_be_bytes());
    for i in 0..65 {
        msg.extend_from_slice(&dns_name_wire(&format!("q{i}.example.com")));
        msg.extend_from_slice(&[0, 1, 0, 1]);
    }
    msg.extend_from_slice(PTR_QNAME);
    msg.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&300u32.to_be_bytes());
    let target = dns_name_wire("ads.tracker.net");
    msg.extend_from_slice(&(target.len() as u16).to_be_bytes());
    msg.extend_from_slice(&target);
    let r = parse_dns_response(&msg).unwrap();
    assert_eq!(r.qnames.len(), 64);
    assert_eq!(r.targets.len(), 1);
    assert_eq!(r.targets[0].name, "ads.tracker.net");
    // SVCB ech= 已收集 + 坏尾 RR: ECH 目标保留
    let mut rdata = 1u16.to_be_bytes().to_vec();
    rdata.push(0);
    let list = ech_list(&[ech_config(0xfe0d, "ech.tracker.net")]);
    rdata.extend_from_slice(&5u16.to_be_bytes());
    rdata.extend_from_slice(&(list.len() as u16).to_be_bytes());
    rdata.extend_from_slice(&list);
    let mut b = RespBuilder::new("www.example.com", DNS_TYPE_HTTPS);
    b.rr(0, PTR_QNAME, DNS_TYPE_HTTPS, &rdata);
    b.rr(0, PTR_QNAME, DNS_TYPE_A, &[1, 2, 3, 4]);
    let mut msg = b.build();
    msg.truncate(msg.len() - 3);
    let r = parse_dns_response(&msg).unwrap();
    assert!(r.targets.iter().any(|t| t.kind == ChainKind::Ech && t.name == "ech.tracker.net"));
    // SVCB TargetName 非法: ech 参数照提取
    let mut rdata = 1u16.to_be_bytes().to_vec();
    rdata.extend_from_slice(&[3, b'b', b' ', b'd', 0]);
    rdata.extend_from_slice(&5u16.to_be_bytes());
    rdata.extend_from_slice(&(list.len() as u16).to_be_bytes());
    rdata.extend_from_slice(&list);
    let mut b = RespBuilder::new("www.example.com", DNS_TYPE_HTTPS);
    b.rr(0, PTR_QNAME, DNS_TYPE_HTTPS, &rdata);
    let r = parse_dns_response(&b.build()).unwrap();
    assert!(r.targets.iter().any(|t| t.kind == ChainKind::Ech && t.name == "ech.tracker.net"));
}

#[test]
fn ech_legacy_ext_and_config_versions_r191() {
    // TLS 旧草案 ext 0xffce 按 ECH
    let mut exts = sn_ext(&["public.example.com"]);
    exts.extend_from_slice(&raw_ext(ECH_LEGACY_EXTENSION_TYPE, &[0, 1, 2, 3]));
    let (cands, st) = parse_tls_server_names_state(&tls_record(&client_hello(&exts)));
    assert_eq!(st, SniState::Ech);
    assert_eq!(cands.first, "public.example.com");
    // QUIC ClientHello 同口径
    let (cands, err) = sni_candidates_from_client_hello_ech(&client_hello(&exts));
    assert_eq!(err, Some(QuicError::Ech));
    assert_eq!(cands.first, "public.example.com");
    // ech_public_names 多版本 + 坏条跳过保留已读
    let bad_name = ech_config(0xfe0d, "bad name!");
    let list = ech_list(&[
        ech_config(0xfe0c, "old.tracker.net"),
        bad_name,
        ech_config(0xfe0d, "new.tracker.net"),
        ech_config(0x1234, "unknown.tracker.net"),
    ]);
    assert_eq!(
        ech_public_names(&list),
        vec!["old.tracker.net", "new.tracker.net"]
    );
    // public_name 放宽: 尾点/大写/单标签/下划线/非 ASCII
    let list = ech_list(&[
        ech_config(0xfe0d, "ECH.Tracker.NET."),
        ech_config(0xfe0d, "localhost"),
        ech_config(0xfe0d, "_ech.tracker.net"),
        ech_config(0xfe0d, "bücher.example"),
    ]);
    assert_eq!(
        ech_public_names(&list),
        vec![
            "ech.tracker.net",
            "localhost",
            "_ech.tracker.net",
            "xn--bcher-kva.example"
        ]
    );
    // 末条 len 超界: public_name 已完整落入则抢救, 前条保留
    let mut list = ech_list(&[ech_config(0xfe0d, "first.tracker.net")]);
    let mut tail = ech_config(0xfe0d, "tail.tracker.net");
    tail.truncate(tail.len() - 2); // 砍掉 ext 尾, len 字段超界
    // 重写 list_len 含 tail
    let body_len = (list.len() - 2 + tail.len()) as u16;
    list[0..2].copy_from_slice(&body_len.to_be_bytes());
    list.extend_from_slice(&tail);
    assert_eq!(
        ech_public_names(&list),
        vec!["first.tracker.net", "tail.tracker.net"]
    );
}

#[test]
fn http_generic_method_and_h2c_r191() {
    // 表外 token 方法 + 合法版本照判
    for req in [
        &b"FOOBAR /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"[..],
        b"X-CUSTOM_1! /x HTTP/1.0\r\nHost: ads.example.com\r\n\r\n",
        b"m-SEARCH /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n",
        b"FOOBAR http://ads.tracker.net/x HTTP/1.1\r\n\r\n",
    ] {
        let (cands, st) = parse_http_hosts_state(req);
        assert_eq!(st, HttpHostState::Found, "{req:?}");
        assert!(cands.first.contains("ads."), "{req:?} -> {cands:?}");
    }
    // 表外方法无版本 (同形协议) 不认 HTTP
    assert_eq!(
        parse_http_host_state(b"EHLO mail.example.com\r\n\r\n").1,
        HttpHostState::None
    );
    assert_eq!(
        parse_http_host_state(b"FOOBAR /x XYZ/1.1\r\nHost: ads.example.com\r\n\r\n").1,
        HttpHostState::None
    );
    // 非 token 方法不认
    assert_eq!(
        parse_http_host_state(b"FOO@BAR /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n").1,
        HttpHostState::None
    );
    // 版本未到齐: NeedMore 不钉
    assert_eq!(parse_http_host_state(b"FOOBAR /x HT").1, HttpHostState::NeedMore);
    assert_eq!(parse_http_host_state(b"FOOBAR /x ").1, HttpHostState::NeedMore);
    assert_eq!(parse_http_host_state(b"FOOBAR").1, HttpHostState::NeedMore);
    assert!(looks_http_prefix(b"FOOBAR /x HTTP/1.1"));
    // h2c 前奏: NeedMore + 标记, 不可钉 allow
    let mut h2c = H2C_PREFACE.to_vec();
    h2c.extend_from_slice(&[0, 0, 4, 4, 0, 0, 0, 0, 0]); // SETTINGS 帧头形
    assert!(is_h2c_preface(&h2c));
    assert!(looks_http_prefix(&h2c));
    let (cands, st) = parse_http_hosts_state(&h2c);
    assert_eq!(st, HttpHostState::NeedMore);
    assert_eq!(cands.first, H2C_PREFACE_MARKER);
    // 前奏分段到达
    assert_eq!(parse_http_hosts_state(&H2C_PREFACE[..10]).1, HttpHostState::NeedMore);
    assert!(looks_http_prefix(&H2C_PREFACE[..10]));
    // fresh: NeedMore + incomplete + 标记带回
    let fp = fresh_parse(&pkt_info(80, &h2c));
    assert_eq!(fp.kind, FreshKind::NeedMore);
    assert!(fp.incomplete);
    assert_eq!(fp.candidates.first, H2C_PREFACE_MARKER);
    // PRI 普通方法 (非前奏) 带版本照判 Host
    assert_eq!(
        parse_http_host(b"PRI /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n").unwrap(),
        "ads.example.com"
    );
}

#[test]
fn non_ascii_names_punycode_r191() {
    // SNI
    assert_eq!(
        parse_tls_server_name(&build_client_hello_record("bücher.example")).unwrap(),
        "xn--bcher-kva.example"
    );
    assert_eq!(
        parse_tls_server_name(&build_client_hello_record("中文.example")).unwrap(),
        "xn--fiq228c.example"
    );
    // Host (含全角点)
    assert_eq!(
        parse_http_host("GET /x HTTP/1.1\r\nHost: 广告.example\r\n\r\n".as_bytes()).unwrap(),
        "xn--4rr70v.example"
    );
    assert_eq!(
        parse_http_host("GET /x HTTP/1.1\r\nHost: ads。example.com\r\n\r\n".as_bytes()).unwrap(),
        "ads.example.com"
    );
    // DNS 查询原始 UTF-8 标签
    assert_eq!(
        parse_dns_query_name(&build_dns_query("bücher.example")).unwrap(),
        "xn--bcher-kva.example"
    );
    assert_eq!(
        parse_dns_query_name(&build_dns_query("*.中文.example")).unwrap(),
        "*.xn--fiq228c.example"
    );
    // DNS 响应 CNAME 目标 UTF-8
    let mut b = RespBuilder::new("www.example.com", 1);
    b.rr(0, PTR_QNAME, DNS_TYPE_CNAME, &dns_name_wire("广告.tracker.net"));
    let r = parse_dns_response(&b.build()).unwrap();
    assert_eq!(r.targets[0].name, "xn--4rr70v.tracker.net");
    // 非法非 ASCII (空格混入) 仍拒绝
    assert!(parse_tls_server_name(&build_client_hello_record("bad name.example")).is_none());
    assert!(parse_dns_query_name(&build_dns_query("bad name.example")).is_none());
}
