//! Packet handlers: DNS / SNI / QUIC / DNSResp. Port of Go main.go
//! handlers + dnsresp.go.
use crate::daemon::{flow_key, packet_uid, verdict, verdict_decided, verdict_quic, Daemon};
use crate::nfqueue::{Attribute, Queue};
use crate::rules::{is_dot_port, is_plain_http_port, is_sni_port, QUEUE_DNS, QUEUE_DNS_RESP, QUEUE_QUIC, QUEUE_SNI};
use crate::stats::Layer;
use nora_adblock_engine::{AppRuleMode, Switches};
use nora_packet::{
    build_nxdomain_response, client_hello_complete, fresh_parse, parse_dns_query_names_each,
    parse_dns_response, parse_http_hosts_state, parse_initial_crypto_all, parse_packet,
    parse_tls_server_names_state, quic_datagram_kinds, sni_candidates_from_client_hello_ech,
    Candidates, FreshKind, HttpHostState, PktInfo, QuicError, QuicParse, SniState,
};

fn is_multicast(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_multicast(),
        std::net::IpAddr::V6(v6) => v6.is_multicast(),
    }
}
fn is_loopback(ip: std::net::IpAddr) -> bool {
    ip.is_loopback()
}
fn elapsed_us(start: std::time::Instant) -> i64 {
    start.elapsed().as_micros() as i64
}

// ---------- TCP RST (tcpreset.go) ----------

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn build_tcp_reset(orig: &[u8], pi: &PktInfo) -> Option<Vec<u8>> {
    if !pi.tcp {
        return None;
    }
    let ip_len = if pi.family == 4 {
        if orig.is_empty() {
            return None;
        }
        ((orig[0] & 0x0f) as usize) * 4
    } else {
        40
    };
    if ip_len < 20 || orig.len() < ip_len + 20 {
        return None;
    }
    let tcp = &orig[ip_len..];
    let doff = ((tcp[12] >> 4) as usize) * 4;
    if doff < 20 {
        return None;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];
    let mut rst_ack = seq.wrapping_add(pi.payload.len() as u32);
    if flags & 0x02 != 0 || flags & 0x01 != 0 {
        rst_ack = rst_ack.wrapping_add(1);
    }
    let mut pkt = vec![0u8; if pi.family == 4 { 40 } else { 60 }];
    let tcp_off = if pi.family == 4 { 20 } else { 40 };
    // TCP header (20 bytes)
    pkt[tcp_off..tcp_off + 2].copy_from_slice(&pi.dst_port.to_be_bytes());
    pkt[tcp_off + 2..tcp_off + 4].copy_from_slice(&pi.src_port.to_be_bytes());
    pkt[tcp_off + 4..tcp_off + 8].copy_from_slice(&ack.to_be_bytes());
    pkt[tcp_off + 8..tcp_off + 12].copy_from_slice(&rst_ack.to_be_bytes());
    pkt[tcp_off + 12] = 5 << 4;
    pkt[tcp_off + 13] = 0x14; // RST|ACK
    // window 0
    match (pi.src, pi.dst) {
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) if pi.family == 4 => {
            pkt[0] = 0x45;
            pkt[1] = orig[1];
            pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
            pkt[4..6].copy_from_slice(&orig[4..6]);
            pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&dst.octets());
            pkt[16..20].copy_from_slice(&src.octets());
            let ip_sum = checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
            let mut pseudo = Vec::with_capacity(32);
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&[0, 6, 0, 20]);
            pseudo.extend_from_slice(&pkt[tcp_off..tcp_off + 20]);
            let mut tcp_sum = checksum(&pseudo);
            if tcp_sum == 0 {
                tcp_sum = 0xffff;
            }
            pkt[tcp_off + 16..tcp_off + 18].copy_from_slice(&tcp_sum.to_be_bytes());
        }
        (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
            pkt[6] = 6;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&dst.octets());
            pkt[24..40].copy_from_slice(&src.octets());
            let mut pseudo = Vec::with_capacity(56);
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&[0, 0, 0, 20, 0, 0, 0, 6]);
            pseudo.extend_from_slice(&pkt[tcp_off..tcp_off + 20]);
            let mut tcp_sum = checksum(&pseudo);
            if tcp_sum == 0 {
                tcp_sum = 0xffff;
            }
            pkt[tcp_off + 16..tcp_off + 18].copy_from_slice(&tcp_sum.to_be_bytes());
        }
        _ => return None,
    }
    Some(pkt)
}

// ---------- DNS ----------

fn learn_dns_query_names(d: &Daemon, uid: u32, pi: &PktInfo) {
    if pi.tcp {
        let mut rest = pi.payload;
        loop {
            if rest.len() < 2 {
                return;
            }
            let n = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            if rest.len() < 2 + n {
                return;
            }
            if n > 0 {
                let frame = &rest[2..2 + n];
                parse_dns_query_names_each(frame, |name| {
                    d.app.learn_app_domain(&d.dir, uid, name);
                    true
                });
            }
            rest = &rest[2 + n..];
            if rest.is_empty() {
                return;
            }
        }
    } else {
        parse_dns_query_names_each(pi.payload, |name| {
            d.app.learn_app_domain(&d.dir, uid, name);
            true
        });
    }
}

pub fn handle_dns(d: &Daemon, q: &Queue, a: Attribute) {
    let start = std::time::Instant::now();
    let cfg = d.config();
    let Some(payload) = a.payload.as_deref() else {
        verdict(q, &a, true);
        return;
    };
    let pi = parse_packet(payload);
    let mode = d.app_mode_for(&a);
    if mode == AppRuleMode::Allow {
        if let Some(pi) = &pi {
            if matches!(pi.dst_port, 53 | 5353 | 5355) && !pi.payload.is_empty() && !is_multicast(pi.dst) {
                learn_dns_query_names(d, packet_uid(&a), pi);
            }
        }
        verdict(q, &a, true);
        return;
    }
    if mode != AppRuleMode::Block
        && (d.is_mark_exempt_cfg(&a, &cfg) || (!cfg.dns_capture_root && d.is_exempt_cfg(&a, &cfg)))
    {
        verdict(q, &a, true);
        return;
    }
    let Some(pi) = pi else {
        verdict(q, &a, true);
        return;
    };
    if !matches!(pi.dst_port, 53 | 5353 | 5355) || pi.payload.is_empty() || is_multicast(pi.dst) {
        verdict(q, &a, true);
        return;
    }
    if is_loopback(pi.dst) || is_loopback(pi.src) || (pi.src_port == 1053 && packet_uid(&a) == 0) {
        verdict(q, &a, true);
        return;
    }
    // frames: UDP one message, TCP reassembly
    let frames: Vec<Vec<u8>> = if pi.tcp {
        let key = String::from_utf8_lossy(&flow_key(&pi)).into_owned();
        let (frames, _give_up) = d
            .dns_probes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .append(&key, pi.seq, pi.payload, crate::sys::mono_secs());
        if frames.is_empty() {
            verdict(q, &a, true);
            return;
        }
        frames
    } else {
        vec![pi.payload.to_vec()]
    };
    let uid = packet_uid(&a);
    let mut first_name = String::new();
    let mut done = false;
    for frame in &frames {
        if done {
            break;
        }
        parse_dns_query_names_each(frame, |name| {
            if done {
                return false;
            }
            if first_name.is_empty() {
                first_name = name.to_string();
            }
            d.app.learn_app_domain(&d.dir, uid, name);
            let (mut blocked, mut doh_only, doh_match) = d.dns_decide(name, &cfg);
            if blocked && d.app.app_allow_domain(name) {
                blocked = false;
                doh_only = false;
            }
            if mode == AppRuleMode::Block {
                blocked = true;
                doh_only = false;
            }
            if doh_match {
                d.doh_log.record(name, uid);
            }
            let layer = if doh_only { Layer::Doh } else { Layer::Dns };
            if d.dns_count_once(name, uid) {
                let us = elapsed_us(start);
                if blocked && !doh_only {
                    d.blog.record_judged_blocked(layer, true, us, name, uid);
                } else {
                    d.blog.record_judged_layer(layer, blocked, us);
                }
            }
            if !blocked {
                return true;
            }
            if pi.tcp {
                let key = String::from_utf8_lossy(&flow_key(&pi)).into_owned();
                d.dns_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key);
                d.note_tcp_dns_blocked(name);
                let id = a.packet_id.unwrap_or(0);
                let rst_ok = build_tcp_reset(payload, &pi)
                    .map(|rst| q.set_verdict_modpacket(id, true, &rst).is_ok())
                    .unwrap_or(false);
                if rst_ok {
                    d.note_conn(&a, Some(&pi), name, "RST", QUEUE_DNS);
                } else {
                    d.note_conn(&a, Some(&pi), name, "DROP", QUEUE_DNS);
                    verdict(q, &a, false);
                }
            } else {
                let id = a.packet_id.unwrap_or(0);
                let nx_ok = build_nxdomain_response(payload, &pi)
                    .map(|nx| q.set_verdict_modpacket(id, true, &nx).is_ok())
                    .unwrap_or(false);
                if nx_ok {
                    d.note_conn(&a, Some(&pi), name, "NXDOMAIN", QUEUE_DNS);
                } else {
                    d.note_conn(&a, Some(&pi), name, "DROP", QUEUE_DNS);
                    verdict(q, &a, false);
                }
            }
            done = true;
            false
        });
    }
    if done {
        return;
    }
    if !first_name.is_empty() {
        d.note_conn(&a, Some(&pi), &first_name, "ACCEPT", QUEUE_DNS);
    }
    verdict(q, &a, true);
}

// ---------- shared candidate judging (SNI/QUIC) ----------

fn switches(cfg: &crate::config::Config) -> Switches {
    Switches { sni_filter: cfg.sni_filter, doh_filter: cfg.doh_filter, dot_filter: cfg.dot_filter }
}

fn learn_candidates(d: &Daemon, uid: u32, cands: &Candidates) {
    for name in cands.iter() {
        d.app.learn_app_domain(&d.dir, uid, name);
    }
}

// ---------- SNI ----------

struct SniCtx<'a> {
    d: &'a Daemon,
    q: &'a Queue,
    a: &'a Attribute,
    pi: &'a PktInfo<'a>,
    cfg: &'a crate::config::Config,
    start: std::time::Instant,
    key: Vec<u8>,
    cached: Option<crate::daemon::FlowEntry>,
}

impl SniCtx<'_> {
    fn judge_names(&self, cands: &Candidates, ech: bool) {
        let d = self.d;
        let key_str = String::from_utf8_lossy(&self.key).into_owned();
        d.probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key_str);
        let uid = packet_uid(self.a);
        if !cands.first.is_empty() && !ech {
            learn_candidates(d, uid, cands);
            let engine = d.lists.engine();
            let sync = d.app.union_snapshot();
            let now = crate::sys::now_unix();
            let res = engine.judge_candidates(
                cands.iter(),
                self.pi.dst_port,
                switches(self.cfg),
                self.cfg.doh_watch,
                &sync,
                now,
            );
            // dedupe: same single name, same verdict as cached flow
            if let Some(cached) = &self.cached {
                if cands.extra.is_empty()
                    && cached.name == cands.first
                    && cached.blocked == res.blocked
                {
                    d.flows.put_named(self.key.clone(), res.blocked, &cands.first);
                    d.note_conn(
                        self.a,
                        Some(self.pi),
                        &cands.first,
                        if res.blocked { "DROP" } else { "ACCEPT" },
                        QUEUE_SNI,
                    );
                    verdict_decided(self.q, self.a, !res.blocked);
                    return;
                }
            }
            for name in &res.doh_matches {
                d.doh_log.record(name, uid);
            }
            if !is_dot_port(self.pi.dst_port) {
                if cands.extra.is_empty() {
                    d.learn_ip_verdict_judged(self.pi, &cands.first, res.blocked, res.first_explicit);
                } else if res.blocked {
                    if let Some(bn) = res.blocked_name {
                        d.learn_ip_verdict_judged(self.pi, bn, true, false);
                    }
                }
            }
            let layer = if res.doh_only { Layer::Doh } else { Layer::Sni };
            let us = elapsed_us(self.start);
            if res.blocked && !res.doh_only {
                d.blog.record_judged_blocked(layer, true, us, res.blocked_name.unwrap_or(""), uid);
            } else {
                d.blog.record_judged_layer(layer, res.blocked, us);
            }
            d.flows.put_named(
                self.key.clone(),
                res.blocked,
                if cands.extra.is_empty() { &cands.first } else { "" },
            );
            if res.blocked {
                d.note_conn(self.a, Some(self.pi), res.blocked_name.unwrap_or(""), "DROP", QUEUE_SNI);
                verdict_decided(self.q, self.a, false);
            } else {
                d.note_conn(self.a, Some(self.pi), &cands.first, "ACCEPT", QUEUE_SNI);
                verdict_decided(self.q, self.a, true);
            }
            return;
        }
        // ECH or no name
        if ech {
            if let Some(name) = self.ech_outer_blocked_name(cands) {
                let us = elapsed_us(self.start);
                d.blog.record_judged_blocked(Layer::Sni, true, us, &name, uid);
                d.flows.put(self.key.clone(), true);
                d.note_conn(self.a, Some(self.pi), &name, "DROP", QUEUE_SNI);
                verdict_decided(self.q, self.a, false);
                return;
            }
        }
        if let Some(domain) = d.ech_fallback_blocked(self.pi, self.cfg) {
            let us = elapsed_us(self.start);
            d.blog.record_judged_blocked(Layer::Sni, true, us, &domain, uid);
            d.flows.put(self.key.clone(), true);
            d.note_conn(self.a, Some(self.pi), &domain, "DROP", QUEUE_SNI);
            verdict_decided(self.q, self.a, false);
            return;
        }
        if self.pi.frag {
            d.note_conn(self.a, Some(self.pi), "", "ACCEPT", QUEUE_SNI);
            verdict(self.q, self.a, true);
            return;
        }
        d.flows.put(self.key.clone(), false);
        if ech || !is_plain_http_port(self.pi.dst_port) {
            d.blog.record_judged_layer(Layer::Sni, false, elapsed_us(self.start));
        }
        d.note_conn(self.a, Some(self.pi), "", "ACCEPT", QUEUE_SNI);
        verdict_decided(self.q, self.a, true);
    }

    fn ech_outer_blocked_name(&self, cands: &Candidates) -> Option<String> {
        let engine = self.d.lists.engine();
        let sync = self.d.app.union_snapshot();
        let now = crate::sys::now_unix();
        for name in cands.iter() {
            if engine.ech_outer_blocked(name, self.pi.dst_port, switches(self.cfg), &sync, now) {
                self.d.blog.record_judged_layer(Layer::Ech, true, 0);
                return Some(name.to_string());
            }
        }
        None
    }
}

pub fn handle_sni(d: &Daemon, q: &Queue, a: Attribute) {
    let start = std::time::Instant::now();
    let cfg = d.config();
    let Some(payload) = a.payload.as_deref() else {
        verdict(q, &a, true);
        return;
    };
    if d.is_uid_exempt(&a) {
        verdict(q, &a, true);
        return;
    }
    let pi = parse_packet(payload);
    let mode = d.app_mode_for(&a);
    if mode == AppRuleMode::Allow {
        if let Some(pi) = &pi {
            let fresh = fresh_parse(pi);
            if fresh.kind == FreshKind::Got {
                learn_candidates(d, packet_uid(&a), &fresh.candidates);
            }
        }
        verdict(q, &a, true);
        return;
    }
    if mode == AppRuleMode::Block {
        d.blog.record_judged_layer(Layer::Sni, true, elapsed_us(start));
        d.note_conn(&a, None, "", "DROP", QUEUE_SNI);
        verdict_decided(q, &a, false);
        return;
    }
    if d.is_mark_exempt_cfg(&a, &cfg) {
        verdict(q, &a, true);
        return;
    }
    let Some(pi) = pi else {
        verdict(q, &a, true);
        return;
    };
    if !pi.tcp || pi.payload.is_empty() {
        verdict(q, &a, true);
        return;
    }
    if !is_sni_port(pi.dst_port) && !(cfg.dot_filter && is_dot_port(pi.dst_port)) {
        verdict(q, &a, true);
        return;
    }
    let key = flow_key(&pi);
    let key_str = String::from_utf8_lossy(&key).into_owned();
    let cached = d.flows.get_entry(&key);
    let ctx = SniCtx { d, q, a: &a, pi: &pi, cfg: &cfg, start, key: key.clone(), cached: cached.clone() };
    let empty = Candidates::default();
    let has_probe = d.probes.lock().unwrap_or_else(|e| e.into_inner()).has(&key_str, crate::sys::mono_secs());
    if !has_probe {
        let fresh = fresh_parse(&pi);
        match fresh.kind {
            FreshKind::Got => {
                if is_dot_port(pi.dst_port) && pi.payload.first() != Some(&0x16) {
                    ctx.judge_names(&empty, false);
                } else {
                    ctx.judge_names(&fresh.candidates, false);
                }
                return;
            }
            FreshKind::Ech => {
                ctx.judge_names(&fresh.candidates, true);
                return;
            }
            FreshKind::NeedMore if fresh.incomplete => {
                // fall through to probe buffer
            }
            _ => {
                if let Some(cached) = &cached {
                    d.note_conn(&a, Some(&pi), "", if cached.blocked { "DROP" } else { "ACCEPT" }, QUEUE_SNI);
                    verdict_decided(q, &a, !cached.blocked);
                    return;
                }
                if fresh.kind == FreshKind::NeedMore {
                    // fall through to probe buffer
                } else {
                    ctx.judge_names(&empty, false);
                    return;
                }
            }
        }
    }
    // probe buffer path
    let (buf, give_up) = d.probes.lock().unwrap_or_else(|e| e.into_inner()).append_flow(
        &key_str,
        pi.seq,
        pi.payload,
        cfg.sni_reasm,
        crate::sys::mono_secs(),
    );
    if give_up {
        d.probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key_str);
        let (cands, ech, got) = nora_packet::fresh_candidates(&pi);
        if got {
            ctx.judge_names(&cands, ech);
        } else {
            ctx.judge_names(&empty, false);
        }
        return;
    }
    if buf.first() == Some(&0x16) {
        let (cands, state) = parse_tls_server_names_state(&buf);
        match state {
            SniState::NeedMore => {
                if buf.len() < 8192 {
                    verdict(q, &a, true);
                } else {
                    ctx.judge_names(&empty, false);
                }
            }
            SniState::Found => ctx.judge_names(&cands, false),
            SniState::Ech => ctx.judge_names(&cands, true),
            SniState::None => ctx.judge_names(&empty, false),
        }
        return;
    }
    if nora_packet::looks_http_prefix(&buf) {
        let (cands, state) = parse_http_hosts_state(&buf);
        match state {
            HttpHostState::NeedMore => {
                if buf.len() < 8192 {
                    verdict(q, &a, true);
                } else if !cands.first.is_empty() {
                    ctx.judge_names(&cands, false);
                } else {
                    ctx.judge_names(&empty, false);
                }
            }
            HttpHostState::Found => {
                if is_dot_port(pi.dst_port) {
                    ctx.judge_names(&empty, false);
                } else {
                    ctx.judge_names(&cands, false);
                }
            }
            HttpHostState::None => ctx.judge_names(&empty, false),
        }
        return;
    }
    ctx.judge_names(&empty, false);
}

// ---------- QUIC ----------

struct QuicCtx<'a> {
    d: &'a Daemon,
    q: &'a Queue,
    a: &'a Attribute,
    pi: &'a PktInfo<'a>,
    cfg: &'a crate::config::Config,
    start: std::time::Instant,
    key: Vec<u8>,
    cached: Option<crate::daemon::FlowEntry>,
}

impl QuicCtx<'_> {
    fn judge(&self, cands: &Candidates) {
        let d = self.d;
        let uid = packet_uid(self.a);
        learn_candidates(d, uid, cands);
        let engine = d.lists.engine();
        let sync = d.app.union_snapshot();
        let res = engine.judge_candidates(
            cands.iter(),
            self.pi.dst_port,
            switches(self.cfg),
            false,
            &sync,
            crate::sys::now_unix(),
        );
        let key_str = String::from_utf8_lossy(&self.key).into_owned();
        if let Some(cached) = &self.cached {
            if cands.extra.is_empty() && cached.name == cands.first && cached.blocked == res.blocked {
                d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key_str);
                d.flows.put_named(self.key.clone(), res.blocked, &cands.first);
                d.note_conn(
                    self.a,
                    Some(self.pi),
                    &cands.first,
                    if res.blocked { "DROP" } else { "ACCEPT" },
                    QUEUE_QUIC,
                );
                verdict_quic(self.q, self.a, !res.blocked);
                return;
            }
        }
        if cands.extra.is_empty() {
            d.learn_ip_verdict_judged(self.pi, &cands.first, res.blocked, res.first_explicit);
        } else if res.blocked {
            if let Some(bn) = res.blocked_name {
                d.learn_ip_verdict_judged(self.pi, bn, true, false);
            }
        }
        let us = elapsed_us(self.start);
        if res.blocked {
            d.blog.record_judged_blocked(Layer::Quic, true, us, res.blocked_name.unwrap_or(""), uid);
        } else {
            d.blog.record_judged_layer(Layer::Quic, false, us);
        }
        d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key_str);
        d.flows.put_named(
            self.key.clone(),
            res.blocked,
            if cands.extra.is_empty() { &cands.first } else { "" },
        );
        if res.blocked {
            d.note_conn(self.a, Some(self.pi), res.blocked_name.unwrap_or(""), "DROP", QUEUE_QUIC);
            verdict_quic(self.q, self.a, false);
        } else {
            d.note_conn(self.a, Some(self.pi), &cands.first, "ACCEPT", QUEUE_QUIC);
            verdict_quic(self.q, self.a, true);
        }
    }

    fn ech_or_allow(&self) {
        let d = self.d;
        let key_str = String::from_utf8_lossy(&self.key).into_owned();
        if let Some(domain) = d.ech_fallback_blocked(self.pi, self.cfg) {
            d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key_str);
            d.flows.put(self.key.clone(), true);
            d.blog.record_judged_blocked(Layer::Quic, true, elapsed_us(self.start), &domain, packet_uid(self.a));
            d.note_conn(self.a, Some(self.pi), &domain, "DROP", QUEUE_QUIC);
            verdict_quic(self.q, self.a, false);
            return;
        }
        d.blog.record_judged_layer(Layer::Quic, false, elapsed_us(self.start));
        d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key_str);
        d.flows.put(self.key.clone(), false);
        d.note_conn(self.a, Some(self.pi), "", "ACCEPT", QUEUE_QUIC);
        verdict_quic(self.q, self.a, true);
    }

    /// Returns true when handled (blocked).
    fn ech_block_only(&self, cands: &Candidates) -> bool {
        let engine = self.d.lists.engine();
        let sync = self.d.app.union_snapshot();
        let now = crate::sys::now_unix();
        for name in cands.iter() {
            if engine.ech_outer_blocked(name, self.pi.dst_port, switches(self.cfg), &sync, now) {
                self.d.blog.record_judged_layer(Layer::Ech, true, 0);
                let key_str = String::from_utf8_lossy(&self.key).into_owned();
                self.d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key_str);
                self.d.flows.put(self.key.clone(), true);
                self.d.blog.record_judged_blocked(
                    Layer::Quic,
                    true,
                    elapsed_us(self.start),
                    name,
                    packet_uid(self.a),
                );
                self.d.note_conn(self.a, Some(self.pi), name, "DROP", QUEUE_QUIC);
                verdict_quic(self.q, self.a, false);
                return true;
            }
        }
        false
    }
}

pub fn handle_quic(d: &Daemon, q: &Queue, a: Attribute) {
    let start = std::time::Instant::now();
    let cfg = d.config();
    let Some(payload) = a.payload.as_deref() else {
        verdict(q, &a, true);
        return;
    };
    if d.is_uid_exempt(&a) {
        verdict(q, &a, true);
        return;
    }
    let pi = parse_packet(payload);
    let mode = d.app_mode_for(&a);
    if mode == AppRuleMode::Allow {
        if let Some(pi) = &pi {
            if pi.payload.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
                if let QuicParse::Sni { candidates, .. } = parse_initial_crypto_all(pi.payload) {
                    learn_candidates(d, packet_uid(&a), &candidates);
                }
            }
        }
        verdict(q, &a, true);
        return;
    }
    if mode == AppRuleMode::Block {
        d.blog.record_judged_layer(Layer::Quic, true, elapsed_us(start));
        d.note_conn(&a, None, "", "DROP", QUEUE_QUIC);
        verdict_quic(q, &a, false);
        return;
    }
    if a.uid.is_none() && d.is_mark_exempt_cfg(&a, &cfg) {
        verdict(q, &a, true);
        return;
    }
    let Some(pi) = pi else {
        verdict(q, &a, true);
        return;
    };
    if pi.tcp || pi.payload.is_empty() {
        verdict(q, &a, true);
        return;
    }
    let key = flow_key(&pi);
    let key_str = String::from_utf8_lossy(&key).into_owned();
    let cached = d.flows.get_entry(&key);
    let (is_initial, is_zero_rtt) = quic_datagram_kinds(pi.payload);
    if is_zero_rtt && !is_initial {
        d.note_conn(&a, Some(&pi), "", "DROP", QUEUE_QUIC);
        verdict_quic(q, &a, false);
        return;
    }
    if let Some(cached) = &cached {
        if !is_initial {
            d.note_conn(&a, Some(&pi), "", if cached.blocked { "DROP" } else { "ACCEPT" }, QUEUE_QUIC);
            verdict_quic(q, &a, !cached.blocked);
            return;
        }
    }
    let ctx = QuicCtx { d, q, a: &a, pi: &pi, cfg: &cfg, start, key: key.clone(), cached };
    match parse_initial_crypto_all(pi.payload) {
        QuicParse::Sni { candidates, .. } => ctx.judge(&candidates),
        QuicParse::Ech { candidates, .. } => {
            if !ctx.ech_block_only(&candidates) {
                ctx.ech_or_allow();
            }
        }
        QuicParse::NoSni { segs } if !segs.is_empty() => {
            let hello = d
                .quic_probes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .add(&key_str, &segs, crate::sys::mono_secs());
            let (cands, err) = sni_candidates_from_client_hello_ech(&hello);
            match err {
                None => ctx.judge(&cands),
                Some(QuicError::Ech) => {
                    if !ctx.ech_block_only(&cands) {
                        ctx.ech_or_allow();
                    }
                }
                Some(_) => {
                    if client_hello_complete(&hello) {
                        ctx.ech_or_allow();
                    } else {
                        d.note_conn(&a, Some(&pi), "", "ACCEPT", QUEUE_QUIC);
                        verdict_quic(q, &a, true);
                    }
                }
            }
        }
        _ => {
            if d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).has(&key_str, crate::sys::mono_secs()) {
                d.note_conn(&a, Some(&pi), "", "ACCEPT", QUEUE_QUIC);
                verdict_quic(q, &a, true);
                return;
            }
            if let Some(domain) = d.ech_fallback_blocked(&pi, &cfg) {
                d.flows.put(key.clone(), true);
                d.blog.record_judged_blocked(Layer::Quic, true, elapsed_us(start), &domain, packet_uid(&a));
                d.note_conn(&a, Some(&pi), &domain, "DROP", QUEUE_QUIC);
                verdict_quic(q, &a, false);
                return;
            }
            if pi.payload.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
                d.note_conn(&a, Some(&pi), "", "ACCEPT", QUEUE_QUIC);
                verdict_quic(q, &a, true);
                return;
            }
            d.blog.record_judged_layer(Layer::Quic, false, elapsed_us(start));
            d.flows.put_ttl(key.clone(), false, 5);
            d.note_conn(&a, Some(&pi), "", "ACCEPT", QUEUE_QUIC);
            verdict_quic(q, &a, true);
        }
    }
}

// ---------- DNS response ----------

pub fn handle_dns_resp(d: &Daemon, q: &Queue, a: Attribute) {
    let start = std::time::Instant::now();
    let cfg = d.config();
    let Some(payload) = a.payload.as_deref() else {
        verdict(q, &a, true);
        return;
    };
    if !cfg.dns_filter || d.is_mark_exempt_cfg(&a, &cfg) {
        verdict(q, &a, true);
        return;
    }
    let Some(pi) = parse_packet(payload) else {
        verdict(q, &a, true);
        return;
    };
    if pi.tcp || pi.payload.is_empty() || !matches!(pi.src_port, 53 | 5353 | 5355) {
        verdict(q, &a, true);
        return;
    }
    if is_loopback(pi.src)
        || is_loopback(pi.dst)
        || is_multicast(pi.src)
        || is_multicast(pi.dst)
        || pi.dst_port == 1053
    {
        verdict(q, &a, true);
        return;
    }
    let Some(resp) = parse_dns_response(pi.payload) else {
        verdict(q, &a, true);
        return;
    };
    let engine = d.lists.engine();
    let sync = d.app.union_snapshot();
    let now = crate::sys::now_unix();
    let qnames: Vec<&str> = resp.qnames.iter().map(|s| s.as_str()).collect();
    let targets: Vec<nora_adblock_engine::ChainTarget> = resp
        .targets
        .iter()
        .map(|t| nora_adblock_engine::ChainTarget { name: &t.name, kind: match t.kind { nora_packet::ChainKind::Cname => nora_adblock_engine::ChainKind::Cname, nora_packet::ChainKind::Svcb => nora_adblock_engine::ChainKind::Svcb } })
        .collect();
    let res = engine.judge_dns_response(&qnames, &resp.qtypes, &targets, &sync, now);
    if !res.blocked {
        let target_names: Vec<String> = resp.targets.iter().map(|t| t.name.clone()).collect();
        d.app.learn_dns_resp_targets(&d.dir, &resp.qnames, &target_names);
    }
    // learn IP verdicts from answer addresses
    if !resp.addrs.is_empty() && !res.qname.is_empty() {
        let (mut q_explicit, mut q_blocked) = (res.q_explicit, res.q_blocked);
        if !res.q_judged && !res.blocked {
            q_explicit = engine.explicit_allow(res.qname, now);
            q_blocked = engine.blocked(res.qname, now);
        }
        for addr in &resp.addrs {
            if res.blocked {
                if let Some(t) = res.target {
                    d.ip_verdict.learn(*addr, t, true, false, now);
                }
            } else if q_explicit || d.app.app_allow_domain(res.qname) {
                d.ip_verdict.learn(*addr, res.qname, false, true, now);
            } else if q_blocked {
                d.ip_verdict.learn(*addr, res.qname, true, false, now);
            } else {
                d.ip_verdict.learn(*addr, res.qname, false, false, now);
            }
        }
    }
    if d.dns_count_once(&format!("resp:{}", res.qname), 0) {
        let us = elapsed_us(start);
        for (judged, layer, kind) in [
            (res.judged_cname, Layer::Cname, nora_adblock_engine::ChainKind::Cname),
            (res.judged_svcb, Layer::Svcb, nora_adblock_engine::ChainKind::Svcb),
        ] {
            if !judged {
                continue;
            }
            if res.blocked && res.kind == Some(kind) {
                d.blog.record_judged_blocked(layer, true, us, res.qname, 0);
                crate::logf!(
                    "dns response blocked: {} -> {} ({} chain target in blocklist)",
                    res.qname,
                    res.target.unwrap_or(""),
                    crate::stats::LAYER_NAMES[layer as usize]
                );
            } else {
                d.blog.record_judged_layer(layer, false, us);
            }
        }
    }
    if res.blocked {
        let name = format!("{}->{}", res.qname, res.target.unwrap_or(""));
        d.note_conn(&a, Some(&pi), &name, "DROP", QUEUE_DNS_RESP);
        verdict(q, &a, false);
    } else {
        verdict(q, &a, true);
    }
}
