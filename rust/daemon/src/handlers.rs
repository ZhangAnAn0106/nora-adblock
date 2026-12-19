//! Packet handlers: DNS / SNI / QUIC / DNSResp. Port of Go main.go
//! handlers + dnsresp.go.
use crate::daemon::{flow_key, packet_uid, verdict, verdict_decided, verdict_decided_fast, verdict_quic, verdict_quic_fast, Daemon};
use crate::nfqueue::{Attribute, Queue};
use crate::rules::{is_dot_port, is_plain_http_port, is_quic_port, is_sni_port, QUEUE_DNS, QUEUE_DNS_RESP, QUEUE_QUIC, QUEUE_SNI};
use crate::stats::Layer;
use nora_adblock_engine::{AppRuleMode, Switches};
use nora_packet::{
    build_nxdomain_response, client_hello_complete, fresh_parse, looks_http_prefix,
    parse_dns_query_names_each, parse_dns_response, parse_http_hosts_state, parse_initial_crypto_all, parse_packet,
    parse_tls_server_names_state, quic_datagram_kinds, quic_unknown_version_long_header,
    sni_candidates_from_client_hello_ech,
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

/// r166 重传 tag: FNV-1a 64 (载荷/DCID), 0 保留为无 tag。
fn fnv_tag(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325 ^ (bytes.len() as u64).wrapping_mul(0x100000001b3);
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    if h == 0 { 1 } else { h }
}

/// QUIC 长头 DCID tag: 不解密即可识别 Initial 重传 (同 DCID)。
fn quic_dcid_tag(payload: &[u8]) -> u64 {
    if payload.len() < 6 || payload[0] & 0x80 == 0 {
        return 0;
    }
    let dcil = payload[5] as usize;
    if dcil == 0 || dcil > 20 || payload.len() < 6 + dcil {
        return 0;
    }
    fnv_tag(&payload[1..6 + dcil])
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
    // mark 豁免带 uid 门 (uid0/缺失, 见 is_mark_exempt_cfg),
    // 与 QUIC 对齐: 已知 app uid 带 mark 照常判定。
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
    // frames: UDP one message (零克隆借用), TCP reassembly (owned)
    let owned_frames: Vec<Vec<u8>>;
    let frames: Vec<&[u8]> = if pi.tcp {
        let key = flow_key(&pi);
        let (frames, _give_up) = d
            .dns_probes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .append(&key, pi.seq, pi.payload, crate::sys::mono_secs());
        if frames.is_empty() {
            verdict(q, &a, true);
            return;
        }
        owned_frames = frames;
        owned_frames.iter().map(|f| f.as_slice()).collect()
    } else {
        vec![pi.payload]
    };
    let uid = packet_uid(&a);
    let mut first_name = String::new();
    let mut done = false;
    for frame in &frames {
        let frame: &[u8] = frame;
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
            // r154: uid0 自家查询彻底豁免不记账。builder 正常带
            // SO_MARK 在链上 RETURN 不进队列；这里是 mark 失效/
            // nslookup 探针的兜底。旧版只认硬编码两上游 IP，出口
            // 体检选了别上游/IPv6 上游就漏；现 refresh 活跃期
            // uid0->配置上游（config IPBLOCK_UPSTREAM/2，含 v6）
            // 一律放行不记账，root 代发到其它 DNS 照常判定，
            // 不动拦截口径。非活跃期只豁免 canary 探针。
            if uid == 0 && is_builder_query(&d.dir, pi.dst) {
                return true;
            }
            if uid == 0
                && name.eq_ignore_ascii_case("ad.doubleclick.net")
                && matches!(
                    pi.dst,
                    std::net::IpAddr::V4(v4)
                        if v4.octets() == [223, 5, 5, 5] || v4.octets() == [119, 29, 29, 29]
                )
            {
                return true;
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
                let key = flow_key(&pi);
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
    // r201 分片: 首片判不出名字 (名字跨片) 丢首片, 防分片绕过;
    // 完整名字照常判。合法出站分片极罕见。
    if pi.frag && first_name.is_empty() {
        d.note_conn(&a, Some(&pi), "", "DROP", QUEUE_DNS);
        verdict(q, &a, false);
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

/// 补漏: IP 字面量 / 单标签名 (localhost、intranet、com) 名单
/// 表里查不到 (合法域名校验拒单标签), 只按名判恒放行 ——
/// 这类 SNI/Host 须再查 ECH IP 兜底 (dst IP 关联的被拦域)。
pub(crate) fn is_ip_or_single_label(name: &str) -> bool {
    let n = name.trim().trim_end_matches('.');
    let n = n.strip_prefix('[').and_then(|r| r.strip_suffix(']')).unwrap_or(n);
    if n.is_empty() {
        return false;
    }
    n.parse::<std::net::IpAddr>().is_ok() || !n.contains('.')
}

/// 补漏: ECH IP 兜底前先查外层名 explicit_allow (user白/
/// safety/temp/云白/按应用放行/captive 探测) —— 外层已被
/// 明确放行时, 共 IP 关联到被拦域也不误杀整连接。
fn outer_explicit_allow(d: &Daemon, cands: &Candidates, cfg: &crate::config::Config) -> bool {
    if cands.first.is_empty() && cands.extra.is_empty() {
        return false;
    }
    let engine = d.lists.engine();
    let now = crate::sys::now_unix();
    cands.iter().any(|name| {
        engine.explicit_allow(name, now)
            || d.app.app_allow_domain(name)
            || (cfg.wifi_captive_fix && crate::rules::is_captive_domain(name))
    })
}

/// 无名包是否已判完: 完整 ClientHello 无 SNI (0x16 且 fresh
/// 非 NeedMore) / 明文 HTTP 完整无 Host = 判完可钉; 其余
/// (加密记录/中途接入/未知协议) 是无名未判完, plain verdict
/// 不钉 connmark, 后续包 (重传/新握手) 还能再判。
pub(crate) fn decided_no_name(payload: &[u8]) -> bool {
    payload.first() == Some(&0x16) || looks_http_prefix(payload)
}

/// 明文 HTTP Host 候选 (完整头部才给); 853 明文 HTTP 与
/// give_up 后单包补判共用 (fresh_parse 对 dot 口不给 HTTP)。
fn http_host_candidates(payload: &[u8]) -> Option<Candidates> {
    if !looks_http_prefix(payload) {
        return None;
    }
    let (cands, state) = parse_http_hosts_state(payload);
    (state == HttpHostState::Found && !cands.first.is_empty()).then_some(cands)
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
    tag: u64,
}

impl SniCtx<'_> {
    /// decided=false: probe give_up / 超限 / 无名未判完 ——
    /// 放行只 plain verdict, 不钉 allow connmark、不写 flow
    /// 缓存, 后续包还能再判 (补漏; 此前钉死整连接)。
    fn judge_names(&self, cands: &Candidates, ech: bool, decided: bool) {
        let d = self.d;
        d.probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&self.key);
        let uid = packet_uid(self.a);
        if !cands.first.is_empty() && !ech {
            // 补漏: 全是 IP 字面量/单标签名时名单判不出, 先查
            // ECH IP 兜底 (外层 explicit_allow 先救回); 兜底
            // 未命中再走原名判定 (通配/user 规则仍生效)。
            if cands.iter().all(is_ip_or_single_label)
                && !outer_explicit_allow(d, cands, self.cfg)
            {
                if let Some(domain) = d.ech_fallback_blocked(self.pi, self.cfg) {
                    learn_candidates(d, uid, cands);
                    let us = elapsed_us(self.start);
                    d.blog.record_judged_blocked(Layer::Sni, true, us, &domain, uid);
                    d.flows.put(self.key.clone(), true);
                    d.note_conn(self.a, Some(self.pi), &domain, "DROP", QUEUE_SNI);
                    verdict_decided(self.q, self.a, false);
                    return;
                }
            }
            learn_candidates(d, uid, cands);
            // r166: 单名 (绝大多数) 走 60s 判定缓存; 多名走原路。
            if cands.extra.is_empty() {
                let sync = d.app.union_snapshot();
                let (blocked, doh_only, first_explicit, doh_match) = d.judge_single(
                    &cands.first,
                    self.pi.dst_port,
                    self.cfg,
                    self.cfg.doh_watch,
                    &sync,
                );
                if let Some(cached) = &self.cached {
                    if &*cached.name == cands.first.as_str() && cached.blocked == blocked {
                        d.flows.put_tagged(self.key.clone(), blocked, &cands.first, self.tag);
                        d.note_conn(
                            self.a,
                            Some(self.pi),
                            &cands.first,
                            if blocked { "DROP" } else { "ACCEPT" },
                            QUEUE_SNI,
                        );
                        verdict_decided(self.q, self.a, !blocked);
                        return;
                    }
                }
                if doh_match {
                    d.doh_log.record(&cands.first, uid);
                }
                if !is_dot_port(self.pi.dst_port) {
                    d.learn_ip_verdict_judged(self.pi, &cands.first, blocked, first_explicit);
                }
                let layer = if doh_only { Layer::Doh } else { Layer::Sni };
                let us = elapsed_us(self.start);
                if blocked && !doh_only {
                    d.blog.record_judged_blocked(layer, true, us, &cands.first, uid);
                } else {
                    d.blog.record_judged_layer(layer, blocked, us);
                }
                d.flows.put_tagged(self.key.clone(), blocked, &cands.first, self.tag);
                d.note_conn(
                    self.a,
                    Some(self.pi),
                    &cands.first,
                    if blocked { "DROP" } else { "ACCEPT" },
                    QUEUE_SNI,
                );
                verdict_decided(self.q, self.a, !blocked);
                return;
            }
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
                    && &*cached.name == cands.first.as_str()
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
                } else {
                    // r201 M6: 多候选放行也学 first (seen/explicit),
                    // 防 ECH 兜底只见 block 学习误杀共 IP。
                    d.learn_ip_verdict_judged(self.pi, &cands.first, false, res.first_explicit);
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
        // 补漏: 兜底前查外层 explicit_allow (ECH 外层名已被
        // 明确放行时不因共 IP 误杀)。
        if !(ech && outer_explicit_allow(d, cands, self.cfg)) {
            if let Some(domain) = d.ech_fallback_blocked(self.pi, self.cfg) {
                let us = elapsed_us(self.start);
                d.blog.record_judged_blocked(Layer::Sni, true, us, &domain, uid);
                d.flows.put(self.key.clone(), true);
                d.note_conn(self.a, Some(self.pi), &domain, "DROP", QUEUE_SNI);
                verdict_decided(self.q, self.a, false);
                return;
            }
        }
        if self.pi.frag {
            // r201 分片: TLS 握手形首片判不出名字丢首片
            // (完整 hello 已在前面判完); 非握手形照常放行不钉。
            if self.pi.payload.first() == Some(&0x16) {
                d.note_conn(self.a, Some(self.pi), "", "DROP", QUEUE_SNI);
                verdict(self.q, self.a, false);
            } else {
                d.note_conn(self.a, Some(self.pi), "", "ACCEPT", QUEUE_SNI);
                verdict(self.q, self.a, true);
            }
            return;
        }
        if !decided {
            // 未判完不钉 allow connmark、不写 flow 缓存、不记
            // 已判定 (记了会虚增判定数); plain 放行本包。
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
                self.d.blog.record_judged_layer(Layer::Ech, true, elapsed_us(self.start));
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
        // r165: 数据包判定后打 connmark 旁路（旧版 plain verdict，
        // 放行应用每包都进队列）。改成拦截时链上 APP_BLOCK mark
        // 守卫会跳过 connmark RETURN，仍能重新判定。空包
        // （SYN/ACK）不打，等数据包学完 SNI 再旁路。
        let mut data_pkt = false;
        if let Some(pi) = &pi {
            data_pkt = pi.tcp && !pi.payload.is_empty();
            let fresh = fresh_parse(pi);
            if fresh.kind == FreshKind::Got {
                learn_candidates(d, packet_uid(&a), &fresh.candidates);
            }
        }
        if data_pkt {
            verdict_decided(q, &a, true);
        } else {
            verdict(q, &a, true);
        }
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
    // r202 全端口: 表外端口只判 TLS hello / HTTP 前缀,
    // 其余载荷 plain 放行不钉 (不记判定, 防统计虚增)。
    if !is_sni_port(pi.dst_port) && !(cfg.dot_filter && is_dot_port(pi.dst_port))
        && pi.payload.first() != Some(&0x16)
        && !looks_http_prefix(pi.payload)
    {
        verdict(q, &a, true);
        return;
    }
    let key = flow_key(&pi);
    let cached = d.flows.get_entry(&key);
    // r166: ClientHello 重传 (同流同载荷) 直接复用判定, 不再解析查表。
    let tag = fnv_tag(pi.payload);
    if let Some(c) = &cached {
        if c.tag != 0 && c.tag == tag && !c.name.is_empty() {
            d.note_conn(&a, Some(&pi), &c.name, if c.blocked { "DROP" } else { "ACCEPT" }, QUEUE_SNI);
            let restamp = crate::sys::now_unix() - c.stamped_unix >= 10;
            if restamp { d.flows.touch_stamp(&key); }
            verdict_decided_fast(q, &a, !c.blocked, restamp);
            return;
        }
    }
    let ctx = SniCtx { d, q, a: &a, pi: &pi, cfg: &cfg, start, key: key.clone(), cached: cached.clone(), tag };
    let empty = Candidates::default();
    let has_probe = d.probes.lock().unwrap_or_else(|e| e.into_inner()).has(&key, crate::sys::mono_secs());
    if !has_probe {
        let fresh = fresh_parse(&pi);
        match fresh.kind {
            FreshKind::Got => {
                // 补漏: 853 明文 HTTP 按 Host 判 DoH 表
                // (judge_single dot 口只查 DoH 表); fresh_parse
                // 对 dot 口不给 HTTP 候选, 这里单独取。TLS
                // ClientHello 照常走 fresh 候选。
                if is_dot_port(pi.dst_port) && pi.payload.first() != Some(&0x16) {
                    match http_host_candidates(pi.payload) {
                        Some(cands) => ctx.judge_names(&cands, false, true),
                        None => ctx.judge_names(&empty, false, false),
                    }
                } else {
                    ctx.judge_names(&fresh.candidates, false, true);
                }
                return;
            }
            FreshKind::Ech => {
                ctx.judge_names(&fresh.candidates, true, true);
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
                } else if is_dot_port(pi.dst_port) && looks_http_prefix(pi.payload) {
                    // 补漏: 853 明文 HTTP (fresh 对 dot 口恒
                    // NoName): Host 完整即判 DoH 表, 头部分片
                    // 进 probe 重组, 无 Host 不钉放行。
                    match parse_http_hosts_state(pi.payload) {
                        (cands, HttpHostState::Found) if !cands.first.is_empty() => {
                            ctx.judge_names(&cands, false, true);
                            return;
                        }
                        (_, HttpHostState::NeedMore) => {
                            // fall through to probe buffer
                        }
                        _ => {
                            ctx.judge_names(&empty, false, false);
                            return;
                        }
                    }
                } else {
                    // 无名: 完整无 SNI/无 Host 已判完可钉;
                    // 未知载荷未判完 plain 不钉。
                    ctx.judge_names(&empty, false, decided_no_name(pi.payload));
                    return;
                }
            }
        }
    }
    // probe buffer path
    let (buf, give_up) = d.probes.lock().unwrap_or_else(|e| e.into_inner()).append_flow(
        &key,
        pi.seq,
        pi.payload,
        cfg.sni_reasm,
        crate::sys::mono_secs(),
    );
    if give_up {
        d.probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key);
        let (cands, ech, got) = nora_packet::fresh_candidates(&pi);
        if got {
            ctx.judge_names(&cands, ech, true);
        } else if let Some(cands) = http_host_candidates(pi.payload) {
            // give_up 后本包自带完整 HTTP Host (含 853): 照判。
            ctx.judge_names(&cands, false, true);
        } else {
            // give_up 无名未判完: plain 不钉 allow connmark。
            ctx.judge_names(&empty, false, false);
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
                    // 超限仍无名未判完: plain 不钉。
                    ctx.judge_names(&empty, false, false);
                }
            }
            SniState::Found => ctx.judge_names(&cands, false, true),
            SniState::Ech => ctx.judge_names(&cands, true, true),
            // 完整 hello 无 SNI: 已判完 (兜底查过) 可钉。
            SniState::None => ctx.judge_names(&empty, false, true),
        }
        return;
    }
    if looks_http_prefix(&buf) {
        let (cands, state) = parse_http_hosts_state(&buf);
        match state {
            HttpHostState::NeedMore => {
                if buf.len() < 8192 {
                    verdict(q, &a, true);
                } else if !cands.first.is_empty() {
                    ctx.judge_names(&cands, false, true);
                } else {
                    // 超限无 Host 未判完: plain 不钉。
                    ctx.judge_names(&empty, false, false);
                }
            }
            // 补漏: 853 明文 HTTP 重组后同样按 Host 判 DoH 表
            // (此前 dot 口直接无名放行钉死)。
            HttpHostState::Found => ctx.judge_names(&cands, false, true),
            HttpHostState::None => ctx.judge_names(&empty, false, true),
        }
        return;
    }
    // 非 TLS 非 HTTP 未知载荷: 无名未判完 plain 不钉。
    ctx.judge_names(&empty, false, false);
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
    tag: u64,
}

impl QuicCtx<'_> {
    fn judge(&self, cands: &Candidates) {
        let d = self.d;
        let uid = packet_uid(self.a);
        learn_candidates(d, uid, cands);
        // 补漏: IP 字面量/单标签 SNI 名单判不出, 查 ECH IP
        // 兜底 (外层 explicit_allow 先救回), 与 SNI 同口径。
        if !cands.first.is_empty()
            && cands.iter().all(is_ip_or_single_label)
            && !outer_explicit_allow(d, cands, self.cfg)
        {
            if let Some(domain) = d.ech_fallback_blocked(self.pi, self.cfg) {
                d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&self.key);
                d.flows.put(self.key.clone(), true);
                d.blog.record_judged_blocked(Layer::Quic, true, elapsed_us(self.start), &domain, uid);
                d.note_conn(self.a, Some(self.pi), &domain, "DROP", QUEUE_QUIC);
                verdict_quic(self.q, self.a, false);
                return;
            }
        }
        // r166: 单名走判定缓存 (解密仍是 QUIC 主成本, 重传靠 DCID tag 跳过)
        if cands.extra.is_empty() && !cands.first.is_empty() {
            let sync = d.app.union_snapshot();
            let (blocked, _doh_only, first_explicit, _doh_match) =
                d.judge_single(&cands.first, self.pi.dst_port, self.cfg, false, &sync);
            if let Some(cached) = &self.cached {
                if &*cached.name == cands.first.as_str() && cached.blocked == blocked {
                    d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&self.key);
                    d.flows.put_tagged(self.key.clone(), blocked, &cands.first, self.tag);
                    d.note_conn(
                        self.a,
                        Some(self.pi),
                        &cands.first,
                        if blocked { "DROP" } else { "ACCEPT" },
                        QUEUE_QUIC,
                    );
                    verdict_quic(self.q, self.a, !blocked);
                    return;
                }
            }
            d.learn_ip_verdict_judged(self.pi, &cands.first, blocked, first_explicit);
            let us = elapsed_us(self.start);
            if blocked {
                d.blog.record_judged_blocked(Layer::Quic, true, us, &cands.first, uid);
            } else {
                d.blog.record_judged_layer(Layer::Quic, false, us);
            }
            d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&self.key);
            d.flows.put_tagged(self.key.clone(), blocked, &cands.first, self.tag);
            d.note_conn(
                self.a,
                Some(self.pi),
                &cands.first,
                if blocked { "DROP" } else { "ACCEPT" },
                QUEUE_QUIC,
            );
            verdict_quic(self.q, self.a, !blocked);
            return;
        }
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
        if let Some(cached) = &self.cached {
            if cands.extra.is_empty() && &*cached.name == cands.first.as_str() && cached.blocked == res.blocked {
                d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&self.key);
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
        } else {
            d.learn_ip_verdict_judged(self.pi, &cands.first, false, res.first_explicit);
        }
        let us = elapsed_us(self.start);
        if res.blocked {
            d.blog.record_judged_blocked(Layer::Quic, true, us, res.blocked_name.unwrap_or(""), uid);
        } else {
            d.blog.record_judged_layer(Layer::Quic, false, us);
        }
        d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&self.key);
        d.flows.put_tagged(
            self.key.clone(),
            res.blocked,
            if cands.extra.is_empty() { &cands.first } else { "" },
            self.tag,
        );
        if res.blocked {
            d.note_conn(self.a, Some(self.pi), res.blocked_name.unwrap_or(""), "DROP", QUEUE_QUIC);
            verdict_quic(self.q, self.a, false);
        } else {
            d.note_conn(self.a, Some(self.pi), &cands.first, "ACCEPT", QUEUE_QUIC);
            verdict_quic(self.q, self.a, true);
        }
    }

    fn ech_or_allow(&self, outer: &Candidates) {
        let d = self.d;
        // 补漏: 兜底前查外层 explicit_allow, 已明确放行不误杀。
        let fallback = if outer_explicit_allow(d, outer, self.cfg) {
            None
        } else {
            d.ech_fallback_blocked(self.pi, self.cfg)
        };
        if let Some(domain) = fallback {
            d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&self.key);
            d.flows.put(self.key.clone(), true);
            d.blog.record_judged_blocked(Layer::Quic, true, elapsed_us(self.start), &domain, packet_uid(self.a));
            d.note_conn(self.a, Some(self.pi), &domain, "DROP", QUEUE_QUIC);
            verdict_quic(self.q, self.a, false);
            return;
        }
        d.blog.record_judged_layer(Layer::Quic, false, elapsed_us(self.start));
        d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&self.key);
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
                self.d.blog.record_judged_layer(Layer::Ech, true, elapsed_us(self.start));
                self.d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&self.key);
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

/// r207 QUIC 协议门控: 未解析分支的 ECH/IP 兜底只留
/// QUIC 端口 + 长头 (0xc0) 解密失败形态。表外端口/短头/
/// 自定义载荷 (抖音等 App 私有 UDP) 不查兜底, 防共 IP
/// 学习误杀整流。
pub(crate) fn quic_ech_fallback_eligible(dst_port: u16, payload: &[u8]) -> bool {
    is_quic_port(dst_port)
        && payload.first().map(|b| b & 0xc0 == 0xc0).unwrap_or(false)
}

/// r207 启发式 DROP 形态: 未知版本长头 / 分片首片, 且只限
/// QUIC 端口 + 长头形态; 表外端口分片/自定义载荷放行。
/// 命中也只 plain verdict 丢本包 (见 handle_quic), 不钉
/// connmark/flow, 客户端回落 v1/重传还能再判。
pub(crate) fn quic_heuristic_drop(dst_port: u16, frag: bool, payload: &[u8]) -> bool {
    is_quic_port(dst_port)
        && (quic_unknown_version_long_header(payload)
            || (frag && payload.first().map(|b| b & 0xc0 == 0xc0).unwrap_or(false)))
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
        // r165: 打 connmark 旁路，放行应用不再每包进队列；
        // 改拦截时 REJ 链 app uid 规则在 connmark 之前仍生效。
        verdict_quic(q, &a, true);
        return;
    }
    if mode == AppRuleMode::Block {
        d.blog.record_judged_layer(Layer::Quic, true, elapsed_us(start));
        d.note_conn(&a, None, "", "DROP", QUEUE_QUIC);
        verdict_quic(q, &a, false);
        return;
    }
    // mark 豁免 uid 门 (uid0/缺失) 在 is_mark_exempt_cfg 内,
    // SNI/DNS/QUIC 同口径; 这里显式对齐。
    if matches!(a.uid, None | Some(0)) && d.is_mark_exempt_cfg(&a, &cfg) {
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
    let cached = d.flows.get_entry(&key);
    let (is_initial, is_zero_rtt) = quic_datagram_kinds(pi.payload);
    // r166: Initial 重传同 DCID 直接复用, 跳过 Initial 解密
    // (诊断 QUIC avg 644us 为各引擎最贵)。新连接 DCID 不同照常判定。
    let tag = quic_dcid_tag(pi.payload);
    if let Some(cached) = &cached {
        if !is_initial || (tag != 0 && cached.tag == tag) {
            d.note_conn(&a, Some(&pi), &cached.name, if cached.blocked { "DROP" } else { "ACCEPT" }, QUEUE_QUIC);
            // r220: 已判流旁路重打节流 10s (见 verdict_quic_fast)。
            let restamp = crate::sys::now_unix() - cached.stamped_unix >= 10;
            if restamp { d.flows.touch_stamp(&key); }
            verdict_quic_fast(q, &a, !cached.blocked, restamp);
            return;
        }
    }
    // r220 QUIC 瘦身: 短头 (1-RTT) 首见无缓存等价于旧路
    // parse 失败分支的 plain 放行 (不钉/不写 flow/不记判定),
    // 跳过 Initial 解析尝试与探针表锁。长头照常全判定,
    // 拦截面不变 (短头本就解不出 SNI, 旧路也不判)。
    if pi.payload.first().map(|b| b & 0x80 == 0).unwrap_or(false) {
        d.note_conn(&a, Some(&pi), "", "ACCEPT", QUEUE_QUIC);
        verdict(q, &a, true);
        return;
    }
    // r207: 独立 0-RTT 检查移到 flow 缓存复用之后——已判
    // allow 的连接 0-RTT 早数据照常放行 (旧版在缓存前恒
    // DROP+钉 BLOCK connmark, 抖音等短暂无网); 无缓存的
    // 独立 0-RTT 只 plain verdict 丢本包, 不钉 connmark/
    // 不写 flow, 后续 Initial 还能判。
    if is_zero_rtt && !is_initial {
        d.note_conn(&a, Some(&pi), "", "DROP", QUEUE_QUIC);
        verdict(q, &a, false);
        return;
    }
    let ctx = QuicCtx { d, q, a: &a, pi: &pi, cfg: &cfg, start, key: key.clone(), cached, tag };
    match parse_initial_crypto_all(pi.payload) {
        QuicParse::Sni { candidates, .. } => ctx.judge(&candidates),
        QuicParse::Ech { candidates, .. } => {
            if !ctx.ech_block_only(&candidates) {
                ctx.ech_or_allow(&candidates);
            }
        }
        QuicParse::NoSni { segs } if !segs.is_empty() => {
            let hello = d
                .quic_probes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .add(&key, &segs, crate::sys::mono_secs());
            let (cands, err) = sni_candidates_from_client_hello_ech(&hello);
            match err {
                None => ctx.judge(&cands),
                Some(QuicError::Ech) => {
                    if !ctx.ech_block_only(&cands) {
                        ctx.ech_or_allow(&cands);
                    }
                }
                Some(_) => {
                    if client_hello_complete(&hello) {
                        ctx.ech_or_allow(&Candidates::default());
                    } else {
                        d.note_conn(&a, Some(&pi), "", "ACCEPT", QUEUE_QUIC);
                        verdict(q, &a, true); // 未判定完不打 connmark
                    }
                }
            }
        }
        _ => {
            if d.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).has(&key, crate::sys::mono_secs()) {
                d.note_conn(&a, Some(&pi), "", "ACCEPT", QUEUE_QUIC);
                verdict(q, &a, true); // 未判定完不打 connmark
                return;
            }
            // r207: ECH/IP 兜底只查 QUIC 端口长头解密失败
            // 形态; 表外端口/短头/自定义载荷不查 (见
            // quic_ech_fallback_eligible)。
            if quic_ech_fallback_eligible(pi.dst_port, pi.payload) {
                if let Some(domain) = d.ech_fallback_blocked(&pi, &cfg) {
                    d.flows.put(key.clone(), true);
                    d.blog.record_judged_blocked(Layer::Quic, true, elapsed_us(start), &domain, packet_uid(&a));
                    d.note_conn(&a, Some(&pi), &domain, "DROP", QUEUE_QUIC);
                    verdict_quic(q, &a, false);
                    return;
                }
            }
            // r201: 未知版本长头 (draft/gQUIC) 解不开恒放行是真漏,
            // 强形态直接 DROP, 客户端通常回落 v1 重试; 分片
            // Initial 首片同理丢首片。
            // r202: 未知版本 DROP 只限已知 QUIC 口, 全端口
            // 非 QUIC 大包误伤面大, 表外只判能解的 Initial。
            // r207: 分片同样只限 QUIC 口+长头形态, 其余放行;
            // 启发式 DROP 只 plain verdict 丢本包, 不钉
            // connmark、不写 flow——回落 v1/重传同四元组
            // 还能再判, 不整流钉死 (抖音短暂无网)。
            if quic_heuristic_drop(pi.dst_port, pi.frag, pi.payload) {
                d.blog.record_judged_layer(Layer::Quic, true, elapsed_us(start));
                d.note_conn(&a, Some(&pi), "", "DROP", QUEUE_QUIC);
                verdict(q, &a, false);
                return;
            }
            if pi.payload.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
                d.note_conn(&a, Some(&pi), "", "ACCEPT", QUEUE_QUIC);
                verdict(q, &a, true); // 未判定完不打 connmark
                return;
            }
            d.note_conn(&a, Some(&pi), "", "ACCEPT", QUEUE_QUIC);
            // 补漏: 短头首见 (无 flow 缓存, 没判过 Initial)
            // 不打 connmark、不写 flow 缓存、不记已判定 ——
            // plain 放行本包, 后续包还能查兜底/Initial (链上
            // connbytes 限包, 不会每包进队列到底)。此前
            // verdict_quic 钉 allow + put_ttl, 第二包起整流
            // 旁路, IP 学习更新后也再判不到。
            verdict(q, &a, true);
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
    if pi.payload.is_empty() || !matches!(pi.src_port, 53 | 5353 | 5355) {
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
    // r190: TCP 响应 seq 重组后逐帧判 (大 HTTPS/SVCB 应答
    // TC 后走 TCP, 旧版全漏); partial/give_up plain accept
    // 不钉, 重传会再判。
    let owned_frames: Vec<Vec<u8>>;
    let frames: Vec<&[u8]> = if pi.tcp {
        let key = flow_key(&pi);
        let (frames, _give_up) = d
            .dns_resp_probes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .append(&key, pi.seq, pi.payload, crate::sys::mono_secs());
        if frames.is_empty() {
            verdict(q, &a, true);
            return;
        }
        owned_frames = frames;
        owned_frames.iter().map(|f| f.as_slice()).collect()
    } else {
        vec![pi.payload]
    };
    for frame in &frames {
    let Some(resp) = parse_dns_response(frame) else {
        continue;
    };
    let engine = d.lists.engine();
    let sync = d.app.union_snapshot();
    let now = crate::sys::now_unix();
    let qnames: Vec<&str> = resp.qnames.iter().map(|s| s.as_str()).collect();
    let targets: Vec<nora_adblock_engine::ChainTarget> = resp
        .targets
        .iter()
        .map(|t| nora_adblock_engine::ChainTarget { name: &t.name, kind: match t.kind { nora_packet::ChainKind::Cname => nora_adblock_engine::ChainKind::Cname, nora_packet::ChainKind::Svcb => nora_adblock_engine::ChainKind::Svcb, nora_packet::ChainKind::Ech => nora_adblock_engine::ChainKind::Ech } })
        .collect();
    let res = engine.judge_dns_response(&qnames, &resp.qtypes, &targets, &sync, now);
    if !res.blocked {
        // r189: ECH public_name 不学习归因 (外层名不是真名)。
        let target_names: Vec<&str> = resp.targets.iter().filter(|t| t.kind != nora_packet::ChainKind::Ech).map(|t| t.name.as_str()).collect();
        d.app.learn_dns_resp_targets(&d.dir, &resp.qnames, &target_names);
    }
    // learn IP verdicts from answer addresses
    if !resp.addrs.is_empty() && !res.qname.is_empty() {
        let (mut q_explicit, mut q_blocked) = (res.q_explicit, res.q_blocked);
        if !res.q_judged && !res.blocked {
            q_explicit = engine.explicit_allow(res.qname, now);
            q_blocked = engine.blocked(res.qname, now);
        }
        // r166: 多地址一把锁批量学习
        // r201: 链尾/qname 是共享 CDN 时应答 IP 整片共用,
        // block 学习降级 seen, 防 ECH 兜底误杀同 IP 正常站。
        let shared_cdn = nora_adblock_engine::domain::is_shared_cdn_name(res.qname)
            || resp.targets.iter().any(|t| {
                t.kind != nora_packet::ChainKind::Ech
                    && nora_adblock_engine::domain::is_shared_cdn_name(&t.name)
            });
        if res.blocked {
            if let Some(t) = res.target {
                d.ip_verdict.learn_many(&resp.addrs, t, !shared_cdn, false, now);
            }
        } else if q_explicit || d.app.app_allow_domain(res.qname) {
            d.ip_verdict.learn_many(&resp.addrs, res.qname, false, true, now);
        } else if q_blocked && !shared_cdn {
            d.ip_verdict.learn_many(&resp.addrs, res.qname, true, false, now);
        } else {
            d.ip_verdict.learn_many(&resp.addrs, res.qname, false, false, now);
        }
    }
    if d.dns_count_once(&format!("resp:{}", res.qname), 0) {
        let us = elapsed_us(start);
        for (judged, layer, kind) in [
            (res.judged_cname, Layer::Cname, nora_adblock_engine::ChainKind::Cname),
            (res.judged_svcb, Layer::Svcb, nora_adblock_engine::ChainKind::Svcb),
            (resp.targets.iter().any(|t| t.kind == nora_packet::ChainKind::Ech), Layer::Ech, nora_adblock_engine::ChainKind::Ech),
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
        if pi.tcp {
            let key = flow_key(&pi);
            d.dns_resp_probes.lock().unwrap_or_else(|e| e.into_inner()).drop_flow(&key);
        }
        verdict(q, &a, false);
        return;
    }
    }
    verdict(q, &a, true);
}

/// refresh 活跃且目标是配置上游 = 自家建表/探针查询。
/// 结果连同上游表缓存 5s，uid0 热路径只读原子+比 IP。
fn is_builder_query(dir: &std::path::Path, dst: std::net::IpAddr) -> bool {
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Mutex;
    static LAST: AtomicI64 = AtomicI64::new(0);
    static VAL: Mutex<Option<(bool, Vec<std::net::IpAddr>)>> = Mutex::new(None);
    let now = crate::sys::now_unix();
    if now - LAST.load(Ordering::Relaxed) >= 5 {
        LAST.store(now, Ordering::Relaxed);
        let pid: i32 = std::fs::read_to_string(dir.join("run/ipblk.refresh.pid"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let alive = pid > 0 && std::path::Path::new(&format!("/proc/{pid}")).exists();
        let mut ups: Vec<std::net::IpAddr> = Vec::new();
        if alive {
            if let Ok(cfg) = std::fs::read_to_string(dir.join("config")) {
                for line in cfg.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        if matches!(k.trim(), "IPBLOCK_UPSTREAM" | "IPBLOCK_UPSTREAM2") {
                            if let Ok(ip) = v.trim().parse::<std::net::IpAddr>() {
                                ups.push(ip);
                            }
                        }
                    }
                }
            }
            if ups.is_empty() {
                ups = vec![
                    std::net::IpAddr::from([223, 5, 5, 5]),
                    std::net::IpAddr::from([119, 29, 29, 29]),
                ];
            }
        }
        *VAL.lock().unwrap_or_else(|e| e.into_inner()) = Some((alive, ups));
    }
    match &*VAL.lock().unwrap_or_else(|e| e.into_inner()) {
        Some((true, ups)) => ups.contains(&dst),
        _ => false,
    }
}
