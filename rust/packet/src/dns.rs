//! DNS query / response parsing, CNAME/DNAME/SVCB/HTTPS chain
//! targets, DNS-over-TCP framing, NXDOMAIN crafting.
//! Port of Go `parse.go` (query side), `dnsresp.go` (response
//! side) and `nxdomain.go` (response crafting).
//!
//! Fail-open is a hard requirement everywhere here: malformed
//! packets (truncation, compression-pointer loops, rdlen
//! overruns, absurd counts) parse as "nothing usable" and the
//! caller ACCEPTs — never break networking over a parse failure.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ip::PktInfo;
use crate::name::{clean_sni_name, dns_label_class, to_punycode_name, valid_parsed_name};

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_DNAME: u16 = 39;
pub const DNS_TYPE_SVCB: u16 = 64;
pub const DNS_TYPE_HTTPS: u16 = 65;

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

// ---------- query side ----------

/// Extract the first QNAME from a DNS message. For TCP transport
/// the 2-byte length prefix must already be stripped by the
/// caller (see [`strip_tcp_frame`] / [`split_tcp_frames`]).
pub fn parse_dns_query_name(msg: &[u8]) -> Option<String> {
    parse_dns_query_names(msg).into_iter().next()
}

/// Extract every QNAME in a DNS message (QDCOUNT questions).
/// fix54r37: questions are judged independently — a structurally
/// parseable but invalid question (bad chars, empty labels) is
/// skipped and later questions are still returned, instead of one
/// illegal first question letting the whole packet through. A
/// structurally broken question (truncation / label >63) cannot
/// be resynchronised, so parsing stops there but names already
/// collected are kept. Empty result = no usable name.
///
/// r50 additions, all judge-more / fail-open-preserving:
/// - QDCOUNT cap 16 -> 64 (the 17th question was a free pass).
/// - Compression pointers in QNAME are followed (bounded jumps,
///   loop-safe).
/// - A leading "*." wildcard label is kept ("*.ads.example.com"
///   resolves through the wildcard; the list matcher strips "*."),
///   instead of the '*' byte invalidating the whole question.
/// - A name whose labels are complete but whose QTYPE/QCLASS tail
///   is truncated (IP-fragmented first fragment) is still
///   returned: dropping that packet stops reassembly, while
///   discarding the name let the reassembled query through.
pub fn parse_dns_query_names(msg: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    parse_dns_query_names_each(msg, |name| {
        names.push(name.to_string());
        true
    });
    names
}

/// [`parse_dns_query_names`] without the Vec allocation: `f` is
/// called per usable name and may return false to stop early (a
/// blocked name needs no further parsing). The DNS handler is the
/// hot caller.
pub fn parse_dns_query_names_each(msg: &[u8], mut f: impl FnMut(&str) -> bool) {
    if msg.len() < 12 {
        return;
    }
    let mut qd = be16(&msg[4..6]) as usize;
    if qd < 1 {
        return;
    }
    if qd > 64 {
        qd = 64; // judge the first 64; a huge QDCOUNT is malformed anyway
    }
    let mut off = 12usize;
    let mut buf = [0u8; 253];
    for _ in 0..qd {
        let q_start = off;
        let mut n = 0usize; // bytes in buf for this question
        let mut labels = 0usize;
        let mut valid = true;
        let mut dot_in_label = false;
        let mut star_bad = false;
        let mut broken = false;
        // r191: 非 ASCII 标签不再整名丢弃; 记下成因, 结构完整
        // 时二遍收集原始标签转 punycode。hard_invalid = 其它
        // 非法字节/超长, 有它则不走转码回退。
        let mut non_ascii = false;
        let mut hard_invalid = false;
        let mut next: Option<usize> = None; // offset after the name (set at a pointer)
        let mut pos = off;
        let mut jumps = 0usize;
        loop {
            if pos >= msg.len() {
                broken = true;
                break;
            }
            let l = msg[pos] as usize;
            pos += 1;
            if l == 0 {
                break;
            }
            if l >= 0xc0 {
                // compression pointer (r50)
                if pos >= msg.len() || jumps >= 8 {
                    broken = true;
                    break;
                }
                let ptr = ((l & 0x3f) << 8) | msg[pos] as usize;
                pos += 1;
                if next.is_none() {
                    next = Some(pos);
                }
                if ptr >= msg.len() {
                    broken = true;
                    break;
                }
                pos = ptr;
                jumps += 1;
                continue;
            }
            if l > 63 || pos + l > msg.len() {
                broken = true; // truncation / reserved label types
                break;
            }
            labels += 1;
            if labels > 127 {
                // r61: legal 253-char names can carry 127 labels
                broken = true;
                break;
            }
            if valid {
                if n > 0 {
                    if n + 1 + l > buf.len() {
                        valid = false;
                        hard_invalid = true;
                    } else {
                        buf[n] = b'.';
                        n += 1;
                    }
                }
                if valid && n + l > buf.len() {
                    valid = false;
                    hard_invalid = true;
                }
                if valid {
                    for &c0 in &msg[pos..pos + l] {
                        let mut c = c0;
                        match dns_label_class(c) {
                            0 => {}
                            1 => c += b'a' - b'A',
                            2 => dot_in_label = true,
                            3 => {
                                // '*' only as the whole first label.
                                if labels != 1 || l != 1 {
                                    star_bad = true;
                                }
                            }
                            _ => {
                                valid = false;
                                if c >= 0x80 {
                                    non_ascii = true;
                                } else {
                                    hard_invalid = true;
                                }
                            }
                        }
                        if !valid {
                            break;
                        }
                        buf[n] = c;
                        n += 1;
                    }
                }
            }
            pos += l;
        }
        off = next.unwrap_or(pos);
        if broken {
            break;
        }
        let usable = labels > 0
            && valid
            && !star_bad
            && n > 0
            && !(dot_in_label
                && (buf[0] == b'.'
                    || buf[n - 1] == b'.'
                    || buf[..n].windows(2).any(|w| w == b"..")));
        // Skip QTYPE (2) + QCLASS (2) before the next question.
        // r50: a missing tail no longer discards a complete name
        // (fragmented first fragment); it just ends parsing.
        let tail_ok = off + 4 <= msg.len();
        if tail_ok {
            off += 4;
        }
        if usable {
            // Validated ASCII (label classes) above.
            let name = std::str::from_utf8(&buf[..n]).unwrap_or("");
            if !f(name) {
                return;
            }
        } else if non_ascii && !hard_invalid && !star_bad && labels > 0 {
            // r191: 原始 UTF-8 标签二遍收集转 punycode 照判。
            if let Some(name) = raw_name_to_punycode(msg, q_start) {
                if !f(&name) {
                    return;
                }
            }
        }
        if !tail_ok {
            break;
        }
    }
}

/// Remove the RFC 7766 2-byte length prefix of DNS-over-TCP
/// (first frame only). Returns the input unchanged when it holds
/// no complete frame — Go `stripTCPFrame` semantics.
pub fn strip_tcp_frame(b: &[u8]) -> &[u8] {
    match split_tcp_frames(b).into_iter().next() {
        Some(frame) => frame,
        None => b,
    }
}

/// Split a DNS-over-TCP payload into its length-prefixed frames
/// (fix54r37): a pipelined second query in the same packet used
/// to slip through unjudged. An incomplete trailing frame (stream
/// split across packets) is dropped — it cannot be judged whole
/// here; a payload with no complete frame yields an empty Vec.
/// At most 16 frames. A zero-length frame is skipped, not fatal
/// (r61: prefixing 00 00 must not fail-open the rest).
pub fn split_tcp_frames(b0: &[u8]) -> Vec<&[u8]> {
    let mut frames = Vec::new();
    let mut b = b0;
    while b.len() >= 2 {
        let n = be16(&b[0..2]) as usize;
        if n == 0 {
            b = &b[2..];
            continue;
        }
        if n > b.len() - 2 {
            break;
        }
        frames.push(&b[2..2 + n]);
        b = &b[2 + n..];
        if frames.len() >= 16 {
            break;
        }
    }
    frames
}

/// r191: 二遍收集原始标签 (跟压缩指针) 转 punycode。查询侧
/// 非 ASCII 回退用; 前导 "*." 通配标签保留, 其余 '*' 由
/// to_punycode_name 的 ASCII 标签校验拒绝。
fn raw_name_to_punycode(msg: &[u8], off: usize) -> Option<String> {
    let mut joined: Vec<u8> = Vec::new();
    let mut pos = off;
    let mut jumps = 0usize;
    let mut labels = 0usize;
    loop {
        if pos >= msg.len() {
            return None;
        }
        let l = msg[pos] as usize;
        pos += 1;
        if l == 0 {
            break;
        }
        if l >= 0xc0 {
            if pos >= msg.len() || jumps >= 8 {
                return None;
            }
            let ptr = ((l & 0x3f) << 8) | msg[pos] as usize;
            if ptr >= msg.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if l > 63 || pos + l > msg.len() {
            return None;
        }
        labels += 1;
        if labels > 127 || joined.len() + l + 1 > 768 {
            return None;
        }
        if !joined.is_empty() {
            joined.push(b'.');
        }
        joined.extend_from_slice(&msg[pos..pos + l]);
        pos += l;
    }
    if labels == 0 {
        return None;
    }
    to_punycode_name(&joined)
}

/// 只扫名字线缆结构 (标签/指针边界), 不校验字符。返回名字
/// 之后偏移。r191 部分解析用: 名字字符非法但结构完整时靠它
/// 跳过本 RR 继续判后面的, 而不是整包 fail-open。
fn scan_name_wire(msg: &[u8], off: usize) -> Option<usize> {
    let mut pos = off;
    loop {
        if pos >= msg.len() {
            return None;
        }
        let l = msg[pos] as usize;
        pos += 1;
        if l == 0 {
            return Some(pos);
        }
        if l >= 0xc0 {
            if pos >= msg.len() {
                return None;
            }
            return Some(pos + 1);
        }
        if l > 63 || pos + l > msg.len() {
            return None;
        }
        pos += l;
    }
}

// ---------- response side (CNAME / SVCB) ----------

/// Which chain layer a target came from (panel accounting:
/// layerCNAME | layerSVCB in Go).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainKind {
    Cname,
    Svcb,
    /// r189: SVCB/HTTPS ech= SvcParam 里 ECHConfig 的
    /// public_name (加密域名的外层公开名)。内层真名加密解不开,
    /// 公开名只做 block-only 判定, 永不学习/放行归因。
    Ech,
}

/// One alias target found in a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainTarget {
    pub kind: ChainKind,
    /// RR owner: only QNAME-reachable chains count (r61).
    pub owner: String,
    pub name: String,
    /// DNAME: owner is a parent of the queried name.
    pub dname: bool,
}

/// The parsed view of a DNS response the judge works on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsResponse {
    pub qnames: Vec<String>,
    pub qtypes: Vec<u16>,
    pub targets: Vec<ChainTarget>,
    /// A/AAAA answer addresses reachable from a QNAME (ECH IP
    /// learning).
    pub addrs: Vec<IpAddr>,
}

/// Decode one (possibly compressed) name at `off`. Returns the
/// normalised name and the offset just past the name in the
/// original stream (past the first pointer, if any). `None` on
/// any structural problem — callers fail open. A root name
/// (single zero byte) returns `""` so SVCB TargetName="." can be
/// told apart from a malformed name. Stricter than the query
/// parser: dot/star/other bytes inside a label are rejected.
pub fn read_dns_name(msg: &[u8], off: usize) -> Option<(String, usize)> {
    // r191: 标签原始字节收集后统一归一: ASCII 标签仍严校验
    // (dot/star/空格等拒绝), 非 ASCII 标签转 punycode 不丢弃。
    let mut joined: Vec<u8> = Vec::new();
    let mut next: Option<usize> = None;
    let mut pos = off;
    let mut jumps = 0usize;
    let mut labels = 0usize;
    loop {
        if pos >= msg.len() {
            return None;
        }
        let l = msg[pos] as usize;
        pos += 1;
        if l == 0 {
            break;
        }
        if l >= 0xc0 {
            // compression pointer
            if pos >= msg.len() || jumps >= 8 {
                return None;
            }
            let ptr = ((l & 0x3f) << 8) | msg[pos] as usize;
            pos += 1;
            if next.is_none() {
                next = Some(pos);
            }
            if ptr >= msg.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if l > 63 || pos + l > msg.len() {
            return None; // truncation / reserved label types
        }
        labels += 1;
        if labels > 127 {
            return None; // r61: 253-char name of 1-char labels is legal
        }
        if !joined.is_empty() {
            joined.push(b'.');
        }
        for &c in &msg[pos..pos + l] {
            if c < 0x80 && dns_label_class(c) > 1 {
                return None; // dot/star/other ASCII: not a hostname
            }
            joined.push(c);
        }
        if joined.len() > 768 {
            return None;
        }
        pos += l;
    }
    let next = next.unwrap_or(pos);
    if joined.is_empty() {
        return Some((String::new(), next)); // root "."
    }
    let name = if joined.is_ascii() {
        if joined.len() > 253 {
            return None;
        }
        let name = String::from_utf8(joined).ok()?.to_ascii_lowercase();
        if !valid_parsed_name(&name) {
            return None;
        }
        name
    } else {
        to_punycode_name(&joined)?
    };
    Some((name, next))
}

/// r189: SVCB SvcParams 解析 (RFC 9460 §2.1: key(2)+len(2)+value)。
/// 只取三样: ech(5) 的 ECHConfig public_name、ipv4hint(4)、
/// ipv6hint(6) 地址。结构坏只停本条 params, 不拖垮整响应
/// (fail-open 与判更多之间取判更多: 已读到的照判)。
fn parse_svc_params(
    mut p: &[u8],
    owner: &str,
    targets: &mut Vec<ChainTarget>,
    addrs: &mut Vec<(String, IpAddr)>,
) {
    while p.len() >= 4 {
        let key = be16(&p[0..2]);
        let len = be16(&p[2..4]) as usize;
        p = &p[4..];
        if len > p.len() {
            break;
        }
        let val = &p[..len];
        match key {
            5 => {
                for name in ech_public_names(val) {
                    targets.push(ChainTarget {
                        kind: ChainKind::Ech,
                        owner: owner.to_string(),
                        name,
                        dname: false,
                    });
                }
            }
            4 => {
                for c in val.chunks_exact(4) {
                    addrs.push((owner.to_string(), IpAddr::V4(Ipv4Addr::new(c[0], c[1], c[2], c[3]))));
                }
            }
            6 => {
                for c in val.chunks_exact(16) {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(c);
                    addrs.push((owner.to_string(), IpAddr::V6(Ipv6Addr::from(a))));
                }
            }
            _ => {}
        }
        p = &p[len..];
    }
}

/// ECHConfigList -> 每个 ECHConfig 的 public_name。
/// 格式 (draft-ietf-tls-esni / RFC 9849): list_len(2) +
/// [version(2) len(2) contents], contents = config_id(1)
/// kem_id(2) public_key(len16+bytes) cipher_suites(len16+bytes)
/// maximum_name_length(1) public_name(len8+bytes) ext(len16+..)。
/// r191: 认多版本 (草案 fe01..fe0d 布局同构, 只认 fe0d 时
/// 老服务端 ech= 整个漏判); 坏条跳过、已读保留; 末条 len
/// 超界时用剩余字节抢救已完整落入的 public_name; list_len
/// 超界按实际字节钳制。
pub fn ech_public_names(val: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if val.len() < 2 {
        return out;
    }
    let list_len = be16(&val[0..2]) as usize;
    let mut p = &val[2..];
    if list_len < p.len() {
        p = &p[..list_len];
    }
    while p.len() >= 4 {
        let version = be16(&p[0..2]);
        let len = be16(&p[2..4]) as usize;
        p = &p[4..];
        let truncated = len > p.len();
        let cfg = if truncated { p } else { &p[..len] };
        if (0xfe01..=0xfe0d).contains(&version) {
            if let Some(name) = ech_config_public_name(cfg) {
                if !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        if truncated || out.len() >= 4 {
            break;
        }
        p = &p[len..];
    }
    out
}

fn ech_config_public_name(cfg: &[u8]) -> Option<String> {
    // config_id(1) kem_id(2)
    let mut off = 3usize;
    // public_key: len16 + bytes
    if off + 2 > cfg.len() {
        return None;
    }
    off += 2 + be16(&cfg[off..off + 2]) as usize;
    // cipher_suites: len16 + bytes
    if off + 2 > cfg.len() {
        return None;
    }
    off += 2 + be16(&cfg[off..off + 2]) as usize;
    // maximum_name_length(1) public_name: len8 + bytes
    if off + 2 > cfg.len() {
        return None;
    }
    off += 1;
    let nlen = cfg[off] as usize;
    off += 1;
    if nlen == 0 || off + nlen > cfg.len() {
        return None;
    }
    // r191 校验放宽: 尾点/大写/前导 "*."/单标签/下划线/
    // 非 ASCII (转 punycode) 都是合法公开名形态, 与 SNI
    // 归一同口径 (clean_sni_name), 不再整条丢弃。
    clean_sni_name(&cfg[off..off + nlen])
}

/// Extract qnames, chain targets and answer addresses from a DNS
/// response message. `None` means not a response, or malformed
/// with nothing usable collected — the caller must ACCEPT
/// (fail-open). r191: a malformed/over-limit tail no longer
/// discards targets already collected (partial parse). A
/// well-formed response with no chain targets returns `Some`
/// with empty targets (the fast path).
///
/// Chain targets: CNAME(5)/DNAME(39) target names and
/// SVCB(64)/HTTPS(65) TargetNames (AliasMode and ServiceMode
/// both; TargetName="." means the owner itself; r189 ech=
/// public_name 与 hint 地址也提取). r61: only the chain
/// reachable from a QNAME is returned — records parked in
/// authority/additional under an unrelated owner neither block a
/// clean answer nor get learned into allow sets / IP caches.
/// DNAME at a parent rewrites the queried suffix for reachability.
pub fn parse_dns_response(msg: &[u8]) -> Option<DnsResponse> {
    if msg.len() < 12 {
        return None;
    }
    if msg[2] & 0x80 == 0 {
        return None; // QR=0: a query, not a response
    }
    let qd = be16(&msg[4..6]) as usize;
    let an = be16(&msg[6..8]) as usize;
    let ns = be16(&msg[8..10]) as usize;
    let ar = be16(&msg[10..12]) as usize;
    // r191 部分解析: 计数超限/单 RR 出错不再整包 fail-open。
    // 问题最多收集 64 个、其余只跳结构定位 RR 区; RR 最多判
    // 前 256 条; 坏 RR 能靠 rdlen 定位下一条就跳过本条继续,
    // 定位不了就停在该 RR。已收集的 CNAME/SVCB/ECH 目标与
    // 地址保留照判 (reachability 过滤照旧)。什么都没收集到
    // 且结构不完整时仍返回 None (与旧 fail-open 等价)。
    let mut complete = true;
    let total_rr = an + ns + ar;
    if total_rr > 256 {
        complete = false;
    }
    let mut r = DnsResponse::default();
    let mut raw_targets: Vec<ChainTarget> = Vec::new();
    let mut raw_addrs: Vec<(String, IpAddr)> = Vec::new();
    let mut off = 12usize;
    for qi in 0..qd {
        if qi < 64 {
            match read_dns_name(msg, off) {
                Some((name, next)) if !name.is_empty() && next + 4 <= msg.len() => {
                    r.qnames.push(name);
                    r.qtypes.push(be16(&msg[next..next + 2]));
                    off = next + 4;
                    continue;
                }
                _ => {}
            }
        }
        // 收集满/名字非法: 只跳结构, 保住 RR 区定位。
        complete = false;
        match scan_name_wire(msg, off) {
            Some(next) if next + 4 <= msg.len() => off = next + 4,
            _ => {
                // 问题区定位不了, RR 区无从找起。
                return None;
            }
        }
    }
    for _ in 0..total_rr.min(256) {
        let (owner, next) = match read_dns_name(msg, off) {
            Some(v) => v,
            None => {
                // owner 非法: 结构完整则跳过本 RR, 否则停。
                complete = false;
                match scan_name_wire(msg, off) {
                    Some(next) if next + 10 <= msg.len() => {
                        let rdlen = be16(&msg[next + 8..next + 10]) as usize;
                        if next + 10 + rdlen > msg.len() {
                            break;
                        }
                        off = next + 10 + rdlen;
                        continue;
                    }
                    _ => break,
                }
            }
        };
        if next + 10 > msg.len() {
            complete = false;
            break;
        }
        let rtype = be16(&msg[next..next + 2]);
        let rdlen = be16(&msg[next + 8..next + 10]) as usize;
        let rdata = next + 10;
        if rdata + rdlen > msg.len() {
            complete = false;
            break; // rdlen 超界: 停该 RR, 已收集保留
        }
        match rtype {
            DNS_TYPE_CNAME | DNS_TYPE_DNAME => {
                match read_dns_name(msg, rdata) {
                    Some((target, _)) if !target.is_empty() => {
                        raw_targets.push(ChainTarget {
                            kind: ChainKind::Cname,
                            owner: owner.clone(),
                            name: target,
                            dname: rtype == DNS_TYPE_DNAME,
                        });
                    }
                    _ => complete = false, // 坏目标跳过本 RR 继续
                }
            }
            DNS_TYPE_SVCB | DNS_TYPE_HTTPS => {
                // SvcPriority(2) + TargetName + SvcParams.
                // TargetName must not be compressed (RFC 9460
                // §2.2); read_dns_name follows pointers anyway,
                // which only ever judges more, never less.
                // r189: Params 也判: ech= 的 public_name
                // (block-only) 与 ipv4hint/ipv6hint 地址
                // (ECH IP 学习), 加密域名尽量解到外层。
                if rdlen < 3 {
                    complete = false;
                } else {
                    let (target, tend) = match read_dns_name(msg, rdata + 2) {
                        Some((target0, tend)) => {
                            let target = if target0.is_empty() {
                                owner.clone() // "." = the owner name itself
                            } else {
                                target0
                            };
                            (Some(target), tend)
                        }
                        None => {
                            // TargetName 非法但结构可扫: 目标丢弃,
                            // SvcParams (ech/hint) 照提取。
                            complete = false;
                            (
                                None,
                                scan_name_wire(msg, rdata + 2).unwrap_or(rdata + rdlen),
                            )
                        }
                    };
                    if let Some(target) = target {
                        if !target.is_empty() {
                            raw_targets.push(ChainTarget {
                                kind: ChainKind::Svcb,
                                owner: owner.clone(),
                                name: target,
                                dname: false,
                            });
                        }
                    }
                    let params = &msg[tend.min(rdata + rdlen)..rdata + rdlen];
                    parse_svc_params(params, &owner, &mut raw_targets, &mut raw_addrs);
                }
            }
            DNS_TYPE_A => {
                if rdlen == 4 {
                    raw_addrs.push((
                        owner.clone(),
                        IpAddr::V4(Ipv4Addr::new(
                            msg[rdata],
                            msg[rdata + 1],
                            msg[rdata + 2],
                            msg[rdata + 3],
                        )),
                    ));
                }
            }
            DNS_TYPE_AAAA => {
                if rdlen == 16 {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&msg[rdata..rdata + 16]);
                    raw_addrs.push((owner.clone(), IpAddr::V6(Ipv6Addr::from(a))));
                }
            }
            _ => {}
        }
        off = rdata + rdlen;
    }
    if !complete && raw_targets.is_empty() && raw_addrs.is_empty() {
        return None;
    }
    // r61 reachability closure from the QNAMEs.
    let mut reachable: HashSet<String> = r.qnames.iter().cloned().collect();
    loop {
        let mut progress = false;
        for t in &raw_targets {
            if reachable.contains(&t.name) {
                continue;
            }
            if reachable.contains(&t.owner) {
                reachable.insert(t.name.clone());
                progress = true;
                continue;
            }
            if t.dname && !t.owner.is_empty() {
                // DNAME at a parent rewrites the queried suffix:
                // a.b.example + DNAME b.example->c.net makes
                // a.c.net reachable.
                let suffix = format!(".{}", t.owner);
                let hit = reachable
                    .iter()
                    .find(|name| name.len() > t.owner.len() && name.ends_with(&suffix))
                    .cloned();
                if let Some(name) = hit {
                    let rewritten =
                        format!("{}{}", &name[..name.len() - t.owner.len()], t.name);
                    reachable.insert(rewritten);
                    reachable.insert(t.name.clone());
                    progress = true;
                }
            }
        }
        if !progress {
            break;
        }
    }
    for t in raw_targets {
        if reachable.contains(&t.owner) || reachable.contains(&t.name) {
            r.targets.push(t);
        }
    }
    for (owner, addr) in raw_addrs {
        if reachable.contains(&owner) {
            r.addrs.push(addr);
        }
    }
    Some(r)
}

// ---------- NXDOMAIN crafting (nxdomain.go) ----------

/// Length of the question section of a DNS message with `qd`
/// questions. Go `dnsQuestionLen` (qd capped at 16 here — the
/// crafting path, stricter than the judging path).
pub fn dns_question_len(msg: &[u8], qd: usize) -> Option<usize> {
    if msg.len() < 12 || qd < 1 || qd > 16 {
        return None;
    }
    let mut off = 12usize;
    for _ in 0..qd {
        loop {
            if off >= msg.len() {
                return None;
            }
            let l = msg[off] as usize;
            off += 1;
            if l == 0 {
                break;
            }
            if l > 63 || off + l > msg.len() {
                return None;
            }
            off += l;
        }
        if off + 4 > msg.len() {
            return None;
        }
        off += 4; // QTYPE + QCLASS
    }
    Some(off - 12)
}

fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += be16(&data[i..i + 2]) as u32;
        i += 2;
    }
    if data.len() % 2 == 1 {
        sum += (data[data.len() - 1] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_checksum_ipv6(src: &IpAddr, dst: &IpAddr, udp: &[u8]) -> u16 {
    // Pseudo-header: src(16) + dst(16) + length(4) + zeros(3) + next(1).
    let mut pseudo = Vec::with_capacity(40 + udp.len());
    if let IpAddr::V6(a) = src {
        pseudo.extend_from_slice(&a.octets());
    }
    if let IpAddr::V6(a) = dst {
        pseudo.extend_from_slice(&a.octets());
    }
    pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, crate::ip::PROTO_UDP]);
    pseudo.extend_from_slice(udp);
    ones_complement_checksum(&pseudo)
}

/// Craft an NXDOMAIN reply for an outgoing UDP DNS query
/// (src/dst swapped, QR=1 RA=1 RCODE=3, question kept verbatim,
/// lengths/checksums fixed). `None` means "cannot build" — the
/// caller must Drop. TCP DNS falls back to Drop (a correct TCP
/// response needs seq/ack tracking). `orig` is the raw IP packet
/// (TOS/ID are copied for IPv4). Go `buildNXDOMAINResponse`.
pub fn build_nxdomain_response(orig: &[u8], pi: &PktInfo) -> Option<Vec<u8>> {
    if !pi.udp
        || (pi.dst_port != 53 && pi.dst_port != 5353 && pi.dst_port != 5355)
        || pi.payload.len() < 12
    {
        return None; // r49 alt DNS port, r61: +5355 LLMNR
    }
    let msg = pi.payload;
    let qd = be16(&msg[4..6]) as usize;
    let qlen = dns_question_len(msg, qd)?;
    let dns_len = 12 + qlen;
    // DNS response: same ID, QR=1, copy RD + opcode, RA=1, RCODE=3.
    let mut resp_dns = vec![0u8; dns_len];
    resp_dns[0..2].copy_from_slice(&msg[0..2]);
    let qflags = be16(&msg[2..4]);
    let flags: u16 = 0x8000 | (qflags & 0x0100) | (qflags & 0x7800) | 0x0080 | 0x0003;
    resp_dns[2..4].copy_from_slice(&flags.to_be_bytes());
    resp_dns[4..6].copy_from_slice(&(qd as u16).to_be_bytes());
    resp_dns[12..].copy_from_slice(&msg[12..12 + qlen]);

    let udp_len = 8 + dns_len;
    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&pi.dst_port.to_be_bytes()); // answer from the queried port
    udp[2..4].copy_from_slice(&pi.src_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(&resp_dns);

    match pi.family {
        4 => {
            if orig.len() < 20 {
                return None;
            }
            let mut pkt = vec![0u8; 20 + udp_len];
            pkt[0] = 0x45;
            pkt[1] = orig[1]; // TOS
            let total_len = pkt.len() as u16;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[4..6].copy_from_slice(&orig[4..6]); // ID
            pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            pkt[8] = 64;
            pkt[9] = crate::ip::PROTO_UDP;
            if let IpAddr::V4(a) = pi.dst {
                pkt[12..16].copy_from_slice(&a.octets());
            }
            if let IpAddr::V4(a) = pi.src {
                pkt[16..20].copy_from_slice(&a.octets());
            }
            let cs = ones_complement_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&cs.to_be_bytes());
            pkt[20..].copy_from_slice(&udp);
            // IPv4 UDP checksum is optional; 0 is accepted.
            Some(pkt)
        }
        6 => {
            let mut pkt = vec![0u8; 40 + udp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = crate::ip::PROTO_UDP;
            pkt[7] = 64;
            if let IpAddr::V6(a) = pi.dst {
                pkt[8..24].copy_from_slice(&a.octets());
            }
            if let IpAddr::V6(a) = pi.src {
                pkt[24..40].copy_from_slice(&a.octets());
            }
            pkt[40..].copy_from_slice(&udp);
            let mut cs = udp_checksum_ipv6(&pi.dst, &pi.src, &pkt[40..]);
            if cs == 0 {
                cs = 0xffff;
            }
            pkt[46..48].copy_from_slice(&cs.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}
