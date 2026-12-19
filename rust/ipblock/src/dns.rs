// Hand-rolled UDP/TCP DNS (std only): specified upstreams, TTLs,
// NXDOMAIN/NODATA vs network-failure distinction, EDNS0, TC->TCP,
// retransmits, hedged upstream racing, adaptive timeout/hedge/grace.
// Faithful port of the Go dns.go.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::store::{format_ip, parse_addr_go, unmap};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const HEDGE_DELAY: Duration = Duration::from_millis(250);
const ANSWER_GRACE: Duration = Duration::from_millis(500); // r124 AAAA 慢于 200ms 被丢
const RETRANSMIT_FIRST: Duration = Duration::from_millis(650); // r154: 400 太早，上游忙时回复未到就重发，流量翻倍加剧限流
const RETRANSMIT_MAX: u32 = 2;

/// SO_MARK magic mirroring the daemon SelfMark (fix54r45): our own
/// queries RETURN before the daemon DNS capture queue. r87: low 20
/// bits stay clear (Android netd fwmark fields: netId/explicit/
/// protected/permission); the socket mark adds the default
/// network's explicit netId mark discovered from `ip rule`, else
/// root sockets on vivo-style policy routing die ENETUNREACH
/// (main table has no default route).
const SELF_MARK: u32 = 0x4E50_0000;

/// r171: 出口 mark 改为可轮换通道。诊断 1600: 守护 plain
/// SELF_MARK 探针 ok, ipblock 刷新 309 全败 1 秒结束——旧版
/// OnceLock 选定一个 mark 后整轮不换, 探针域名 (example/baidu,
/// 哪条拦截面都放行) 活不代表批量域名活。候选顺序改与守护
/// fetch 一致: plain SELF_MARK 先行 (探针实测通过才选), explicit
/// netId marks 随后; 批量大面积失败时 main 调 rotate_egress_mark
/// 换下一候选重试, 不再一棵树吊死。
static EGRESS_MARK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static EGRESS_CANDIDATES: OnceLock<Vec<u32>> = OnceLock::new();

fn egress_candidates_cached() -> &'static Vec<u32> {
    EGRESS_CANDIDATES.get_or_init(|| {
        let mut rules = String::new();
        for args in [["rule", "show"].as_slice(), ["-6", "rule", "show"].as_slice()] {
            for bin in ["ip", "/system/bin/ip"] {
                if let Ok(out) = std::process::Command::new(bin).args(args).output() {
                    if !out.stdout.is_empty() {
                        rules.push_str(&String::from_utf8_lossy(&out.stdout));
                        break;
                    }
                }
            }
        }
        egress_candidates(&rules)
    })
}

fn egress_mark() -> u32 {
    use std::sync::atomic::Ordering::Relaxed;
    let cur = EGRESS_MARK.load(Relaxed);
    if cur != 0 {
        return cur;
    }
    // 首选需探针实测: 串行化避免 64 worker 同时探针洪泛。
    static INIT: Mutex<()> = Mutex::new(());
    let _g = INIT.lock().unwrap();
    let cur = EGRESS_MARK.load(Relaxed);
    if cur != 0 {
        return cur;
    }
    // r168: 每个候选 mark 真发 DNS 查询, 有干净应答才选。
    for &mark in egress_candidates_cached() {
        if dns_probe_mark(mark) {
            EGRESS_MARK.store(mark, Relaxed);
            return mark;
        }
    }
    EGRESS_MARK.store(SELF_MARK, Relaxed);
    SELF_MARK
}

/// r171: 批量失败后换下一出口候选 (plain -> explicit netId... ->
/// 回绕 plain)。不做探针: 重试轮的真实批量任务就是探针, 探针
/// 域名干净活不代表批量活 (诊断 1600)。
pub fn rotate_egress_mark() -> u32 {
    use std::sync::atomic::Ordering::Relaxed;
    let cands = egress_candidates_cached();
    let cur = EGRESS_MARK.load(Relaxed);
    let idx = cands.iter().position(|&m| m == cur).unwrap_or(usize::MAX);
    let next = cands[(idx.wrapping_add(1)) % cands.len()];
    EGRESS_MARK.store(next, Relaxed);
    next
}

/// 当前出口 mark (未探针时 SELF_MARK), 供 state 诊断字段。
pub fn current_egress_mark() -> u32 {
    use std::sync::atomic::Ordering::Relaxed;
    let cur = EGRESS_MARK.load(Relaxed);
    if cur == 0 { SELF_MARK } else { cur }
}

/// r171: TCP53-only 通道开关。UDP 面被劫持/限流快速
/// SERVFAIL/REFUSED 时, 重试轮切 TCP 绕 UDP 劫持面。
static TCP_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_tcp_only(on: bool) {
    TCP_ONLY.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn tcp_only() -> bool {
    TCP_ONLY.load(std::sync::atomic::Ordering::Relaxed)
}

// r171: exchange 错误分类计数, 进 state 供诊断定性
// (REFUSED/SERVFAIL 快速 = 拦截面应答; timeout = 出口真死;
// other 含 ENETUNREACH/ECONNREFUSED 本地快速失败)。
static ERR_CNT_SERVFAIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ERR_CNT_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ERR_CNT_TIMEOUT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ERR_CNT_OTHER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn reset_error_stats() {
    use std::sync::atomic::Ordering::Relaxed;
    for c in [&ERR_CNT_SERVFAIL, &ERR_CNT_REFUSED, &ERR_CNT_TIMEOUT, &ERR_CNT_OTHER] {
        c.store(0, Relaxed);
    }
}

/// (servfail, refused, timeout, other)
pub fn error_stats() -> (u64, u64, u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (
        ERR_CNT_SERVFAIL.load(Relaxed),
        ERR_CNT_REFUSED.load(Relaxed),
        ERR_CNT_TIMEOUT.load(Relaxed),
        ERR_CNT_OTHER.load(Relaxed),
    )
}

fn note_exchange_result(r: &Result<DnsResponse, String>) {
    use std::sync::atomic::Ordering::Relaxed;
    match r {
        Ok(resp) if resp.rcode == 2 => {
            ERR_CNT_SERVFAIL.fetch_add(1, Relaxed);
        }
        Ok(resp) if resp.rcode == 5 => {
            ERR_CNT_REFUSED.fetch_add(1, Relaxed);
        }
        Ok(_) => {}
        Err(e) if e == ERR_TIMEOUT => {
            ERR_CNT_TIMEOUT.fetch_add(1, Relaxed);
        }
        Err(_) => {
            ERR_CNT_OTHER.fetch_add(1, Relaxed);
        }
    }
}

/// r169/r171: 从 `ip rule` 文本提 netd explicit marks (explicit
/// 位置位、mask 覆盖低 17 位), 每个 netId 试 permission 3/0。
/// r171 顺序改 plain SELF_MARK 先行 (与守护 fetch/探针一致,
/// 诊断 1600 plain 探针 ok 而 explicit 通道批量全败), explicit
/// 随后供 rotate 换通道。无 explicit 候选 = [SELF_MARK]。
fn egress_candidates(rules: &str) -> Vec<u32> {
    let mut candidates: Vec<u32> = vec![SELF_MARK];
    let mut seen: Vec<u32> = Vec::new();
    for line in rules.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        for w in toks.windows(2) {
            if w[0] != "fwmark" {
                continue;
            }
            let Some((v, m)) = w[1].split_once('/') else { continue };
            let parse = |x: &str| {
                x.strip_prefix("0x")
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .or_else(|| x.parse().ok())
            };
            let (Some(value), Some(mask)) = (parse(v), parse(m)) else { continue };
            if mask & 0x1_ffff != 0x1_ffff || value & (1 << 16) == 0 {
                continue;
            }
            let net_id = value & 0xffff;
            if net_id == 0 || seen.contains(&net_id) {
                continue;
            }
            seen.push(net_id);
            for permission in [3u32, 0] {
                candidates.push(
                    SELF_MARK | net_id | (1 << 16) | (1 << 17) | (permission << 18),
                );
            }
        }
    }
    candidates
}

/// r169: 探针应答须 rcode=0、有答案、且答案全非 bogus
/// (198.18.0.0/15 fake-ip/私有/保留, 见 store::is_bogus_ip)——
/// 被代理 fake-ip 面或拦截面应答不算出口活。
fn probe_answer_ok(resp: &DnsResponse) -> bool {
    resp.rcode == 0
        && !resp.answers.is_empty()
        && resp.answers.iter().all(|a| !crate::store::is_bogus_ip(a.ip))
}

/// r168/r169: 带 mark 真发 DNS 查询探出口。example.com 与
/// www.baidu.com 两发都应答且答案干净才算 ok (一发被拦截面
/// 放行不算活); 首发失败短路, 死候选只花一个超时。
fn dns_probe_mark(mark: u32) -> bool {
    dns_probe_one(mark, "example.com") && dns_probe_one(mark, "www.baidu.com")
}

fn dns_probe_one(mark: u32, domain: &str) -> bool {
    // r171: 两上游任一应答算活 (单上游被限流/劫持不误杀通道)。
    dns_probe_upstream(mark, domain, "223.5.5.5:53")
        || dns_probe_upstream(mark, domain, "119.29.29.29:53")
}

fn dns_probe_upstream(mark: u32, domain: &str, upstream: &str) -> bool {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if !set_mark(sock.as_raw_fd(), mark) {
            return false;
        }
    }
    if sock.connect(upstream).is_err() {
        return false;
    }
    let id = new_query_id();
    if sock.send(&build_query(id, domain, QTYPE_A)).is_err() {
        return false;
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(800)));
    let mut buf = [0u8; 2048];
    match sock.recv(&mut buf) {
        Ok(n) => parse_answers(&buf[..n], id, domain, QTYPE_A)
            .map(|r| probe_answer_ok(&r))
            .unwrap_or(false),
        Err(_) => false,
    }
}

pub const ERR_NXDOMAIN: &str = "nxdomain";
pub const ERR_NODATA: &str = "nodata";
pub const ERR_TIMEOUT: &str = "timeout";
pub const ERR_TRUNCATED: &str = "truncated response";
const ERR_QUESTION_MISMATCH: &str = "question mismatch";
const ERR_ID_MISMATCH: &str = "id mismatch";

/// Exchange function seam (tests inject a fake upstream).
pub type ExchangeFn = dyn Fn(SocketAddr, &str, u16, Instant) -> Result<DnsResponse, String>
    + Send
    + Sync;

/// Go %q quoting for error strings like: bad upstream "notanip"
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Bare IP (port 53) or ip:port ([v6]:port). Hostnames rejected.
pub fn parse_upstream(s: &str) -> Result<SocketAddr, String> {
    let s = s.trim();
    if let Some(ip) = parse_addr_go(s) {
        return Ok(SocketAddr::new(ip, 53));
    }
    // net.SplitHostPort semantics, then IP + port validation.
    let (host, port_str): (&str, &str) = if let Some(rest) = s.strip_prefix('[') {
        match rest.find(']') {
            Some(i) if rest[i + 1..].starts_with(':') => (&rest[..i], &rest[i + 2..]),
            _ => return Err(format!("bad upstream {}", go_quote(s))),
        }
    } else {
        match s.rfind(':') {
            Some(i) if !s[..i].contains(':') => (&s[..i], &s[i + 1..]),
            _ => return Err(format!("bad upstream {}", go_quote(s))),
        }
    };
    if let Some(ip) = parse_addr_go(host) {
        // Go SplitHostPort requires a digits-only port.
        if !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(port) = port_str.parse::<u32>() {
                if (1..=65535).contains(&port) {
                    return Ok(SocketAddr::new(ip, port as u16));
                }
            }
        }
    }
    Err(format!("bad upstream {}", go_quote(s)))
}

/// Lenient like the original: bad_domain / com are queried; only
/// length/character violations are refused (counted query_fail).
pub fn valid_domain(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 {
        return false;
    }
    for label in d.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if !label
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        {
            return false;
        }
    }
    true
}

fn new_query_id() -> u16 {
    let mut b = [0u8; 2];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut b).is_ok() {
            return u16::from_be_bytes(b);
        }
    }
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    n as u16
}

/// One-question query, RD=1, EDNS0 OPT UDP 4096 (fix54r37).
pub fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(12 + domain.len() + 6 + 11);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    buf.extend_from_slice(&[0, 0, 0, 0]); // ANCOUNT, NSCOUNT
    buf.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT: OPT
    for label in domain.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&QCLASS_IN.to_be_bytes());
    // OPT RR: root, type 41, class = UDP size 4096, ttl 0, rdlen 0.
    buf.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
    buf
}

#[derive(Clone, Debug)]
pub struct DnsAnswer {
    pub ip: IpAddr,
    pub ttl: u32,
    /// fix54r46: CNAME chain tail / owner under a shared CDN suffix.
    pub shared_cdn: bool,
}

// r207: 与 engine domain::SHARED_CDN_SUFFIXES 同表 (字节系共享域)。
pub const SHARED_CDN_SUFFIXES: [&str; 35] = [
    "cloudfront.net", "akamai.net", "akamaiedge.net", "akamaized.net",
    "edgesuite.net", "edgekey.net", "fastly.net", "azureedge.net",
    "azurefd.net", "cloudflare.net", "cdn77.org", "keycdn.com",
    "b-cdn.net", "llnwd.net", "cdngc.net", "googleusercontent.com",
    "amazonaws.com", "githubusercontent.com",
    "amemv.com", "snssdk.com", "byteimg.com", "pstatp.com",
    "zijieapi.com", "douyincdn.com", "douyinstatic.com", "douyinvod.com",
    "douyinpic.com", "toutiaoapi.com", "bytedanceapi.com", "volces.com",
    // r210: 与 engine 同步 (ndcpp 等字节内容 CDN, 免 IP 误杀)
    "ndcpp.com", "ndcimgs.com", "iesdouyin.com",
    "toutiaoimg.com", "toutiaovod.com",
];

pub fn is_shared_cdn_name(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_lowercase();
    SHARED_CDN_SUFFIXES
        .iter()
        .any(|suf| name == *suf || name.ends_with(&format!(".{}", suf)))
}

#[derive(Clone, Debug, Default)]
pub struct DnsResponse {
    pub rcode: i32,
    pub truncated: bool,
    pub answers: Vec<DnsAnswer>,
}

#[allow(dead_code)]
fn skip_name(msg: &[u8], mut off: usize) -> Result<usize, String> {
    loop {
        if off >= msg.len() {
            return Err("name out of bounds".into());
        }
        let l = msg[off] as usize;
        if l == 0 {
            return Ok(off + 1);
        } else if l & 0xC0 == 0xC0 {
            if off + 2 > msg.len() {
                return Err("pointer out of bounds".into());
            }
            return Ok(off + 2);
        } else if l & 0xC0 != 0 {
            return Err("bad label type".into());
        } else {
            off += 1 + l;
            if off > msg.len() {
                return Err("label out of bounds".into());
            }
        }
    }
}

/// Read a (possibly compressed) name; lowercase dotted, plus the
/// offset after the name (after the first pointer).
fn read_name(msg: &[u8], mut off: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut next: Option<usize> = None;
    let mut jumps = 0;
    loop {
        if off >= msg.len() {
            return Err("name out of bounds".into());
        }
        let l = msg[off] as usize;
        if l == 0 {
            if next.is_none() {
                next = Some(off + 1);
            }
            return Ok((labels.join(".").to_lowercase(), next.unwrap()));
        } else if l & 0xC0 == 0xC0 {
            if off + 2 > msg.len() {
                return Err("pointer out of bounds".into());
            }
            if next.is_none() {
                next = Some(off + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return Err("pointer loop".into());
            }
            off = (u16::from_be_bytes([msg[off], msg[off + 1]]) & 0x3FFF) as usize;
        } else if l & 0xC0 != 0 {
            return Err("bad label type".into());
        } else {
            off += 1;
            if off + l > msg.len() {
                return Err("label out of bounds".into());
            }
            labels.push(String::from_utf8_lossy(&msg[off..off + l]).into_owned());
            off += l;
            if labels.len() > 127 {
                return Err("too many labels".into());
            }
        }
    }
}

/// Parse a response: ID/QR/question must match the query
/// (fix54r37); collect A/AAAA answers, mark shared-CDN tails.
pub fn parse_answers(
    msg: &[u8],
    want_id: u16,
    want_domain: &str,
    want_qtype: u16,
) -> Result<DnsResponse, String> {
    let mut resp = DnsResponse::default();
    if msg.len() < 12 {
        return Err("short response".into());
    }
    if u16::from_be_bytes([msg[0], msg[1]]) != want_id {
        return Err(ERR_ID_MISMATCH.into());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return Err("not a response".into());
    }
    resp.truncated = flags & 0x0200 != 0;
    resp.rcode = (flags & 0x000F) as i32;
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if qd < 1 {
        return Err(ERR_QUESTION_MISMATCH.into());
    }
    let mut off = 12usize;
    for i in 0..qd {
        let (qname, next) = read_name(msg, off)?;
        off = next;
        if off + 4 > msg.len() {
            return Err("question out of bounds".into());
        }
        let qtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let qclass = u16::from_be_bytes([msg[off + 2], msg[off + 3]]);
        off += 4;
        if i == 0 && !want_domain.is_empty() {
            let want = want_domain
                .strip_suffix('.')
                .unwrap_or(want_domain)
                .to_lowercase();
            if qname != want || qtype != want_qtype || qclass != QCLASS_IN {
                return Err(ERR_QUESTION_MISMATCH.into());
            }
        }
    }
    let mut cnames: HashMap<String, String> = HashMap::new();
    let mut raw: Vec<(String, DnsAnswer)> = Vec::new();
    for _ in 0..an {
        let (owner, next) = read_name(msg, off)?;
        off = next;
        if off + 10 > msg.len() {
            return Err("rr header out of bounds".into());
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let ttl = u32::from_be_bytes([msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            return Err("rdata out of bounds".into());
        }
        let rdata = &msg[off..off + rdlen];
        match (rtype, rdlen) {
            (5, _) => {
                if let Ok((target, _)) = read_name(msg, off) {
                    if !target.is_empty() {
                        cnames.insert(owner, target);
                    }
                }
            }
            (QTYPE_A, 4) => raw.push((
                owner,
                DnsAnswer {
                    ip: IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]]),
                    ttl,
                    shared_cdn: false,
                },
            )),
            (QTYPE_AAAA, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(rdata);
                raw.push((
                    owner,
                    DnsAnswer { ip: unmap(IpAddr::from(b)), ttl, shared_cdn: false },
                ));
            }
            _ => {}
        }
        off += rdlen;
    }
    let mut tail = want_domain.trim_end_matches('.').to_lowercase();
    for _ in 0..16 {
        match cnames.get(&tail) {
            Some(next) => tail = next.clone(),
            None => break,
        }
    }
    let tail_shared = is_shared_cdn_name(&tail);
    for (owner, mut ans) in raw {
        ans.shared_cdn = tail_shared || is_shared_cdn_name(&owner);
        resp.answers.push(ans);
    }
    Ok(resp)
}

// ---------- socket exchange ----------

#[cfg(unix)]
fn set_mark(fd: std::os::unix::io::RawFd, mark: u32) -> bool {
    // SO_MARK=36；失败必须可见：无 mark 查询会被自家守护拦截并
    // 污染统计/负缓存（r152），宁可本轮 fail 不静默发。
    extern "C" {
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const std::ffi::c_void, optlen: u32) -> i32;
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut std::ffi::c_void, optlen: *mut u32) -> i32;
    }
    let v: i32 = mark as i32;
    let rc = unsafe { setsockopt(fd, 1, 36, &v as *const i32 as *const std::ffi::c_void, 4) };
    if rc != 0 {
        return false;
    }
    let mut got: i32 = 0;
    let mut len: u32 = 4;
    let rc = unsafe { getsockopt(fd, 1, 36, &mut got as *mut i32 as *mut std::ffi::c_void, &mut len) };
    rc == 0 && got as u32 == mark
}

#[cfg(unix)]
fn set_self_mark(fd: std::os::unix::io::RawFd) -> bool {
    set_mark(fd, egress_mark())
}

fn wrap_timeout(e: &std::io::Error, op: &str, upstream: SocketAddr) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => ERR_TIMEOUT.to_string(),
        ErrorKind::ConnectionRefused => format!(
            "{} udp {}:{}: {}: connection refused",
            op,
            format_ip(upstream.ip()),
            upstream.port(),
            op
        ),
        _ => format!(
            "{} udp {}:{}: {}",
            op,
            format_ip(upstream.ip()),
            upstream.port(),
            e.to_string().to_lowercase()
        ),
    }
}

pub fn exchange(
    upstream: SocketAddr,
    domain: &str,
    qtype: u16,
    deadline: Instant,
) -> Result<DnsResponse, String> {
    // r171: TCP53-only 通道 (重试轮绕 UDP 劫持/限流面)。
    let r = if tcp_only() {
        exchange_tcp(upstream, domain, qtype, deadline)
    } else {
        exchange_udp(upstream, domain, qtype, deadline)
    };
    note_exchange_result(&r);
    r
}

fn exchange_udp(
    upstream: SocketAddr,
    domain: &str,
    qtype: u16,
    deadline: Instant,
) -> Result<DnsResponse, String> {
    let bind: SocketAddr = if upstream.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind)
        .map_err(|e| format!("dial udp {}: {}", upstream, e.to_string().to_lowercase()))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if !set_self_mark(sock.as_raw_fd()) {
            // 可见降级：守护侧 refresh 豁免兜底不记账/不拦截
            use std::sync::atomic::{AtomicBool, Ordering};
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                eprintln!("nora-ipblock: SO_MARK failed, relying on daemon refresh exemption");
            }
        }
    }
    sock.connect(upstream)
        .map_err(|e| format!("dial udp {}: connect: {}", upstream, e.to_string().to_lowercase()))?;
    exchange_conn(&sock, upstream, domain, qtype, deadline)
}

/// Send/retransmit/receive loop (r50 retransmit schedule: resend
/// same packet after 400ms, then 800ms, at most 2 resends).
fn exchange_conn(
    sock: &UdpSocket,
    upstream: SocketAddr,
    domain: &str,
    qtype: u16,
    deadline: Instant,
) -> Result<DnsResponse, String> {
    let id = new_query_id();
    let query = build_query(id, domain, qtype);
    sock.send(&query).map_err(|e| wrap_timeout(&e, "write", upstream))?;
    let mut resend_at = Instant::now() + RETRANSMIT_FIRST;
    let mut resend_wait = RETRANSMIT_FIRST;
    let mut resends = 0u32;
    let mut buf = [0u8; 4096];
    loop {
        let mut read_deadline = deadline;
        if resends < RETRANSMIT_MAX && resend_at < read_deadline {
            read_deadline = resend_at;
        }
        let now = Instant::now();
        if read_deadline <= now {
            // Past deadline: a read would time out immediately.
            if resends < RETRANSMIT_MAX && now < deadline {
                resends += 1;
                resend_wait *= 2;
                resend_at = Instant::now() + resend_wait;
                sock.send(&query).map_err(|e| wrap_timeout(&e, "write", upstream))?;
                continue;
            }
            return Err(ERR_TIMEOUT.to_string());
        }
        sock.set_read_timeout(Some(read_deadline - now))
            .map_err(|e| e.to_string())?;
        match sock.recv(&mut buf) {
            Ok(n) => match parse_answers(&buf[..n], id, domain, qtype) {
                Ok(r) => {
                    if r.truncated {
                        return exchange_tcp(upstream, domain, qtype, deadline);
                    }
                    // r161/r171: UDP 被代理 DNS 劫持时拦截域名回
                    // SERVFAIL/REFUSED（放行域名正常），改 TCP53
                    // 再试一次绕 UDP 劫持面。r171 扩到 AAAA (旧版
                    // 只救 A, AAAA 快速 REFUSED 仍记失败)。
                    if (r.rcode == 2 || r.rcode == 5)
                        && deadline.saturating_duration_since(Instant::now())
                            > Duration::from_millis(300)
                    {
                        if let Ok(tcp) = exchange_tcp(upstream, domain, qtype, deadline) {
                            if tcp.rcode == 0 {
                                return Ok(tcp);
                            }
                        }
                    }
                    return Ok(r);
                }
                Err(e) => {
                    if (e == ERR_ID_MISMATCH || e == ERR_QUESTION_MISMATCH)
                        && Instant::now() < deadline
                    {
                        continue;
                    }
                    return Err(e);
                }
            },
            Err(e) => {
                // r171: EINTR 不是失败, 继续等应答 (沙箱实测
                // recv 被信号打断直接记失败; 真机信号面同理)。
                if e.kind() == std::io::ErrorKind::Interrupted && Instant::now() < deadline {
                    continue;
                }
                // r171: ICMP port-unreachable 快速 ECONNREFUSED
                // (拦截面丢弃/拒答) 改 TCP53 再试一次。
                if e.kind() == std::io::ErrorKind::ConnectionRefused
                    && deadline.saturating_duration_since(Instant::now())
                        > Duration::from_millis(300)
                {
                    if let Ok(tcp) = exchange_tcp(upstream, domain, qtype, deadline) {
                        if tcp.rcode == 0 {
                            return Ok(tcp);
                        }
                    }
                }
                let wrapped = wrap_timeout(&e, "read", upstream);
                if wrapped == ERR_TIMEOUT
                    && resends < RETRANSMIT_MAX
                    && Instant::now() < deadline
                {
                    resends += 1;
                    resend_wait *= 2;
                    resend_at = Instant::now() + resend_wait;
                    sock.send(&query).map_err(|e| wrap_timeout(&e, "write", upstream))?;
                    continue;
                }
                return Err(wrapped);
            }
        }
    }
}

/// TCP connect with egress mark applied BEFORE connect (r87:
/// marking after connect cannot change the already-chosen route
/// under Android policy routing).
#[cfg(unix)]
fn connect_tcp_marked(addr: &SocketAddr, deadline: Instant) -> std::io::Result<TcpStream> {
    use std::os::unix::io::FromRawFd;
    extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn connect(fd: i32, addr: *const u8, len: u32) -> i32;
        fn close(fd: i32) -> i32;
        fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
        fn getsockopt(fd: i32, level: i32, name: i32, val: *mut u8, len: *mut u32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    let domain: i32 = if addr.is_ipv6() { 10 } else { 2 };
    // SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK
    let fd = unsafe { socket(domain, 1 | 0o2000000 | 0o4000, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    set_self_mark(fd);
    let (buf, len): ([u8; 28], u32) = match addr {
        SocketAddr::V4(a) => {
            let mut b = [0u8; 28];
            b[0..2].copy_from_slice(&(2u16).to_ne_bytes());
            b[2..4].copy_from_slice(&a.port().to_be_bytes());
            b[4..8].copy_from_slice(&a.ip().octets());
            (b, 16)
        }
        SocketAddr::V6(a) => {
            let mut b = [0u8; 28];
            b[0..2].copy_from_slice(&(10u16).to_ne_bytes());
            b[2..4].copy_from_slice(&a.port().to_be_bytes());
            b[8..24].copy_from_slice(&a.ip().octets());
            b[24..28].copy_from_slice(&a.scope_id().to_ne_bytes());
            (b, 28)
        }
    };
    if unsafe { connect(fd, buf.as_ptr(), len) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(115) {
            // EINPROGRESS
            unsafe { close(fd) };
            return Err(e);
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        let mut pfd = PollFd { fd, events: 0x4, revents: 0 };
        if unsafe { poll(&mut pfd, 1, remain.as_millis().min(i32::MAX as u128) as i32) } <= 0 {
            unsafe { close(fd) };
            return Err(std::io::Error::from_raw_os_error(110));
        }
        let mut so_err: i32 = 0;
        let mut olen: u32 = 4;
        let grc = unsafe {
            getsockopt(fd, 1, 4, &mut so_err as *mut i32 as *mut u8, &mut olen)
        };
        if grc != 0 || so_err != 0 {
            let e = if so_err != 0 {
                std::io::Error::from_raw_os_error(so_err)
            } else {
                std::io::Error::last_os_error()
            };
            unsafe { close(fd) };
            return Err(e);
        }
    }
    unsafe {
        let flags = fcntl(fd, 3 /* F_GETFL */);
        if flags >= 0 {
            fcntl(fd, 4 /* F_SETFL */, flags & !0o4000);
        }
    }
    Ok(unsafe { TcpStream::from_raw_fd(fd) })
}

#[cfg(not(unix))]
fn connect_tcp_marked(addr: &SocketAddr, deadline: Instant) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(addr, deadline.saturating_duration_since(Instant::now()))
}

/// TC fallback: TCP re-query with 2-byte length framing.
fn exchange_tcp(
    upstream: SocketAddr,
    domain: &str,
    qtype: u16,
    deadline: Instant,
) -> Result<DnsResponse, String> {
    let now = Instant::now();
    if deadline <= now {
        return Err(ERR_TIMEOUT.to_string());
    }
    let mut conn = connect_tcp_marked(&upstream, deadline).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            ERR_TIMEOUT.to_string()
        } else {
            format!("dial tcp {}: connect: {}", upstream, e.to_string().to_lowercase())
        }
    })?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let _ = conn.set_read_timeout(Some(remaining));
    let _ = conn.set_write_timeout(Some(remaining));
    let id = new_query_id();
    let q = build_query(id, domain, qtype);
    let mut frame = Vec::with_capacity(2 + q.len());
    frame.extend_from_slice(&(q.len() as u16).to_be_bytes());
    frame.extend_from_slice(&q);
    conn.write_all(&frame)
        .map_err(|e| wrap_timeout(&e, "write", upstream))?;
    let mut len_buf = [0u8; 2];
    conn.read_exact(&mut len_buf)
        .map_err(|e| wrap_timeout(&e, "read", upstream))?;
    let n = u16::from_be_bytes(len_buf) as usize;
    if !(12..=65535).contains(&n) {
        return Err("bad tcp dns frame length".into());
    }
    let mut msg = vec![0u8; n];
    conn.read_exact(&mut msg)
        .map_err(|e| wrap_timeout(&e, "read", upstream))?;
    parse_answers(&msg, id, domain, qtype)
}

// ---------- upstream RTT EWMA + adaptive timing (r43/r50) ----------

fn rtt_table() -> &'static Mutex<HashMap<String, Duration>> {
    static TABLE: OnceLock<Mutex<HashMap<String, Duration>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn note_upstream_rtt(up: &str, d: Duration) {
    let mut t = rtt_table().lock().unwrap();
    match t.get(up) {
        Some(old) => {
            let v = *old * 3 / 4 + d / 4;
            t.insert(up.to_string(), v);
        }
        None => {
            t.insert(up.to_string(), d);
        }
    }
}

fn upstream_ewma(up: &str) -> Option<Duration> {
    rtt_table().lock().unwrap().get(up).copied()
}

fn clamp_dur(v: Duration, lo: Duration, hi: Duration) -> Duration {
    v.max(lo).min(hi)
}

/// r50: 8x EWMA, floor 600ms, cap QUERY_TIMEOUT; cold = full.
pub fn adaptive_timeout(up: &str) -> Duration {
    match upstream_ewma(up) {
        None => QUERY_TIMEOUT,
        Some(ewma) => clamp_dur(ewma * 8, Duration::from_millis(600), QUERY_TIMEOUT),
    }
}

/// r50: 3x EWMA clamped [75ms, 250ms]; known-dead raced at 50ms.
pub fn hedge_for(up: &str) -> Duration {
    match upstream_ewma(up) {
        None => HEDGE_DELAY,
        Some(ewma) if ewma >= Duration::from_millis(750) => Duration::from_millis(50),
        Some(ewma) => clamp_dur(ewma * 3, Duration::from_millis(150), HEDGE_DELAY),
    }
}

/// r50: 3x EWMA clamped [80ms, ANSWER_GRACE]; cold = grace cap.
pub fn grace_for(up: &str) -> Duration {
    match upstream_ewma(up) {
        None => ANSWER_GRACE,
        Some(ewma) => {
            let g = clamp_dur(ewma * 3, Duration::from_millis(200), ANSWER_GRACE);
            g.min(ANSWER_GRACE)
        }
    }
}

pub fn order_upstreams(ups: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(ups.len());
    for u in ups {
        if !out.contains(u) {
            out.push(u.clone());
        }
    }
    let rtt = |u: &String| upstream_ewma(u).unwrap_or(Duration::from_millis(500));
    out.sort_by_key(|u| rtt(u)); // stable sort, unknown = 500ms
    out
}

// ---------- query logic ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QueryStatus {
    Ok,
    NoData,
    Fail,
}

#[derive(Clone, Debug)]
pub struct DomainResult {
    pub status: QueryStatus,
    pub answers: Vec<DnsAnswer>,
    pub budget_hit: bool,
    pub err: Option<String>,
}

impl DomainResult {
    fn fail(err: String, budget_hit: bool) -> Self {
        DomainResult { status: QueryStatus::Fail, answers: Vec::new(), budget_hit, err: Some(err) }
    }
}

/// r171: spawn 失败 (并发 64 时线程数可达 ~256, 撞线程上限)
/// 改内联执行。旧版静默丢弃闭包: query_domain 的上游任务没了
/// 直接记 nodata 失败, 线程面一紧就是批量快速全败且无证据。
fn spawn_small<F: FnOnce() + Send + 'static>(f: F) {
    let slot = Arc::new(Mutex::new(Some(f)));
    let slot2 = Arc::clone(&slot);
    let spawned = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || {
            if let Some(f) = slot2.lock().unwrap().take() {
                f();
            }
        });
    if spawned.is_err() {
        if let Some(f) = slot.lock().unwrap().take() {
            f();
        }
    }
}

/// One upstream attempt (A+AAAA parallel). conclusive = IPs or
/// definitive nodata; racing may stop.
pub fn query_upstream(
    up: &str,
    domain: &str,
    budget_deadline: Instant,
    exch: &Arc<ExchangeFn>,
) -> (DomainResult, bool) {
    let t0 = Instant::now();
    let (res, conclusive, first_conclusive) =
        query_upstream_inner(up, domain, budget_deadline, exch, t0);
    // EWMA sample: latency to first conclusive family, else a
    // bounded penalty for failures (Go defer parity).
    if conclusive && first_conclusive > Duration::ZERO {
        note_upstream_rtt(up, first_conclusive);
    } else if conclusive {
        note_upstream_rtt(up, t0.elapsed());
    } else if res.err.is_some() {
        note_upstream_rtt(
            up,
            clamp_dur(t0.elapsed(), Duration::from_millis(500), QUERY_TIMEOUT),
        );
    }
    (res, conclusive)
}

fn query_upstream_inner(
    up: &str,
    domain: &str,
    budget_deadline: Instant,
    exch: &Arc<ExchangeFn>,
    t0: Instant,
) -> (DomainResult, bool, Duration) {
    let addr = match parse_upstream(up) {
        Ok(a) => a,
        Err(e) => return (DomainResult::fail(e, false), false, Duration::ZERO),
    };
    let now0 = Instant::now();
    if now0 >= budget_deadline {
        return (
            DomainResult::fail(ERR_TIMEOUT.to_string(), true),
            false,
            Duration::ZERO,
        );
    }
    let deadline = (now0 + adaptive_timeout(up)).min(budget_deadline);
    let grace_dur = grace_for(up);
    let (tx, rx) = std::sync::mpsc::channel::<Result<DnsResponse, String>>();
    // r154: AAAA 线程并行，A 在本线程内联查（旧版双 spawn，
    // 32 worker 时线程 churn 翻倍）。结果仍经 channel 汇合，
    // grace/判定逻辑不变。
    {
        let tx = tx.clone();
        let exch = Arc::clone(exch);
        let domain = domain.to_string();
        spawn_small(move || {
            let _ = tx.send(exch(addr, &domain, QTYPE_AAAA, deadline));
        });
    }
    let _ = tx.send(exch(addr, domain, QTYPE_A, deadline));
    drop(tx);

    let mut answers: Vec<DnsAnswer> = Vec::new();
    let mut definitive = 0;
    let mut nxdomain = false;
    let mut up_err: Option<String> = None;
    let mut budget_hit = false;
    let mut first_conclusive = Duration::ZERO;
    let mut grace_deadline: Option<Instant> = None;
    let mut received = 0usize;
    while received < 2 {
        let qr = match grace_deadline {
            Some(g) => match rx.recv_timeout(g.saturating_duration_since(Instant::now())) {
                Ok(v) => v,
                Err(_) => break, // grace expired
            },
            None => match rx.recv() {
                Ok(v) => v,
                Err(_) => break,
            },
        };
        received += 1;
        match qr {
            Err(e) => {
                if e == ERR_TIMEOUT && Instant::now() >= budget_deadline {
                    budget_hit = true;
                }
                up_err = Some(e);
            }
            Ok(resp) => {
                if resp.truncated {
                    up_err = Some(ERR_TRUNCATED.to_string());
                } else if resp.rcode == 3 {
                    definitive += 1;
                    nxdomain = true;
                    up_err = Some(ERR_NXDOMAIN.to_string());
                    if first_conclusive == Duration::ZERO {
                        first_conclusive = t0.elapsed();
                    }
                    if grace_deadline.is_none() && received < 2 {
                        grace_deadline = Some(Instant::now() + grace_dur);
                    }
                } else if resp.rcode != 0 {
                    up_err = Some(rcode_error(resp.rcode));
                } else if resp.answers.is_empty() {
                    definitive += 1;
                    up_err = Some(ERR_NODATA.to_string());
                    // r154: NODATA 也起 grace 计时。旧版只有 NXDOMAIN/
                    // 有答案才起，另一族丢包时干等满 adaptive timeout
                    // (≥600ms)，是单域名慢的主因之一。
                    if first_conclusive == Duration::ZERO {
                        first_conclusive = t0.elapsed();
                    }
                    if grace_deadline.is_none() && received < 2 {
                        grace_deadline = Some(Instant::now() + grace_dur);
                    }
                } else {
                    answers.extend(resp.answers);
                    if first_conclusive == Duration::ZERO {
                        first_conclusive = t0.elapsed();
                    }
                    if grace_deadline.is_none() && received < 2 {
                        grace_deadline = Some(Instant::now() + grace_dur);
                    }
                }
            }
        }
    }
    if !answers.is_empty() {
        return (
            DomainResult {
                status: QueryStatus::Ok,
                answers: dedup_answers(answers),
                budget_hit,
                err: None,
            },
            true,
            first_conclusive,
        );
    }
    if nxdomain || definitive == 2 {
        return (
            DomainResult {
                status: QueryStatus::NoData,
                answers: Vec::new(),
                budget_hit,
                err: up_err,
            },
            true,
            first_conclusive,
        );
    }
    (
        DomainResult::fail(up_err.unwrap_or_else(|| ERR_NODATA.to_string()), budget_hit),
        false,
        first_conclusive,
    )
}

/// Hedged upstream racing (r43): first conclusive answer wins;
/// failures launch the next upstream immediately, silence after
/// hedge_for launches it in parallel.
pub fn query_domain(
    upstreams: &[String],
    domain: &str,
    budget_deadline: Instant,
    exch: &Arc<ExchangeFn>,
) -> DomainResult {
    if !valid_domain(domain) {
        return DomainResult::fail(format!("bad domain {}", go_quote(domain)), false);
    }
    let ups = order_upstreams(upstreams);
    if ups.is_empty() {
        return DomainResult::fail(ERR_NODATA.to_string(), false);
    }
    let (tx, rx) = std::sync::mpsc::channel::<(DomainResult, bool)>();
    let mut launched = 0usize;
    let mut finished = 0usize;
    let launch = |launched: &mut usize| {
        let up = ups[*launched].clone();
        *launched += 1;
        let tx = tx.clone();
        let exch = Arc::clone(exch);
        let domain = domain.to_string();
        spawn_small(move || {
            let r = query_upstream(&up, &domain, budget_deadline, &exch);
            let _ = tx.send(r);
        });
    };
    launch(&mut launched);
    let mut last: Option<DomainResult> = None;
    let mut budget_hit = false;
    loop {
        if finished >= launched && launched >= ups.len() {
            break;
        }
        if budget_hit && finished >= launched {
            break;
        }
        let timer = if launched < ups.len() && !budget_hit {
            Some(hedge_for(&ups[launched - 1]))
        } else {
            None
        };
        let outcome = match timer {
            Some(t) => match rx.recv_timeout(t) {
                Ok(v) => Some(v),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                Err(_) => break,
            },
            None => match rx.recv() {
                Ok(v) => Some(v),
                Err(_) => break,
            },
        };
        match outcome {
            None => launch(&mut launched), // hedge timer fired
            Some((res, conclusive)) => {
                finished += 1;
                if conclusive {
                    return res;
                }
                if res.budget_hit {
                    budget_hit = true;
                }
                last = Some(res);
                if launched < ups.len() && !budget_hit {
                    launch(&mut launched);
                }
            }
        }
    }
    let mut last = last.unwrap_or_else(|| DomainResult::fail(ERR_NODATA.to_string(), false));
    if last.err.is_none() {
        last = DomainResult::fail(ERR_NODATA.to_string(), false);
    }
    last.budget_hit = last.budget_hit || budget_hit;
    last
}

pub fn rcode_error(rcode: i32) -> String {
    match rcode {
        1 => "formerr".to_string(),
        2 => "servfail".to_string(),
        5 => "refused".to_string(),
        n => format!("rcode {}", n),
    }
}

pub fn dedup_answers(input: Vec<DnsAnswer>) -> Vec<DnsAnswer> {
    let mut by_ip: HashMap<IpAddr, DnsAnswer> = HashMap::new();
    let mut order: Vec<IpAddr> = Vec::new();
    for a in input {
        let ip = unmap(a.ip);
        match by_ip.get_mut(&ip) {
            Some(old) => {
                if a.ttl < old.ttl {
                    old.ttl = a.ttl;
                }
                old.shared_cdn = old.shared_cdn && a.shared_cdn;
            }
            None => {
                order.push(ip);
                by_ip.insert(ip, DnsAnswer { ip, ttl: a.ttl, shared_cdn: a.shared_cdn });
            }
        }
    }
    order.into_iter().map(|ip| by_ip.remove(&ip).unwrap()).collect()
}

/// -check: one upstream, example.com A+AAAA, sorted IPs.
pub fn check_upstream(
    upstream: &str,
    exch: &Arc<ExchangeFn>,
) -> Result<Vec<IpAddr>, String> {
    let addr = parse_upstream(upstream)?;
    let deadline = Instant::now() + QUERY_TIMEOUT;
    let (tx, rx) = std::sync::mpsc::channel::<Result<DnsResponse, String>>();
    for qtype in [QTYPE_A, QTYPE_AAAA] {
        let tx = tx.clone();
        let exch = Arc::clone(exch);
        spawn_small(move || {
            let _ = tx.send(exch(addr, "example.com", qtype, deadline));
        });
    }
    drop(tx);
    let mut answers: Vec<DnsAnswer> = Vec::new();
    let mut last_err: Option<String> = None;
    for _ in 0..2 {
        match rx.recv() {
            Ok(Err(e)) => last_err = Some(e),
            Ok(Ok(resp)) => {
                if resp.truncated {
                    last_err = Some(ERR_TRUNCATED.to_string());
                } else if resp.rcode == 3 {
                    last_err = Some(ERR_NXDOMAIN.to_string());
                } else if resp.rcode != 0 {
                    last_err = Some(rcode_error(resp.rcode));
                } else if resp.answers.is_empty() {
                    last_err = Some(ERR_NODATA.to_string());
                } else {
                    answers.extend(resp.answers);
                }
            }
            Err(_) => break,
        }
    }
    if answers.is_empty() {
        return Err(last_err.unwrap_or_else(|| ERR_NODATA.to_string()));
    }
    let mut ips: Vec<IpAddr> = dedup_answers(answers).into_iter().map(|a| a.ip).collect();
    ips.sort_by(|a, b| crate::store::compare_ips(*a, *b));
    Ok(ips)
}

/// r171: tcp_only 是进程全局通道开关, 真 socket 测试与
/// main 换通道重试测试串行化, 防并行互相污染。
#[cfg(test)]
pub(crate) static EXCHANGE_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn resp_with(ip: &str, ttl: u32) -> DnsResponse {
        DnsResponse {
            rcode: 0,
            truncated: false,
            answers: vec![DnsAnswer {
                ip: parse_addr_go(ip).unwrap(),
                ttl,
                shared_cdn: false,
            }],
        }
    }

    #[test]
    fn shared_cdn_bytedance_suffixes_r207() {
        assert_eq!(SHARED_CDN_SUFFIXES.len(), 35);
        for d in [
            "api.amemv.com", "aweme.snssdk.com", "p3.byteimg.com",
            "s3.pstatp.com", "log.zijieapi.com", "v.douyincdn.com",
            "lf.douyinstatic.com", "v.douyinvod.com", "p.douyinpic.com",
            "api.toutiaoapi.com", "x.bytedanceapi.com", "mssdk.volces.com",
            "lf3-vccdn.ndcpp.com", "vc-gate.ndcpp.com", "www.iesdouyin.com",
        ] {
            assert!(is_shared_cdn_name(d), "{d}");
        }
        assert!(!is_shared_cdn_name("notamemv.com"));
        assert!(!is_shared_cdn_name("douyin.com"));
    }

    #[test]
    fn egress_candidates_plain_before_explicit() {
        // r171: plain SELF_MARK 先行 (与守护探针/fetch 一致,
        // 诊断 1600 plain 探针 ok、explicit 通道批量全败);
        // explicit 随后供 rotate 换通道。
        let rules = "\
0:\tfrom all lookup local\n\
10000:\tfrom all fwmark 0xc0000/0xd0000 lookup legacy_system\n\
31000:\tfrom all fwmark 0x0/0x1ffff iif lo lookup wlan0\n\
32000:\tfrom all fwmark 0x10067/0x1ffff lookup wlan0\n\
32000:\tfrom all fwmark 0x10068/0x1ffff lookup rmnet_data0\n\
32000:\tfrom all fwmark 0x10067/0x1ffff lookup wlan0\n";
        let c = egress_candidates(rules);
        assert_eq!(c.len(), 5, "{c:x?}"); // plain + 2 netId x 2 permission
        assert_eq!(c[0], SELF_MARK);
        assert!(c[1..].iter().all(|m| m & (1 << 16) != 0), "{c:x?}");
        // 每个候选都带 SELF 位: 守护 mangle 豁免 mark&SELF==SELF
        // 恒命中, 换通道不丢豁免。
        assert!(c.iter().all(|m| m & SELF_MARK == SELF_MARK), "{c:x?}");
        assert_eq!(c[1] & 0xffff, 0x67);
        assert_eq!(c[3] & 0xffff, 0x68);
        // 无 explicit 候选时保持 SELF_MARK。
        assert_eq!(egress_candidates("0:\tfrom all lookup local\n"), vec![SELF_MARK]);
        assert_eq!(egress_candidates(""), vec![SELF_MARK]);
    }

    #[test]
    fn rotate_egress_keeps_self_exemption_and_error_stats_classify() {
        // rotate 后仍带 SELF 位 (守护豁免不丢), current 与之一致。
        let m = rotate_egress_mark();
        assert_eq!(m & SELF_MARK, SELF_MARK, "{m:x}");
        assert_eq!(current_egress_mark(), m);
        // 错误分类: REFUSED/SERVFAIL 快速应答与 timeout 分开记,
        // 诊断靠这个区分拦截面应答 vs 出口真死。
        reset_error_stats();
        note_exchange_result(&Ok(DnsResponse { rcode: 5, truncated: false, answers: vec![] }));
        note_exchange_result(&Ok(DnsResponse { rcode: 2, truncated: false, answers: vec![] }));
        note_exchange_result(&Err(ERR_TIMEOUT.to_string()));
        note_exchange_result(&Err("read udp: network unreachable".to_string()));
        note_exchange_result(&Ok(resp_with("93.184.216.34", 300)));
        assert_eq!(error_stats(), (1, 1, 1, 1));
        reset_error_stats();
        assert_eq!(error_stats(), (0, 0, 0, 0));
    }

    #[test]
    fn exchange_tcp_real_server() {
        // TCP53 通道实查: 本地 TCP DNS 服务器回一发 A 答案。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 2];
            conn.read_exact(&mut len_buf).unwrap();
            let n = u16::from_be_bytes(len_buf) as usize;
            let mut q = vec![0u8; n];
            conn.read_exact(&mut q).unwrap();
            let mut msg = Vec::new();
            msg.extend_from_slice(&q[0..2]);
            msg.extend_from_slice(&0x8180u16.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&[0, 0, 0, 0]);
            let mut off = 12;
            while q[off] != 0 {
                off += 1 + q[off] as usize;
            }
            off += 1 + 4;
            msg.extend_from_slice(&q[12..off]);
            msg.extend_from_slice(&[0xC0, 0x0C]);
            msg.extend_from_slice(&QTYPE_A.to_be_bytes());
            msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
            msg.extend_from_slice(&60u32.to_be_bytes());
            msg.extend_from_slice(&4u16.to_be_bytes());
            msg.extend_from_slice(&[93, 184, 216, 34]);
            let mut frame = (msg.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(&msg);
            conn.write_all(&frame).unwrap();
        });
        let resp = exchange_tcp(
            addr,
            "example.com",
            QTYPE_A,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(resp.rcode, 0);
        assert_eq!(format_ip(resp.answers[0].ip), "93.184.216.34");
        handle.join().unwrap();
    }

    #[test]
    fn probe_answer_rejects_fakeip_private_and_errors() {
        assert!(probe_answer_ok(&resp_with("93.184.216.34", 300)));
        // fake-ip / 私有 / 保留答案 = 被拦截面应答, 不算出口活。
        for ip in ["198.18.0.9", "198.19.255.1", "10.0.0.9", "192.168.1.1", "127.0.0.1"] {
            assert!(!probe_answer_ok(&resp_with(ip, 300)), "{ip}");
        }
        // 混入一个 fake-ip 也不算。
        let mut mixed = resp_with("93.184.216.34", 300);
        mixed.answers.push(DnsAnswer {
            ip: parse_addr_go("198.18.0.9").unwrap(),
            ttl: 300,
            shared_cdn: false,
        });
        assert!(!probe_answer_ok(&mixed));
        // 无答案 / 错误 rcode 不算。
        assert!(!probe_answer_ok(&DnsResponse::default()));
        let mut servfail = resp_with("93.184.216.34", 300);
        servfail.rcode = 2;
        assert!(!probe_answer_ok(&servfail));
    }

    #[test]
    fn parse_upstream_cases() {
        assert_eq!(parse_upstream("223.5.5.5").unwrap().to_string(), "223.5.5.5:53");
        assert_eq!(parse_upstream("127.0.0.1:5353").unwrap().port(), 5353);
        assert_eq!(parse_upstream("[::1]:5353").unwrap().port(), 5353);
        assert_eq!(
            parse_upstream("notanip").unwrap_err(),
            "bad upstream \"notanip\""
        );
        assert!(parse_upstream("1.2.3.4:0").is_err());
        assert!(parse_upstream("1.2.3.4:99999").is_err());
        assert!(parse_upstream("1.2.3.4:+53").is_err());
    }

    #[test]
    fn valid_domain_cases() {
        for d in ["bad_domain", "com", "a.b-c_d.example.com"] {
            assert!(valid_domain(d), "{d}");
        }
        for d in ["", "a..b", "-bad-.com ", "UPPER.com", "a/b.com"] {
            assert!(!valid_domain(d), "{d:?}");
        }
        assert!(!valid_domain(&"a".repeat(64)));
    }

    #[test]
    fn build_and_parse_roundtrip_shared_cdn() {
        // Hand-build a response: CNAME ads.example.com -> x.cloudfront.net,
        // A x.cloudfront.net = 1.2.3.4 (shared), plus question echo.
        let q = build_query(0x1234, "ads.example.com", QTYPE_A);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([q[10], q[11]]), 1); // ARCOUNT OPT
        let mut msg = Vec::new();
        msg.extend_from_slice(&0x1234u16.to_be_bytes());
        msg.extend_from_slice(&0x8180u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes()); // QD
        msg.extend_from_slice(&2u16.to_be_bytes()); // AN
        msg.extend_from_slice(&[0, 0, 0, 0]);
        // question
        for label in ["ads", "example", "com"] {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&QTYPE_A.to_be_bytes());
        msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
        // answer 1: CNAME ptr->question name, target x.cloudfront.net
        msg.extend_from_slice(&[0xC0, 0x0C]);
        msg.extend_from_slice(&5u16.to_be_bytes());
        msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        let target: Vec<u8> = ["x", "cloudfront", "net"]
            .iter()
            .flat_map(|l| {
                let mut v = vec![l.len() as u8];
                v.extend_from_slice(l.as_bytes());
                v
            })
            .chain([0])
            .collect();
        msg.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let target_off = msg.len();
        msg.extend_from_slice(&target);
        // answer 2: A, owner ptr -> target, 1.2.3.4
        msg.extend_from_slice(&[0xC0, target_off as u8]);
        msg.extend_from_slice(&QTYPE_A.to_be_bytes());
        msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
        msg.extend_from_slice(&60u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[1, 2, 3, 4]);

        let resp = parse_answers(&msg, 0x1234, "ads.example.com", QTYPE_A).unwrap();
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(format_ip(resp.answers[0].ip), "1.2.3.4");
        assert!(resp.answers[0].shared_cdn);
        // Question mismatch is refused.
        assert_eq!(
            parse_answers(&msg, 0x1234, "other.example.com", QTYPE_A).unwrap_err(),
            ERR_QUESTION_MISMATCH
        );
        assert_eq!(
            parse_answers(&msg, 0x9999, "ads.example.com", QTYPE_A).unwrap_err(),
            ERR_ID_MISMATCH
        );
    }

    #[test]
    fn dedup_min_ttl_non_shared_wins() {
        let out = dedup_answers(vec![
            DnsAnswer { ip: parse_addr_go("1.2.3.4").unwrap(), ttl: 300, shared_cdn: true },
            DnsAnswer { ip: parse_addr_go("1.2.3.4").unwrap(), ttl: 60, shared_cdn: false },
        ]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ttl, 60);
        assert!(!out[0].shared_cdn);
    }

    #[test]
    fn adaptive_timing_from_ewma() {
        let up = "198.51.100.99"; // unique: EWMA table is process-global
        assert_eq!(adaptive_timeout(up), QUERY_TIMEOUT);
        assert_eq!(hedge_for(up), HEDGE_DELAY);
        assert_eq!(grace_for(up), ANSWER_GRACE);
        note_upstream_rtt(up, Duration::from_millis(30));
        assert_eq!(adaptive_timeout(up), Duration::from_millis(600));
        assert_eq!(hedge_for(up), Duration::from_millis(150)); // r154 floor
        assert_eq!(grace_for(up), Duration::from_millis(200));
    }

    #[test]
    fn query_domain_hedges_slow_upstream() {
        // First upstream hangs past hedge; second answers at once.
        let exch: Arc<ExchangeFn> = Arc::new(|addr, _d, qtype, _dl| {
            if addr.ip() == parse_addr_go("192.0.2.1").unwrap() {
                std::thread::sleep(Duration::from_millis(1500));
                Err(ERR_TIMEOUT.to_string())
            } else if qtype == QTYPE_A {
                Ok(resp_with("93.184.216.34", 300))
            } else {
                Ok(DnsResponse { rcode: 0, truncated: false, answers: vec![] })
            }
        });
        let t0 = Instant::now();
        let res = query_domain(
            &["192.0.2.1".to_string(), "192.0.2.2".to_string()],
            "example.com",
            Instant::now() + Duration::from_secs(5),
            &exch,
        );
        assert_eq!(res.status, QueryStatus::Ok);
        assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    }

    #[test]
    fn nxdomain_is_conclusive_nodata() {
        let exch: Arc<ExchangeFn> = Arc::new(|_a, _d, _q, _dl| {
            Ok(DnsResponse { rcode: 3, truncated: false, answers: vec![] })
        });
        let res = query_domain(
            &["192.0.2.3".to_string()],
            "gone.example.com",
            Instant::now() + Duration::from_secs(5),
            &exch,
        );
        assert_eq!(res.status, QueryStatus::NoData);
    }

    #[test]
    fn real_udp_exchange_and_retransmit() {
        let _g = EXCHANGE_TEST_LOCK.lock().unwrap();
        set_tcp_only(false);
        // Local fake DNS server: drop the first packet, answer the
        // retransmit. Exercises exchange_conn end to end.
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let mut seen = 0;
            server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            loop {
                // Connected socket: some sandboxes EPERM unconnected
                // UDP sendto replies (Go tests hit the same wall).
                let (n, peer) = if seen == 0 {
                    let r = server.recv_from(&mut buf).unwrap();
                    server.connect(r.1).unwrap();
                    r
                } else {
                    (server.recv(&mut buf).unwrap(), server.peer_addr().unwrap())
                };
                let _ = peer;
                seen += 1;
                if seen == 1 {
                    continue; // drop first
                }
                // Build response echoing id+question, one A answer.
                let mut msg = Vec::new();
                msg.extend_from_slice(&buf[0..2]);
                msg.extend_from_slice(&0x8180u16.to_be_bytes());
                msg.extend_from_slice(&1u16.to_be_bytes());
                msg.extend_from_slice(&1u16.to_be_bytes());
                msg.extend_from_slice(&[0, 0, 0, 0]);
                // question: from offset 12 to qtype/qclass end
                let mut off = 12;
                while buf[off] != 0 {
                    off += 1 + buf[off] as usize;
                }
                off += 1 + 4;
                msg.extend_from_slice(&buf[12..off]);
                msg.extend_from_slice(&[0xC0, 0x0C]);
                msg.extend_from_slice(&QTYPE_A.to_be_bytes());
                msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
                msg.extend_from_slice(&120u32.to_be_bytes());
                msg.extend_from_slice(&4u16.to_be_bytes());
                msg.extend_from_slice(&[93, 184, 216, 34]);
                let _ = n;
                server.send(&msg).unwrap();
                return seen;
            }
        });
        let t0 = Instant::now();
        let resp = exchange(addr, "example.com", QTYPE_A, Instant::now() + Duration::from_secs(3))
            .unwrap();
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(format_ip(resp.answers[0].ip), "93.184.216.34");
        assert!(t0.elapsed() >= RETRANSMIT_FIRST); // waited for retransmit
        assert_eq!(handle.join().unwrap(), 2);
    }
}
