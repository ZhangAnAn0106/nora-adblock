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
const ANSWER_GRACE: Duration = Duration::from_millis(200);
const RETRANSMIT_FIRST: Duration = Duration::from_millis(400);
const RETRANSMIT_MAX: u32 = 2;

/// SO_MARK value mirroring the daemon SelfMark (fix54r45): our own
/// queries RETURN before the daemon DNS capture queue.
const SELF_MARK: i32 = 0x4E52_0020;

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

pub const SHARED_CDN_SUFFIXES: [&str; 18] = [
    "cloudfront.net", "akamai.net", "akamaiedge.net", "akamaized.net",
    "edgesuite.net", "edgekey.net", "fastly.net", "azureedge.net",
    "azurefd.net", "cloudflare.net", "cdn77.org", "keycdn.com",
    "b-cdn.net", "llnwd.net", "cdngc.net", "googleusercontent.com",
    "amazonaws.com", "githubusercontent.com",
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
fn set_self_mark(fd: std::os::unix::io::RawFd) {
    // SO_MARK=36 on Linux/Android; needs CAP_NET_ADMIN (root on
    // device). Best-effort: failure must not kill the query.
    extern "C" {
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const std::ffi::c_void,
            optlen: u32,
        ) -> i32;
    }
    let v: i32 = SELF_MARK;
    unsafe {
        setsockopt(fd, 1 /* SOL_SOCKET */, 36 /* SO_MARK */,
                   &v as *const i32 as *const std::ffi::c_void, 4);
    }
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
        set_self_mark(sock.as_raw_fd());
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
    let mut conn = TcpStream::connect_timeout(&upstream, deadline - now).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            ERR_TIMEOUT.to_string()
        } else {
            format!("dial tcp {}: connect: {}", upstream, e.to_string().to_lowercase())
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // Mark after connect: the SYN carries no DNS payload, the
        // query frame that follows is what the capture queue sees.
        set_self_mark(conn.as_raw_fd());
    }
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
        Some(ewma) => clamp_dur(ewma * 3, Duration::from_millis(75), HEDGE_DELAY),
    }
}

/// r50: 3x EWMA clamped [80ms, ANSWER_GRACE]; cold = grace cap.
pub fn grace_for(up: &str) -> Duration {
    match upstream_ewma(up) {
        None => ANSWER_GRACE,
        Some(ewma) => {
            let g = clamp_dur(ewma * 3, Duration::from_millis(80), ANSWER_GRACE);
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

fn spawn_small<F: FnOnce() + Send + 'static>(f: F) {
    let _ = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(f);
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
    for qtype in [QTYPE_A, QTYPE_AAAA] {
        let tx = tx.clone();
        let exch = Arc::clone(exch);
        let domain = domain.to_string();
        spawn_small(move || {
            let _ = tx.send(exch(addr, &domain, qtype, deadline));
        });
    }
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
        assert_eq!(hedge_for(up), Duration::from_millis(90));
        assert_eq!(grace_for(up), Duration::from_millis(90));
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
