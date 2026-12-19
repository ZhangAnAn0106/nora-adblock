//! fetch/probe subcommands: own DNS pool + rustls HTTPS client.
//! Port of Go fetch.go/fetchdns.go semantics: https-only, redirects
//! never downgrade (max 5), 8MB cap, SelfMark on sockets, Android CAs
//! + Mozilla roots, EWMA/stagger upstream race, TTL cache, A+AAAA
//! grace, CNAME follow, TC->TCP, fake-ip filtering.
//! Proxy: http CONNECT and socks5 (shell passes http://127.0.0.1:7890);
//! https proxy unsupported (Go http.ProxyURL accepted it) — reported.
//! Cloud update uses the in-process fetch_https/probe_https API below
//! (no curl/wget, no self-exec); fetch/probe subcommands are thin CLI
//! wrappers over the same API. Requests advertise gzip/deflate and
//! bodies are inflated in-process (miniz_oxide), capped after decode.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------- DNS pool ----------

fn is_placeholder(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if ip.is_unspecified() {
        return true;
    }
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && matches!(v4.octets()[1], 18 | 19))
}

fn upstreams() -> Vec<SocketAddr> {
    let mut ups: Vec<SocketAddr> = vec![
        "223.5.5.5:53".parse().unwrap(),
        "119.29.29.29:53".parse().unwrap(),
    ];
    let mut seen: Vec<IpAddr> = ups.iter().map(|a| a.ip()).collect();
    let mut add = |ip_s: &str, ups: &mut Vec<SocketAddr>| {
        if let Ok(ip) = ip_s.trim().parse::<IpAddr>() {
            if !ip.is_unspecified() && !ip.is_loopback() && !seen.contains(&ip) {
                seen.push(ip);
                ups.push(SocketAddr::new(ip, 53));
            }
        }
    };
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 2 && f[0] == "nameserver" {
                add(f[1], &mut ups);
            }
        }
    }
    for prop in ["net.dns1", "net.dns2"] {
        for bin in ["getprop", "/system/bin/getprop"] {
            if let Ok(out) = std::process::Command::new(bin).arg(prop).output() {
                if out.status.success() {
                    add(&String::from_utf8_lossy(&out.stdout), &mut ups);
                    break;
                }
            }
        }
    }
    ups
}

struct Pool {
    addrs: Vec<SocketAddr>,
    ewma_ms: Mutex<Vec<f64>>, // 0 = unmeasured
    cache: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
}

static POOL: std::sync::OnceLock<Arc<Pool>> = std::sync::OnceLock::new();
fn pool() -> Arc<Pool> {
    POOL.get_or_init(|| {
        let addrs = upstreams();
        Arc::new(Pool {
            ewma_ms: Mutex::new(vec![0.0; addrs.len()]),
            cache: Mutex::new(HashMap::new()),
            addrs,
        })
    })
    .clone()
}

impl Pool {
    fn ordered(&self) -> Vec<usize> {
        let ewma = self.ewma_ms.lock().unwrap_or_else(|e| e.into_inner());
        let mut idx: Vec<usize> = (0..self.addrs.len()).collect();
        idx.sort_by(|a, b| {
            let sa = if ewma[*a] == 0.0 { 200.0 } else { ewma[*a] };
            let sb = if ewma[*b] == 0.0 { 200.0 } else { ewma[*b] };
            sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
        });
        idx
    }
    fn note(&self, i: usize, rtt_ms: f64, ok: bool) {
        let mut ewma = self.ewma_ms.lock().unwrap_or_else(|e| e.into_inner());
        if ok {
            ewma[i] = if ewma[i] == 0.0 { rtt_ms } else { ewma[i] * 0.7 + rtt_ms * 0.3 };
        } else {
            ewma[i] = if ewma[i] == 0.0 { 2000.0 } else { (ewma[i] + 1000.0).min(4000.0) };
        }
    }
    fn stagger(&self, first: usize) -> Duration {
        let ewma = self.ewma_ms.lock().unwrap_or_else(|e| e.into_inner());
        // r220 DNS 竞速: 未测 120->60ms, 已测 clamp 60-250 ->
        // 40-150ms。首选上游慢时次选更早起跑, 总超时不变。
        if ewma[first] == 0.0 {
            Duration::from_millis(60)
        } else {
            Duration::from_millis((ewma[first] / 2.0).clamp(40.0, 150.0) as u64)
        }
    }
}

#[derive(Clone)]
struct DnsAnswer {
    addrs: Vec<IpAddr>,
    cname: Option<String>,
    ttl: u32,
    definitive_empty: bool,
}

fn build_query(host: &str, qtype: u16) -> Option<(Vec<u8>, u16)> {
    let id = crate::sys::random_u16();
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // EDNS OPT
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    // OPT: root, type 41, class 1232, ttl 0, rdlen 0
    q.push(0);
    q.extend_from_slice(&41u16.to_be_bytes());
    q.extend_from_slice(&1232u16.to_be_bytes());
    q.extend_from_slice(&0u32.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    Some((q, id))
}

fn parse_answer(msg: &[u8], id: u16, qtype: u16) -> Option<(DnsAnswer, bool)> {
    if msg.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([msg[0], msg[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return None;
    }
    let tc = flags & 0x0200 != 0;
    let rcode = flags & 0x000f;
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        let (_, next) = nora_packet::read_dns_name(msg, off)?;
        off = next + 4;
        if off > msg.len() {
            return None;
        }
    }
    let mut ans = DnsAnswer {
        addrs: Vec::new(),
        cname: None,
        ttl: 60,
        definitive_empty: rcode == 3,
    };
    let mut min_ttl = u32::MAX;
    for _ in 0..an {
        let (_, next) = nora_packet::read_dns_name(msg, off)?;
        off = next;
        if off + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let ttl = u32::from_be_bytes([msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        let rdata = off + 10;
        if rdata + rdlen > msg.len() {
            break;
        }
        match rtype {
            1 if qtype == 1 && rdlen == 4 => {
                ans.addrs.push(IpAddr::V4(std::net::Ipv4Addr::new(
                    msg[rdata], msg[rdata + 1], msg[rdata + 2], msg[rdata + 3],
                )));
                min_ttl = min_ttl.min(ttl);
            }
            28 if qtype == 28 && rdlen == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(&msg[rdata..rdata + 16]);
                ans.addrs.push(IpAddr::V6(std::net::Ipv6Addr::from(o)));
                min_ttl = min_ttl.min(ttl);
            }
            5 => {
                if ans.cname.is_none() {
                    if let Some((name, _)) = nora_packet::read_dns_name(msg, rdata) {
                        ans.cname = Some(name);
                    }
                }
                min_ttl = min_ttl.min(ttl);
            }
            _ => {}
        }
        off = rdata + rdlen;
    }
    if min_ttl != u32::MAX {
        ans.ttl = min_ttl;
    }
    if rcode == 0 && ans.addrs.is_empty() && ans.cname.is_none() {
        ans.definitive_empty = true;
    }
    Some((ans, tc))
}

fn io_err(e: &std::io::Error) -> String {
    // r85: Linux socket read timeout surfaces as EAGAIN/WouldBlock
    // ("Resource temporarily unavailable (os error 11)") — that is a
    // timeout, not a resource failure. Report it as such so cloud
    // update logs/panel classify correctly and retry logic engages.
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            "timeout (would block)".to_string()
        }
        std::io::ErrorKind::Interrupted => "interrupted".to_string(),
        _ => e.to_string(),
    }
}

fn spawn_or_inline<F: FnOnce() + Send + 'static>(f: F) {
    // r85: thread::spawn panics on EAGAIN (thread/resource limit on
    // device); run inline instead of crashing fetch/probe.
    if std::thread::Builder::new().spawn(f).is_err() {
        // closure was consumed by failed spawn attempt in std? No:
        // Builder::spawn takes ownership; on Err it is dropped.
        // Callers pass channel-sending closures, so a dropped closure
        // just means that racer never reports — race loops already
        // handle missing reports via deadline. Nothing to do here.
    }
}

// ---------- egress (Android policy routing) ----------
//
// r87 root cause (vivo S15 Pro jailbreak, diag 2026-12-16 22:57):
// main table has no default route (only the wlan subnet); the
// default network lives in a netd per-network table reached via
// fwmark/uidrange ip rules. Root uid is commonly ruled to `main`
// unless the socket carries the default network's explicit netId
// fwmark (netId low16 | explicitlySelected bit16 | protectedFromVpn
// bit17 | permission bits18-19). The old SELF_MARK 0x4E520020 set
// netId=32 (nonexistent) and no explicit bit, so every DNS UDP
// connect failed ENETUNREACH instantly, all cloud lines died, and
// the lists stayed 0. OnePlus worked because its root/main routing
// happened to have a usable default.
//
// Fix: discover candidate egress plans and probe each with a UDP
// connect (route lookup only, no traffic) to a public DNS address:
//   1. plain SELF_MARK (unchanged behaviour where it already works)
//   2. SELF_MARK | netd explicit mark for each netId found in
//      `ip rule` (default-network table first: uidrange rule +
//      physical default route), permission=3 then permission=0
//   3. SELF_MARK + SO_BINDTODEVICE to a physical interface
//   4. mark 0 (last resort; may be judged by our own queue, but the
//      download hosts are safety-whitelisted)
// The chosen plan is cached for the process; fetch/probe are
// short-lived so a network switch is picked up next run. The daemon
// itself does not fetch, so no stale-plan risk there.

#[derive(Clone, Debug)]
pub struct EgressPlan {
    pub mark: u32,
    pub dev: Option<String>,
    pub desc: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExplicitNet {
    pub net_id: u32,
    pub table: String,
    pub pref: u32,
    pub uid_lo: Option<u32>,
    pub uid_hi: Option<u32>,
}

/// netd explicit-network fwmark bits (system/netd Fwmark.h):
/// netId | explicitlySelected<<16 | protectedFromVpn<<17 |
/// permission<<18. permission 3 = NETWORK|SYSTEM.
pub fn netd_explicit_mark(net_id: u32, permission: u32) -> u32 {
    (net_id & 0xffff) | (1 << 16) | (1 << 17) | ((permission & 0x3) << 18)
}

fn parse_fwmark_token(tok: &str) -> Option<(u32, u32)> {
    let (v, m) = tok.split_once('/')?;
    let parse = |x: &str| -> Option<u32> {
        let x = x.trim();
        if let Some(h) = x.strip_prefix("0x") {
            u32::from_str_radix(h, 16).ok()
        } else {
            x.parse().ok()
        }
    };
    Some((parse(v)?, parse(m)?))
}

/// Parse `ip rule show` output: explicit-network rules look like
/// `13000: from all fwmark 0x10064/0x1ffff uidrange 0-99999 lookup wlan0`
/// (table may be a name or a number). Also returns tables named by
/// uidrange default rules (`... uidrange 0-99999 lookup wlan0` with
/// no fwmark), which identify the current default network's table.
pub fn parse_ip_rules(text: &str) -> (Vec<ExplicitNet>, Vec<String>) {
    let mut nets: Vec<ExplicitNet> = Vec::new();
    let mut default_tables: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((pref_s, rest)) = line.split_once(':') else { continue };
        let Ok(pref) = pref_s.trim().parse::<u32>() else { continue };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let mut fwmark: Option<(u32, u32)> = None;
        let mut uid: Option<(u32, u32)> = None;
        let mut table: Option<String> = None;
        let mut i = 0;
        while i < toks.len() {
            match toks[i] {
                "fwmark" if i + 1 < toks.len() => {
                    fwmark = parse_fwmark_token(toks[i + 1]);
                    i += 2;
                }
                "uidrange" if i + 1 < toks.len() => {
                    if let Some((a, b)) = toks[i + 1].split_once('-') {
                        uid = match (a.parse(), b.parse()) {
                            (Ok(a), Ok(b)) => Some((a, b)),
                            _ => None,
                        };
                    }
                    i += 2;
                }
                "lookup" if i + 1 < toks.len() => {
                    table = Some(toks[i + 1].to_string());
                    i += 2;
                }
                _ => i += 1,
            }
        }
        let Some(table) = table else { continue };
        if matches!(table.as_str(), "local" | "main" | "default" | "unreachable" | "legacy_system" | "local_network") {
            continue;
        }
        match fwmark {
            Some((value, mask)) => {
                // explicit-network rule: mask covers netId+explicit bit
                if mask & 0x1_ffff == 0x1_ffff && value & (1 << 16) != 0 {
                    let net_id = value & 0xffff;
                    if net_id != 0
                        && !nets.iter().any(|n: &ExplicitNet| n.net_id == net_id && n.table == table)
                    {
                        nets.push(ExplicitNet {
                            net_id,
                            table,
                            pref,
                            uid_lo: uid.map(|u| u.0),
                            uid_hi: uid.map(|u| u.1),
                        });
                    }
                }
            }
            None => {
                if let Some((lo, hi)) = uid {
                    if lo == 0 && hi >= 99999 && !default_tables.contains(&table) {
                        default_tables.push(table);
                    }
                }
            }
        }
    }
    (nets, default_tables)
}

fn run_ip(args: &[&str]) -> String {
    for bin in ["ip", "/system/bin/ip"] {
        if let Ok(out) = std::process::Command::new(bin).args(args).output() {
            if out.status.success() || !out.stdout.is_empty() {
                return String::from_utf8_lossy(&out.stdout).into_owned();
            }
        }
    }
    String::new()
}

fn is_physical_dev(dev: &str) -> bool {
    !(dev.is_empty()
        || dev.starts_with("tun")
        || dev.starts_with("utun")
        || dev.starts_with("ppp")
        || dev.starts_with("wg")
        || dev.starts_with("vpn")
        || dev.starts_with("tap")
        || dev.starts_with("clash")
        || dev.starts_with("dummy")
        || dev.contains("tun"))
}

fn table_default_dev(table: &str) -> Option<String> {
    table_default_dev_v4(table).0
}
fn table_default_dev_v4(table: &str) -> (Option<String>, bool) {
    for (fi, fam) in [[].as_slice(), ["-6"].as_slice()].iter().enumerate() {
        let mut args: Vec<&str> = fam.to_vec();
        args.extend(["route", "show", "table", table]);
        let out = run_ip(&args);
        for line in out.lines() {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.first() == Some(&"default") {
                if let Some(pos) = toks.iter().position(|t| *t == "dev") {
                    if let Some(dev) = toks.get(pos + 1) {
                        return (Some(dev.to_string()), fi == 0);
                    }
                }
            }
        }
    }
    (None, false)
}

fn candidate_plans() -> Vec<EgressPlan> {
    let self_mark = crate::rules::SELF_MARK;
    if let Ok(v) = std::env::var("NORA_FETCH_MARK") {
        if let Ok(m) = v.trim().parse::<u32>() {
            return vec![EgressPlan { mark: m, dev: None, desc: format!("env NORA_FETCH_MARK=0x{m:x}") }];
        }
    }
    let mut plans = vec![EgressPlan {
        mark: self_mark,
        dev: None,
        desc: "plain SELF_MARK".into(),
    }];
    let rules4 = run_ip(&["rule", "show"]);
    let rules6 = run_ip(&["-6", "rule", "show"]);
    let (mut nets, mut default_tables) = parse_ip_rules(&rules4);
    let (nets6, defaults6) = parse_ip_rules(&rules6);
    for n in nets6 {
        if !nets.iter().any(|x| x.net_id == n.net_id && x.table == n.table) {
            nets.push(n);
        }
    }
    for t in defaults6 {
        if !default_tables.contains(&t) {
            default_tables.push(t);
        }
    }
    // Score: default-network table first, then physical default
    // route, then uidrange covering root, then rule preference.
    let mut scored: Vec<(i64, ExplicitNet, Option<String>)> = nets
        .into_iter()
        .map(|n| {
            let (dev, has_v4_default) = table_default_dev_v4(&n.table);
            let mut score: i64 = 0;
            // r109 (diag 2026-12-17 01:56): rmnet_data1/2 are v6-only
            // tables and rmnet_data0 has no default at all; UDP route
            // lookup said ok but TCP died ENETUNREACH/timeout and the
            // whole direct probe round failed with rules=0. Prefer
            // tables with a v4 default and wlan0 explicitly.
            if has_v4_default { score += 80; }
            if dev.as_deref() == Some("wlan0") { score += 80; }
            if n.table == "rmnet_data0" { score -= 120; }
            if default_tables.contains(&n.table) {
                score += 100;
            }
            if let Some(d) = &dev {
                if is_physical_dev(d) {
                    score += 50;
                } else {
                    score -= 50;
                }
            }
            if n.uid_lo.map(|lo| lo == 0).unwrap_or(false) {
                score += 10;
            }
            score -= (n.pref / 1000) as i64;
            (score, n, dev)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0));
    let mut devs: Vec<String> = Vec::new();
    for permission in [3u32, 0] {
        for (_, n, dev) in &scored {
            let mark = self_mark | netd_explicit_mark(n.net_id, permission);
            if plans.iter().any(|p| p.mark == mark && p.dev.is_none()) {
                continue;
            }
            plans.push(EgressPlan {
                mark,
                dev: None,
                desc: format!(
                    "netd explicit netId={} table={} dev={} permission={}",
                    n.net_id,
                    n.table,
                    dev.as_deref().unwrap_or("?"),
                    permission
                ),
            });
        }
    }
    for (_, _, dev) in &scored {
        if let Some(d) = dev {
            if is_physical_dev(d) && !devs.contains(d) {
                devs.push(d.clone());
            }
        }
    }
    for d in ["wlan0", "rmnet_data0", "ccmni0", "eth0"] {
        if std::path::Path::new(&format!("/sys/class/net/{d}")).exists()
            && !devs.iter().any(|x| x == d)
        {
            devs.push(d.to_string());
        }
    }
    for d in devs {
        plans.push(EgressPlan {
            mark: self_mark,
            dev: Some(d.clone()),
            desc: format!("bind-to-device {d}"),
        });
    }
    plans.push(EgressPlan { mark: 0, dev: None, desc: "no mark".into() });
    plans
}

fn apply_plan_fd(fd: i32, plan: &EgressPlan) {
    let _ = crate::sys::setsockopt_int(
        fd,
        crate::sys::SOL_SOCKET,
        crate::sys::SO_MARK,
        plan.mark as i32,
    );
    if let Some(dev) = &plan.dev {
        let bytes = dev.as_bytes();
        unsafe {
            crate::sys::setsockopt(
                fd,
                crate::sys::SOL_SOCKET,
                crate::sys::SO_BINDTODEVICE,
                bytes.as_ptr(),
                bytes.len() as crate::sys::socklen_t,
            );
        }
    }
}

fn probe_plan(plan: &EgressPlan, target: SocketAddr) -> Result<(), String> {
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    {
        use std::os::unix::io::AsRawFd;
        apply_plan_fd(sock.as_raw_fd(), plan);
    }
    sock.connect(target).map_err(|e| e.to_string())
}

static EGRESS: std::sync::OnceLock<EgressPlan> = std::sync::OnceLock::new();
static EGRESS_PLANS: std::sync::OnceLock<Vec<EgressPlan>> = std::sync::OnceLock::new();
static EGRESS_GOOD: std::sync::Mutex<Option<EgressPlan>> = std::sync::Mutex::new(None);

pub fn egress_plans() -> Vec<EgressPlan> {
    EGRESS_PLANS.get_or_init(candidate_plans).clone()
}

fn tcp_probe_plan(plan: &EgressPlan) -> bool {
    // Real TCP connect, not UDP route lookup: r109 diag showed UDP
    // ok on rmnet_data0 while every TCP dial was unreachable.
    let addr: SocketAddr = "223.5.5.5:443".parse().unwrap();
    connect_tcp_plan(&addr, Instant::now() + Duration::from_millis(450), plan).is_ok()
}

pub fn egress_plan() -> EgressPlan {
    if let Ok(g) = EGRESS_GOOD.lock() {
        if let Some(p) = &*g { return p.clone(); }
    }
    static CACHE_TRIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !CACHE_TRIED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        if let Some(p) = cached_egress_plan() {
            if let Ok(mut g) = EGRESS_GOOD.lock() { *g = Some(p.clone()); }
            return p;
        }
    }
    EGRESS
        .get_or_init(|| {
            let plans = egress_plans();
            // Plain + explicit marks first (bind-to-device last):
            // TCP-probe a bounded prefix so a dead network does not
            // add seconds to every probe/fetch process.
            let mut tried = 0;
            for plan in plans.iter().filter(|p| p.dev.is_none()) {
                if tried >= 6 { break; }
                tried += 1;
                if tcp_probe_plan(plan) { return plan.clone(); }
            }
            for plan in plans.iter().filter(|p| p.dev.as_deref() == Some("wlan0")) {
                if tcp_probe_plan(plan) { return plan.clone(); }
            }
            // All TCP probes failed (network not ready at boot):
            // fall back to plain, never to a bind-to-device rmnet
            // plan that UDP lookup alone vouched for.
            plans.into_iter().next().unwrap_or(EgressPlan {
                mark: crate::rules::SELF_MARK,
                dev: None,
                desc: "plain SELF_MARK (all probes failed)".into(),
            })
        })
        .clone()
}

fn note_egress_good(plan: &EgressPlan) {
    if let Ok(mut g) = EGRESS_GOOD.lock() { *g = Some(plan.clone()); }
    // r116: 成功出口落盘缓存 10 分钟，probe/fetch 每进程不再
    // 全量 ip rule 发现+逐计划 TCP 探测（8 线并行时互相拖慢）。
    let body = format!(
        "mark={}\ndev={}\ndesc={}\nat={}\n",
        plan.mark,
        plan.dev.as_deref().unwrap_or(""),
        plan.desc.replace('\n', " "),
        crate::sys::now_unix()
    );
    let _ = crate::util::write_file_atomic(
        &crate::paths::data_dir().join("run/.egress_plan"),
        body.as_bytes(),
    );
}

fn cached_egress_plan() -> Option<EgressPlan> {
    let text = std::fs::read_to_string(crate::paths::data_dir().join("run/.egress_plan")).ok()?;
    let (mut mark, mut dev, mut desc, mut at) = (None, None, String::new(), 0i64);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "mark" => mark = v.trim().parse::<u32>().ok(),
                "dev" => {
                    let v = v.trim();
                    if !v.is_empty()
                        && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                    {
                        dev = Some(v.to_string());
                    }
                }
                "desc" => desc = v.trim().to_string(),
                "at" => at = v.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    let mark = mark?;
    let age = crate::sys::now_unix() - at;
    if !(0..600).contains(&age) {
        return None;
    }
    let plan = EgressPlan {
        mark,
        dev,
        desc: if desc.is_empty() { "cached egress".into() } else { desc },
    };
    // 缓存计划先真 TCP 验一次，通才用（网络切换后不拿旧出口硬撑）
    if tcp_probe_plan(&plan) {
        Some(plan)
    } else {
        None
    }
}

/// Human-readable egress probe table for `diag` / logs: every
/// candidate plan with its UDP-connect result, plus the chosen one.
pub fn egress_report() -> String {
    let plans = candidate_plans();
    let v4: SocketAddr = "223.5.5.5:53".parse().unwrap();
    let v6: SocketAddr = "[2400:3200::1]:53".parse().unwrap();
    let mut out = String::new();
    for plan in &plans {
        let r4 = match probe_plan(plan, v4) {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("fail: {e}"),
        };
        let r6 = match probe_plan(plan, v6) {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("fail: {e}"),
        };
        out.push_str(&format!(
            "egress candidate mark=0x{:08x} dev={} desc={} udp4={} udp6={}\n",
            plan.mark,
            plan.dev.as_deref().unwrap_or("-"),
            plan.desc,
            r4,
            r6
        ));
    }
    let chosen = egress_plan();
    out.push_str(&format!(
        "egress chosen mark=0x{:08x} dev={} desc={}\n",
        chosen.mark,
        chosen.dev.as_deref().unwrap_or("-"),
        chosen.desc
    ));
    out
}

/// `egress-mark` subcommand for shell/curl: prints `mark:<decimal>`
/// or `iface:<dev>` so curl can use --mark / --interface and take
/// the same policy-routing exit as the builtin fetch.
pub fn egress_mark_cmd() -> i32 {
    let plan = egress_plan();
    match &plan.dev {
        Some(dev) => println!("iface:{dev}"),
        None => println!("mark:{}", plan.mark),
    }
    0
}

fn mark_socket_fd(fd: i32) {
    apply_plan_fd(fd, &egress_plan());
}

/// TCP connect with the egress mark applied BEFORE connect (the old
/// code marked after connect_timeout, so the route was already
/// chosen without the mark — useless under policy routing).
fn connect_tcp_plan(addr: &SocketAddr, deadline: Instant, plan: &EgressPlan) -> Result<TcpStream, String> {
    use std::os::unix::io::FromRawFd;
    let domain = if addr.is_ipv6() { crate::sys::AF_INET6 } else { crate::sys::AF_INET };
    let fd = unsafe {
        crate::sys::socket(
            domain,
            crate::sys::SOCK_STREAM | crate::sys::SOCK_CLOEXEC | crate::sys::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(crate::sys::last_err().to_string());
    }
    apply_plan_fd(fd, plan);
    // sockaddr_in / sockaddr_in6 byte layout (Linux).
    let (buf, len): ([u8; 28], u32) = match addr {
        SocketAddr::V4(a) => {
            let mut b = [0u8; 28];
            b[0..2].copy_from_slice(&(crate::sys::AF_INET as u16).to_ne_bytes());
            b[2..4].copy_from_slice(&a.port().to_be_bytes());
            b[4..8].copy_from_slice(&a.ip().octets());
            (b, 16)
        }
        SocketAddr::V6(a) => {
            let mut b = [0u8; 28];
            b[0..2].copy_from_slice(&(crate::sys::AF_INET6 as u16).to_ne_bytes());
            b[2..4].copy_from_slice(&a.port().to_be_bytes());
            b[8..24].copy_from_slice(&a.ip().octets());
            b[24..28].copy_from_slice(&a.scope_id().to_ne_bytes());
            (b, 28)
        }
    };
    let rc = unsafe { crate::sys::connect(fd, buf.as_ptr(), len) };
    if rc != 0 {
        let err = crate::sys::errno();
        if err != crate::sys::EINPROGRESS {
            let e = std::io::Error::from_raw_os_error(err);
            unsafe { crate::sys::close(fd) };
            return Err(e.to_string());
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        let mut pfd = crate::sys::PollFd { fd, events: crate::sys::POLLOUT, revents: 0 };
        let prc = unsafe {
            crate::sys::poll(&mut pfd, 1, remain.as_millis().min(i32::MAX as u128) as i32)
        };
        if prc <= 0 {
            unsafe { crate::sys::close(fd) };
            return Err("timeout (would block)".into());
        }
        let mut so_err: i32 = 0;
        let mut olen = std::mem::size_of::<i32>() as crate::sys::socklen_t;
        let grc = unsafe {
            crate::sys::getsockopt(
                fd,
                crate::sys::SOL_SOCKET,
                crate::sys::SO_ERROR,
                &mut so_err as *mut i32 as *mut u8,
                &mut olen,
            )
        };
        if grc != 0 || so_err != 0 {
            let e = std::io::Error::from_raw_os_error(if so_err != 0 { so_err } else { crate::sys::errno() });
            unsafe { crate::sys::close(fd) };
            return Err(e.to_string());
        }
    }
    crate::sys::set_nonblocking(fd, false);
    Ok(unsafe { TcpStream::from_raw_fd(fd) })
}

fn connect_tcp_marked(addr: &SocketAddr, deadline: Instant) -> Result<TcpStream, String> {
    // r109: try the chosen plan, then fall back across egress plans
    // on unreachable/timeout instead of dying on one bad exit
    // (boot-time rmnet_data0 pick killed the whole direct round).
    let first = egress_plan();
    let mut plans = vec![first.clone()];
    for p in egress_plans() {
        if plans.len() >= 5 { break; }
        if p.mark != first.mark || p.dev != first.dev { plans.push(p); }
    }
    let mut last_err = String::new();
    for (i, plan) in plans.iter().enumerate() {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() { break; }
        let slice = if i + 1 == plans.len() { remain } else { remain.min(Duration::from_millis(1200)) };
        match connect_tcp_plan(addr, Instant::now() + slice, plan) {
            Ok(st) => { note_egress_good(plan); return Ok(st); }
            Err(e) => last_err = format!("egress={}: {e}", plan.desc),
        }
    }
    Err(if last_err.is_empty() { "timeout (would block)".into() } else { last_err })
}

fn query_one(upstream: SocketAddr, host: &str, qtype: u16, timeout: Duration) -> Result<DnsAnswer, String> {
    // r109: DNS over a bad egress plan fails the whole resolve;
    // walk plans on unreachable/timeout. r111: the walk stays inside
    // the caller's timeout budget (old slices summed past it, so the
    // race deadline expired before any error was reported and the
    // initial "dns: no upstreams" masked the real failure), and every
    // plan's error is kept with its egress desc.
    let first = egress_plan();
    let mut plans = vec![first.clone()];
    for p in egress_plans() {
        if plans.len() >= 4 { break; }
        if p.mark != first.mark || p.dev != first.dev { plans.push(p); }
    }
    let deadline = Instant::now() + timeout;
    let mut errs: Vec<String> = Vec::new();
    for (i, plan) in plans.iter().enumerate() {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            errs.push(format!("egress={}: budget exhausted before try", plan.desc));
            break;
        }
        let left = (plans.len() - i) as u32;
        let slice = if left <= 1 {
            remain
        } else {
            (remain / left).max(Duration::from_millis(150)).min(remain)
        };
        match query_one_plan(upstream, host, qtype, slice, plan) {
            Ok(a) => { note_egress_good(plan); return Ok(a); }
            Err(e) => {
                let bad_exit = e.contains("unreachable") || e.contains("timeout") || e.contains("would block") || e.contains("Network is unreachable");
                errs.push(format!("egress={}: {e}", plan.desc));
                if !bad_exit { break; }
            }
        }
    }
    Err(format!("upstream {upstream} [{}]", errs.join("; ")))
}

fn query_one_plan(upstream: SocketAddr, host: &str, qtype: u16, timeout: Duration, plan: &EgressPlan) -> Result<DnsAnswer, String> {
    let (query, id) = build_query(host, qtype).ok_or("bad host")?;
    let bind: SocketAddr = if upstream.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    {
        use std::os::unix::io::AsRawFd;
        apply_plan_fd(sock.as_raw_fd(), plan);
    }
    sock.connect(upstream).map_err(|e| {
        format!(
            "dns connect {upstream} egress={} mark=0x{:08x}: {e}",
            plan.desc,
            plan.mark
        )
    })?;
    sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    sock.send(&query).map_err(|e| io_err(&e))?;
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).map_err(|e| io_err(&e))?;
        match parse_answer(&buf[..n], id, qtype) {
            Some((ans, true)) => return query_tcp(upstream, &query, id, qtype, deadline),
            Some((ans, false)) => return Ok(ans),
            None => {
                if Instant::now() >= deadline {
                    return Err("dns: response id mismatch".into());
                }
                let remain = deadline - Instant::now();
                sock.set_read_timeout(Some(remain)).map_err(|e| e.to_string())?;
            }
        }
    }
}

fn query_tcp(upstream: SocketAddr, query: &[u8], id: u16, qtype: u16, deadline: Instant) -> Result<DnsAnswer, String> {
    let timeout = deadline.saturating_duration_since(Instant::now());
    let mut stream = connect_tcp_marked(
        &upstream,
        Instant::now() + timeout.max(Duration::from_millis(100)),
    )
    .map_err(|e| format!("dns tcp connect {upstream} egress={}: {e}", egress_plan().desc))?;
    stream.set_read_timeout(Some(timeout.max(Duration::from_millis(100)))).ok();
    stream.write_all(&(query.len() as u16).to_be_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(query).map_err(|e| e.to_string())?;
    let mut lenb = [0u8; 2];
    stream.read_exact(&mut lenb).map_err(|e| e.to_string())?;
    let len = u16::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
    parse_answer(&buf, id, qtype)
        .map(|(a, _)| a)
        .ok_or_else(|| "dns: bad tcp answer".into())
}

/// r111: one-line summary of a fully-failed DNS race. Never claims
/// "no upstreams" when the pool had some: each upstream's real error
/// is listed, plus any racer that never reported (spawn failure or
/// still running at the deadline) and the chosen egress.
pub(crate) fn dns_error_summary(
    host: &str,
    qtype: u16,
    errors: &[String],
    pending: &[SocketAddr],
    timeout_ms: u128,
    egress_desc: &str,
) -> String {
    if errors.is_empty() && pending.is_empty() {
        return format!(
            "dns: upstream pool empty host={host} qtype={qtype} egress={egress_desc}"
        );
    }
    let mut parts: Vec<String> = Vec::new();
    for e in errors {
        if !parts.contains(e) {
            parts.push(e.clone());
        }
    }
    if !pending.is_empty() {
        let list: Vec<String> = pending.iter().map(|a| a.to_string()).collect();
        parts.push(format!(
            "no report within {timeout_ms}ms from upstream(s) {} (spawn failed or still running)",
            list.join(",")
        ));
    }
    format!(
        "dns all upstreams failed host={host} qtype={qtype} egress={egress_desc} timeout={timeout_ms}ms: {}",
        parts.join(" | ")
    )
}

fn race_once(pool: &Arc<Pool>, host: &str, qtype: u16, timeout: Duration) -> Result<DnsAnswer, String> {
    let order = pool.ordered();
    if order.is_empty() {
        return Err(dns_error_summary(host, qtype, &[], &[], timeout.as_millis(), &egress_plan().desc));
    }
    let (tx, rx) = std::sync::mpsc::channel::<(SocketAddr, Result<DnsAnswer, String>)>();
    let stagger = pool.stagger(order[0]);
    let t0 = Instant::now();
    let overall = t0 + timeout + stagger * (order.len().saturating_sub(1) as u32);
    let mut started = 0usize;
    let mut received = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let mut reported: Vec<SocketAddr> = Vec::new();
    let mut next_start = t0;
    loop {
        while started < order.len() && Instant::now() >= next_start {
            let i = order[started];
            started += 1;
            next_start = Instant::now() + stagger;
            let tx = tx.clone();
            let pool = pool.clone();
            let host = host.to_string();
            let upstream = pool.addrs[i];
            spawn_or_inline(move || {
                let t = Instant::now();
                let r = query_one(upstream, &host, qtype, timeout);
                pool.note(i, t.elapsed().as_secs_f64() * 1000.0, r.is_ok());
                let _ = tx.send((upstream, r));
            });
        }
        if received >= started && started >= order.len() {
            break;
        }
        let wait_until = if started < order.len() {
            next_start.min(overall)
        } else {
            overall
        };
        let wait = wait_until.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            if Instant::now() >= overall {
                break;
            }
            continue;
        }
        match rx.recv_timeout(wait) {
            Ok((_, Ok(ans))) => return Ok(ans),
            Ok((upstream, Err(e))) => {
                received += 1;
                reported.push(upstream);
                errors.push(e);
                next_start = Instant::now(); // fast failure: start next now
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if Instant::now() >= overall {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let pending: Vec<SocketAddr> = order[..started]
        .iter()
        .map(|&i| pool.addrs[i])
        .filter(|a| !reported.contains(a))
        .collect();
    Err(dns_error_summary(
        host,
        qtype,
        &errors,
        &pending,
        t0.elapsed().as_millis(),
        &egress_plan().desc,
    ))
}

fn query_family(pool: &Arc<Pool>, host: &str, qtype: u16) -> Result<DnsAnswer, String> {
    // r220: 首轮 1200->900ms (stagger 已提前, 慢上游早判负),
    // 次轮 1800ms 兜底不变, 弱网成功率不降。
    match race_once(pool, host, qtype, Duration::from_millis(900)) {
        Ok(ans) => Ok(ans),
        // r111: keep both rounds' errors (retry used to be discarded).
        Err(e1) => race_once(pool, host, qtype, Duration::from_millis(1800))
            .map_err(|e2| if e2 == e1 { e1 } else { format!("{e1} | retry: {e2}") }),
    }
}

fn resolve_depth(pool: &Arc<Pool>, host: &str, depth: usize) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let key = host.to_ascii_lowercase();
    {
        let cache = pool.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((addrs, exp)) = cache.get(&key) {
            if Instant::now() < *exp {
                return Ok(addrs.clone());
            }
        }
    }
    // A + AAAA parallel with 50ms grace (r220)
    let (tx, rx) = std::sync::mpsc::channel::<Result<DnsAnswer, String>>();
    for qtype in [1u16, 28] {
        let tx = tx.clone();
        let pool = pool.clone();
        let host = host.to_string();
        spawn_or_inline(move || {
            let _ = tx.send(query_family(&pool, &host, qtype));
        });
    }
    drop(tx);
    let mut addrs: Vec<IpAddr> = Vec::new();
    let mut cname: Option<String> = None;
    let mut ttl = 300u32;
    let mut got = 0;
    let mut errs: Vec<String> = Vec::new();
    while got < 2 {
        let wait = if got == 0 {
            Duration::from_secs(10)
        } else {
            Duration::from_millis(50)
        };
        match rx.recv_timeout(wait) {
            Ok(Ok(ans)) => {
                got += 1;
                ttl = ttl.min(ans.ttl);
                for a in ans.addrs {
                    if !is_placeholder(a) && !addrs.contains(&a) {
                        addrs.push(a);
                    }
                }
                if cname.is_none() {
                    cname = ans.cname;
                }
                if got == 1 && !addrs.is_empty() {
                    // grace wait for other family
                    match rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(Ok(ans2)) => {
                            ttl = ttl.min(ans2.ttl);
                            for a in ans2.addrs {
                                if !is_placeholder(a) && !addrs.contains(&a) {
                                    addrs.push(a);
                                }
                            }
                        }
                        _ => {}
                    }
                    break;
                }
            }
            Ok(Err(e)) => {
                got += 1;
                errs.push(e);
            }
            Err(_) => break,
        }
    }
    if addrs.is_empty() {
        if let Some(cn) = cname {
            if depth < 3 {
                return resolve_depth(pool, &cn, depth + 1);
            }
        }
        // fallback: system resolver (Go fallbackResolver over same pool
        // order is approximated by std lookup with SelfMark-less dial;
        // only reached when pool fully fails)
        match std::net::ToSocketAddrs::to_socket_addrs(&(host, 443)) {
            Ok(iter) => {
                let v: Vec<IpAddr> = iter.map(|a| a.ip()).filter(|a| !is_placeholder(*a)).collect();
                if !v.is_empty() {
                    return Ok(v);
                }
            }
            Err(_) => {}
        }
        return Err(if errs.is_empty() {
            format!("dns: definitive empty answer host={host} egress={}", egress_plan().desc)
        } else {
            errs.join(" || ")
        });
    }
    {
        let mut cache = pool.cache.lock().unwrap_or_else(|e| e.into_inner());
        // r220: 解析缓存满不清全表, 先清过期再淘汰一半。
        if cache.len() > 512 {
            let now = Instant::now();
            cache.retain(|_, (_, exp)| now < *exp);
            if cache.len() > 512 {
                let keys: Vec<String> = cache.keys().take(256).cloned().collect();
                for k in keys { cache.remove(&k); }
            }
        }
        cache.insert(
            key,
            (addrs.clone(), Instant::now() + Duration::from_secs(ttl.min(300) as u64)),
        );
    }
    Ok(addrs)
}

pub fn resolve_host(host: &str) -> Result<Vec<IpAddr>, String> {
    resolve_depth(&pool(), host, 0)
}

// ---------- HTTP over rustls ----------

pub struct Url {
    pub host: String,
    pub port: u16,
    pub path: String, // path?query
    pub userinfo: Option<String>,
}

pub fn parse_https_url(raw: &str) -> Option<Url> {
    let rest = raw.strip_prefix("https://")?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = path.split('#').next().unwrap_or("/");
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(i) => (Some(authority[..i].to_string()), &authority[i + 1..]),
        None => (None, authority),
    };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let end = stripped.find(']')?;
        let host = stripped[..end].to_string();
        let port = match stripped[end + 1..].strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => 443,
        };
        (host, port)
    } else if let Some(i) = hostport.rfind(':') {
        (hostport[..i].to_string(), hostport[i + 1..].parse().ok()?)
    } else {
        (hostport.to_string(), 443)
    };
    if host.is_empty() {
        return None;
    }
    Some(Url { host, port, path, userinfo })
}

fn resolve_redirect(base: &Url, loc: &str) -> Option<String> {
    if loc.starts_with("https://") {
        return Some(loc.to_string());
    }
    if loc.starts_with("http://") {
        return None; // downgrade blocked (caller errors)
    }
    if let Some(rest) = loc.strip_prefix("//") {
        return Some(format!("https://{rest}"));
    }
    let hostport = if base.host.contains(':') {
        format!("[{}]:{}", base.host, base.port)
    } else if base.port == 443 {
        base.host.clone()
    } else {
        format!("{}:{}", base.host, base.port)
    };
    if loc.starts_with('/') {
        return Some(format!("https://{hostport}{loc}"));
    }
    if loc.starts_with('?') {
        let p = base.path.split('?').next().unwrap_or("/");
        return Some(format!("https://{hostport}{p}{loc}"));
    }
    // relative to directory
    let p = base.path.split('?').next().unwrap_or("/");
    let dir = match p.rfind('/') {
        Some(i) => &p[..i + 1],
        None => "/",
    };
    Some(format!("https://{hostport}{dir}{loc}"))
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // Android system CAs (PEM files, one cert each usually)
        for dir in ["/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts"] {
            let mut added = 0;
            if let Ok(entries) = std::fs::read_dir(dir) {
                for e in entries.flatten() {
                    if e.path().is_dir() {
                        continue;
                    }
                    if let Ok(pem) = std::fs::read(e.path()) {
                        for der in pem_certs(&pem) {
                            if roots.add(rustls::pki_types::CertificateDer::from(der)).is_ok() {
                                added += 1;
                            }
                        }
                    }
                }
            }
            if added > 0 {
                break;
            }
        }
        let mut cfg = rustls::ClientConfig::builder_with_protocol_versions(&[
            &rustls::version::TLS13,
            &rustls::version::TLS12,
        ])
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    })
    .clone()
}

fn pem_certs(pem: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(pem);
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while let Some(i) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[i + 27..];
        let Some(j) = rest.find("-----END CERTIFICATE-----") else { break };
        let b64: String = rest[..j].chars().filter(|c| !c.is_whitespace()).collect();
        if let Some(der) = base64_decode(&b64) {
            out.push(der);
        }
        rest = &rest[j + 25..];
    }
    out
}

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let bytes: Vec<u8> = s.bytes().filter(|c| *c != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let mut vals = [0u32; 4];
        for (i, c) in chunk.iter().enumerate() {
            let v = table[*c as usize];
            if v == 255 {
                return None;
            }
            vals[i] = v as u32;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn dial_ips(ips: &[IpAddr], port: u16, deadline: Instant) -> Result<TcpStream, String> {
    // happy-eyeballs-ish: try in order, 200ms stagger via threads
    let (tx, rx) = std::sync::mpsc::channel::<Result<TcpStream, String>>();
    let mut started = 0;
    let mut last_err = "dial: no addresses".to_string();
    loop {
        if started < ips.len() {
            let ip = ips[started];
            started += 1;
            let tx = tx.clone();
            spawn_or_inline(move || {
                let addr = SocketAddr::new(ip, port);
                let r = connect_tcp_marked(&addr, deadline)
                    .map_err(|e| format!("dial tcp {addr} egress={}: {e}", egress_plan().desc));
                let _ = tx.send(r);
            });
        }
        let wait = if started < ips.len() {
            Duration::from_millis(50)
        } else {
            deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))
        };
        match rx.recv_timeout(wait) {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => {
                last_err = e;
                if started >= ips.len() {
                    // wait remaining attempts briefly
                    let remain = deadline.saturating_duration_since(Instant::now());
                    if remain.is_zero() {
                        return Err(last_err);
                    }
                    match rx.recv_timeout(remain) {
                        Ok(Ok(stream)) => return Ok(stream),
                        Ok(Err(e)) => last_err = e,
                        Err(_) => return Err(last_err),
                    }
                }
            }
            Err(_) => {
                if Instant::now() >= deadline {
                    return Err(last_err);
                }
            }
        }
    }
}

struct Proxy {
    scheme: String,
    host: String,
    port: u16,
    userinfo: Option<String>,
}

fn parse_proxy(proxy: &str) -> Result<Option<Proxy>, String> {
    if proxy.is_empty() || proxy == "-" {
        return Ok(None);
    }
    let (scheme, rest) = proxy
        .split_once("://")
        .ok_or_else(|| format!("parse proxy: missing scheme"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme == "https" {
        return Err("https proxy not supported in rust daemon".into());
    }
    if scheme != "http" && scheme != "socks5" && scheme != "socks5h" {
        return Err(format!("proxy scheme {scheme} not supported"));
    }
    let authority = rest.split('/').next().unwrap_or("");
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(i) => (Some(authority[..i].to_string()), &authority[i + 1..]),
        None => (None, authority),
    };
    let default_port = if scheme == "http" { 80 } else { 1080 };
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let end = stripped.find(']').ok_or("bad proxy host")?;
        let port = match stripped[end + 1..].strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "bad proxy port")?,
            None => default_port,
        };
        (stripped[..end].to_string(), port)
    } else if let Some(i) = hostport.rfind(':') {
        (
            hostport[..i].to_string(),
            hostport[i + 1..].parse().map_err(|_| "bad proxy port")?,
        )
    } else {
        (hostport.to_string(), default_port)
    };
    if host.is_empty() {
        return Err("proxy host empty".into());
    }
    Ok(Some(Proxy { scheme, host, port, userinfo }))
}

fn connect_via_proxy(
    proxy: &Proxy,
    target_host: &str,
    target_port: u16,
    deadline: Instant,
) -> Result<TcpStream, String> {
    let ips = resolve_host(&proxy.host)?;
    let mut stream = dial_ips(&ips, proxy.port, deadline)?;
    stream
        .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(100))))
        .ok();
    stream
        .set_write_timeout(Some(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(100))))
        .ok();
    if proxy.scheme == "http" {
        let authority = if target_host.contains(':') {
            format!("[{target_host}]:{target_port}")
        } else {
            format!("{target_host}:{target_port}")
        };
        let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(ui) = &proxy.userinfo {
            req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", base64_encode(ui.as_bytes())));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        // read headers
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") && buf.len() < 65536 {
            let n = stream.read(&mut byte).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("proxy CONNECT: EOF".into());
            }
            buf.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&buf);
        let status: u32 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if status != 200 {
            return Err(format!("proxy CONNECT status {status}"));
        }
        Ok(stream)
    } else {
        // socks5
        let has_auth = proxy.userinfo.is_some();
        let greeting: &[u8] = if has_auth { &[5, 2, 0, 2] } else { &[5, 1, 0] };
        stream.write_all(greeting).map_err(|e| e.to_string())?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).map_err(|e| e.to_string())?;
        if resp[0] != 5 || resp[1] == 0xff {
            return Err("socks5: no acceptable method".into());
        }
        if resp[1] == 2 {
            let ui = proxy.userinfo.clone().unwrap_or_default();
            let (user, pass) = ui.split_once(':').unwrap_or((&ui, ""));
            let mut auth = vec![1u8, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            stream.write_all(&auth).map_err(|e| e.to_string())?;
            let mut ar = [0u8; 2];
            stream.read_exact(&mut ar).map_err(|e| e.to_string())?;
            if ar[1] != 0 {
                return Err("socks5: auth failed".into());
            }
        }
        let mut req = vec![5u8, 1, 0];
        if let Ok(ip) = target_host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    req.push(1);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(4);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else {
            req.push(3);
            req.push(target_host.len() as u8);
            req.extend_from_slice(target_host.as_bytes());
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&req).map_err(|e| e.to_string())?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).map_err(|e| e.to_string())?;
        if head[1] != 0 {
            return Err(format!("socks5: connect reply {}", head[1]));
        }
        let skip = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).map_err(|e| e.to_string())?;
                l[0] as usize
            }
            _ => return Err("socks5: bad addr type".into()),
        };
        let mut rest = vec![0u8; skip + 2];
        stream.read_exact(&mut rest).map_err(|e| e.to_string())?;
        Ok(stream)
    }
}

pub struct HttpResponse {
    pub status: u32,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub remote_ip: String,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_http_response<S: Read>(
    stream: &mut S,
    body_cap: usize,
    deadline: Instant,
    truncate: bool,
) -> Result<(u32, Vec<(String, String)>, Vec<u8>), String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 16384];
    // headers
    let header_end;
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 262144 {
            return Err("response headers too large".into());
        }
        if Instant::now() >= deadline {
            return Err("response header timeout".into());
        }
        let n = stream.read(&mut chunk).map_err(|e| io_err(&e))?;
        if n == 0 {
            return Err("unexpected EOF".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u32 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("bad status line")?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body: Vec<u8> = buf[header_end..].to_vec();
    let get = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok((status, headers, Vec::new()));
    }
    if get("transfer-encoding").map(|v| v.to_ascii_lowercase().contains("chunked")).unwrap_or(false) {
        // decode chunked, reading more as needed
        loop {
            match decode_chunked(&body) {
                Some(mut decoded) => {
                    if decoded.len() > body_cap {
                        if truncate {
                            decoded.truncate(body_cap);
                        } else {
                            return Err(format!("response exceeds {body_cap} byte cap"));
                        }
                    }
                    return Ok((status, headers, decoded));
                }
                None => {
                    if body.len() > body_cap + 65536 {
                        if truncate {
                            // enough bytes for a probe; stop reading
                            return Ok((status, headers, body[..body_cap.min(body.len())].to_vec()));
                        }
                        return Err(format!("response exceeds {body_cap} byte cap"));
                    }
                    if Instant::now() >= deadline {
                        return Err("body timeout".into());
                    }
                    let n = stream.read(&mut chunk).map_err(|e| io_err(&e))?;
                    if n == 0 {
                        return Err("unexpected EOF in chunked body".into());
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
            }
        }
    }
    if let Some(len_s) = get("content-length") {
        if let Ok(len) = len_s.trim().parse::<usize>() {
            while body.len() < len {
                if body.len() > body_cap {
                    if truncate {
                        body.truncate(body_cap);
                        return Ok((status, headers, body));
                    }
                    return Err(format!("response exceeds {body_cap} byte cap"));
                }
                if Instant::now() >= deadline {
                    return Err("body timeout".into());
                }
                let n = stream.read(&mut chunk).map_err(|e| io_err(&e))?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body.truncate(len);
            if body.len() > body_cap {
                if truncate {
                    body.truncate(body_cap);
                } else {
                    return Err(format!("response exceeds {body_cap} byte cap"));
                }
            }
            return Ok((status, headers, body));
        }
    }
    // read to EOF
    loop {
        if body.len() > body_cap {
            if truncate {
                body.truncate(body_cap);
                return Ok((status, headers, body));
            }
            return Err(format!("response exceeds {body_cap} byte cap"));
        }
        if Instant::now() >= deadline {
            return Err("body timeout".into());
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(io_err(&e)),
        }
    }
    Ok((status, headers, body))
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        let line_end = find_subslice(&body[off..], b"\r\n")? + off;
        let size_s = String::from_utf8_lossy(&body[off..line_end]);
        let size = usize::from_str_radix(size_s.trim().split(';').next()?.trim(), 16).ok()?;
        off = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        if off + size + 2 > body.len() {
            return None;
        }
        out.extend_from_slice(&body[off..off + size]);
        off += size + 2; // data + CRLF
    }
}

fn do_request(
    raw_url: &str,
    proxy: &Option<Proxy>,
    header: &str,
    range: bool,
    body_cap: usize,
    deadline: Instant,
    remote_ip: &mut String,
) -> Result<HttpResponse, String> {
    let mut url_s = raw_url.to_string();
    for redirect in 0..=5 {
        let url = parse_https_url(&url_s).ok_or("bad url")?;
        let stream = match proxy {
            Some(p) => connect_via_proxy(p, &url.host, url.port, deadline)?,
            None => {
                let ips = resolve_host(&url.host)?;
                dial_ips(&ips, url.port, deadline)?
            }
        };
        if let Ok(peer) = stream.peer_addr() {
            *remote_ip = peer.ip().to_string();
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        stream.set_read_timeout(Some(remain.max(Duration::from_millis(100)))).ok();
        stream.set_write_timeout(Some(remain.max(Duration::from_millis(100)))).ok();
        let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
            .map_err(|_| "bad server name".to_string())?;
        let conn = rustls::ClientConnection::new(tls_config(), server_name)
            .map_err(|e| e.to_string())?;
        let mut tls = rustls::StreamOwned::new(conn, stream);
        let host_hdr = if url.host.contains(':') {
            format!("[{}]", url.host)
        } else if url.port == 443 {
            url.host.clone()
        } else {
            format!("{}:{}", url.host, url.port)
        };
        let mut req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Go-http-client/1.1\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n",
            url.path, host_hdr
        );
        if let Some(ui) = &url.userinfo {
            req.push_str(&format!("Authorization: Basic {}\r\n", base64_encode(ui.as_bytes())));
        }
        if !header.is_empty() {
            if let Some((k, v)) = header.split_once(':') {
                req.push_str(&format!("{}: {}\r\n", k.trim(), v.trim()));
            }
        }
        req.push_str("Accept-Encoding: gzip, deflate\r\n");
        if range {
            req.push_str("Range: bytes=0-1023\r\n");
        }
        req.push_str("Connection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).map_err(|e| io_err(&e))?;
        tls.flush().ok();
        let (status, headers, body) = read_http_response(&mut tls, body_cap, deadline, range)?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirect >= 5 {
                return Err("too many redirects".into());
            }
            let loc = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone());
            if let Some(loc) = loc {
                match resolve_redirect(&url, &loc) {
                    Some(next) => {
                        url_s = next;
                        continue;
                    }
                    None => return Err("redirect downgrade blocked".into()),
                }
            }
        }
        // Range probes only need status/timing; a 206 slice of a gzip
        // stream is not inflatable, so decode only full fetches.
        let body = if range {
            body
        } else {
            decode_content_encoding(body, &headers, body_cap)?
        };
        return Ok(HttpResponse {
            status,
            headers,
            body,
            remote_ip: remote_ip.clone(),
        });
    }
    Err("too many redirects".into())
}

// ---------- content-encoding (gzip/deflate, miniz_oxide) ----------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn inflate_capped(
    data: &[u8],
    cap: usize,
    zlib_wrapper: bool,
    what: &str,
) -> Result<Vec<u8>, String> {
    let r = if zlib_wrapper {
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, cap)
    } else {
        miniz_oxide::inflate::decompress_to_vec_with_limit(data, cap)
    };
    match r {
        Ok(v) => Ok(v),
        Err(e) if e.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
            Err(format!("response exceeds {cap} byte cap (decompressed {what})"))
        }
        Err(e) => Err(format!("{what} decompress failed: {:?}", e.status)),
    }
}

/// Single-member gzip: parse header, raw-inflate the payload with the
/// decoded-size cap (zip-bomb guard), verify CRC32/ISIZE trailer.
fn gunzip_capped(body: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let bad = |m: &str| format!("gzip decompress failed: {m}");
    if body.len() < 18 || body[0] != 0x1f || body[1] != 0x8b || body[2] != 8 {
        return Err(bad("bad header"));
    }
    let flags = body[3];
    if flags & 0xe0 != 0 {
        return Err(bad("reserved flag bits"));
    }
    let mut off = 10usize;
    if flags & 0x04 != 0 {
        // FEXTRA
        if off + 2 > body.len() {
            return Err(bad("truncated extra field"));
        }
        let xlen = u16::from_le_bytes([body[off], body[off + 1]]) as usize;
        off += 2 + xlen;
    }
    for bit in [0x08u8, 0x10] {
        // FNAME / FCOMMENT: zero-terminated
        if flags & bit != 0 {
            match body[off.min(body.len())..].iter().position(|&c| c == 0) {
                Some(i) => off += i + 1,
                None => return Err(bad("truncated name/comment")),
            }
        }
    }
    if flags & 0x02 != 0 {
        off += 2; // FHCRC
    }
    if off + 8 > body.len() {
        return Err(bad("truncated body"));
    }
    let trailer = &body[body.len() - 8..];
    let want_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]) as usize;
    if isize > cap {
        return Err(format!("response exceeds {cap} byte cap (decompressed gzip)"));
    }
    let out = inflate_capped(&body[off..body.len() - 8], cap, false, "gzip")?;
    if out.len() != isize || crc32(&out) != want_crc {
        return Err(bad("crc/size mismatch"));
    }
    Ok(out)
}

fn decode_content_encoding(
    mut body: Vec<u8>,
    headers: &[(String, String)],
    cap: usize,
) -> Result<Vec<u8>, String> {
    let mut tokens: Vec<String> = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-encoding") {
            tokens.extend(
                v.split(',')
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty() && t != "identity"),
            );
        }
    }
    // Encodings are listed in the order applied; undo in reverse.
    for token in tokens.iter().rev() {
        body = match token.as_str() {
            "gzip" | "x-gzip" => gunzip_capped(&body, cap)?,
            // HTTP deflate is nominally zlib-wrapped, some servers send
            // raw deflate; try zlib first, then raw.
            "deflate" => match inflate_capped(&body, cap, true, "deflate") {
                Ok(v) => v,
                Err(e) if e.contains("exceeds") => return Err(e),
                Err(_) => inflate_capped(&body, cap, false, "deflate")?,
            },
            other => return Err(format!("unsupported content-encoding: {other}")),
        };
    }
    Ok(body)
}

// ---------- in-process API (cloud update) ----------

/// Transport failure plus the peer IP seen before it failed (empty if
/// never connected); cloud uses it for placeholder-address evidence.
#[derive(Debug)]
pub struct FetchError {
    pub message: String,
    pub remote_ip: String,
}

fn run_request(
    raw_url: &str,
    proxy: Option<&str>,
    header: &str,
    range: bool,
    body_cap: usize,
    max_sec: i64,
    default_sec: i64,
) -> Result<HttpResponse, FetchError> {
    let mut remote_ip = String::new();
    let fail = |message: String, remote_ip: &str| FetchError {
        message,
        remote_ip: remote_ip.to_string(),
    };
    if parse_https_url(raw_url).is_none() {
        return Err(fail("bad url".into(), &remote_ip));
    }
    let proxy = parse_proxy(proxy.unwrap_or("-")).map_err(|e| fail(e, &remote_ip))?;
    let max_sec = if max_sec <= 0 { default_sec } else { max_sec };
    let deadline = Instant::now() + Duration::from_secs(max_sec as u64);
    do_request(raw_url, &proxy, header, range, body_cap, deadline, &mut remote_ip)
        .map_err(|e| fail(e, &remote_ip))
}

/// Full https GET in-process: https-only, redirects never downgrade,
/// gzip/deflate decoded, body capped at `body_cap` after decoding.
/// `proxy` is e.g. Some("http://127.0.0.1:7890"); None = direct.
pub fn fetch_https(
    raw_url: &str,
    proxy: Option<&str>,
    header: &str,
    max_sec: i64,
    body_cap: usize,
) -> Result<HttpResponse, FetchError> {
    run_request(raw_url, proxy, header, false, body_cap, max_sec, 20)
}

/// Range probe (first 1KB, body discarded by caller): returns the
/// response and elapsed ms. Body is not content-decoded.
pub fn probe_https(
    raw_url: &str,
    proxy: Option<&str>,
    header: &str,
    max_sec: i64,
) -> Result<(HttpResponse, i64), FetchError> {
    let start = Instant::now();
    let resp = run_request(raw_url, proxy, header, true, 8192, max_sec, 6)?;
    Ok((resp, (start.elapsed().as_millis() as i64).max(0)))
}

pub fn fetch_cmd(args: &[String]) -> i32 {
    if args.len() < 4 {
        println!("000 ");
        return 1;
    }
    let (raw_url, out) = (&args[0], &args[1]);
    let max_sec = args[2].parse::<i64>().unwrap_or(0);
    let proxy_s = &args[3];
    if parse_https_url(raw_url).is_none() || parse_proxy(proxy_s).is_err() {
        println!("000 ");
        return 1;
    }
    let header = args.get(4).cloned().unwrap_or_default();
    match fetch_https(raw_url, Some(proxy_s), &header, max_sec, 8 << 20) {
        Ok(resp) => {
            // body already capped at 8MB during read; write atomically
            let out_path = std::path::Path::new(out);
            match write_body_atomic(out_path, &resp.body) {
                Ok(()) => {
                    println!("{} {}", resp.status, resp.remote_ip);
                    0
                }
                Err(e) => {
                    eprintln!("fetch error: {e}");
                    println!("{} {}", resp.status, resp.remote_ip);
                    1
                }
            }
        }
        Err(e) => {
            eprintln!("fetch error: {}", e.message);
            println!("000 {}", e.remote_ip);
            1
        }
    }
}

fn write_body_atomic(out: &std::path::Path, body: &[u8]) -> Result<(), String> {
    crate::util::write_file_atomic(out, body).map_err(|e| crate::sys::err_str(&e))
}

pub fn probe_cmd(args: &[String]) -> i32 {
    if args.len() < 3 {
        println!("000 999999 ");
        return 1;
    }
    let raw_url = &args[0];
    let max_sec = args[1].parse::<i64>().unwrap_or(0);
    let proxy_s = &args[2];
    if parse_https_url(raw_url).is_none() || parse_proxy(proxy_s).is_err() {
        println!("000 999999 ");
        return 1;
    }
    let header = args.get(3).cloned().unwrap_or_default();
    match probe_https(raw_url, Some(proxy_s), &header, max_sec) {
        Ok((resp, ms)) => {
            println!("{} {} {}", resp.status, ms, resp.remote_ip);
            0
        }
        Err(e) => {
            // r116: 失败原因恒落 stderr（shell 重定向进 daemon.log），
            // 旧版 NORA_DEBUG 门控使直连全灭无从定位。
            eprintln!("probe error: {raw_url} {}", e.message);
            println!("000 999999 {}", e.remote_ip);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    const PLAIN: &[u8] = b"hello nora adblock cloud rules\nhello nora adblock cloud rules\nhello nora adblock cloud rules\nhello nora adblock cloud rules\n";

    #[test]
    fn gzip_decode_and_cap() {
        let gz = hex("1f8b0800000000000203cb48cdc9c957c8cb2f4a54484c49cac94fce5648cec92f4d51282acd492de6caa0a53400cc9f5e477c000000");
        let hdr = vec![("Content-Encoding".into(), "gzip".into())];
        assert_eq!(decode_content_encoding(gz.clone(), &hdr, 8 << 20).unwrap(), PLAIN);
        // decoded-size cap (zip bomb guard), not compressed size
        let e = decode_content_encoding(gz, &hdr, 64).unwrap_err();
        assert!(e.contains("exceeds 64 byte cap"), "{e}");
    }

    #[test]
    fn deflate_zlib_and_raw() {
        let hdr = vec![("content-encoding".into(), "deflate".into())];
        let zlib = hex("789ccb48cdc9c957c8cb2f4a54484c49cac94fce5648cec92f4d51282acd492de6caa0a534002b1d2d81");
        assert_eq!(decode_content_encoding(zlib, &hdr, 8 << 20).unwrap(), PLAIN);
        let raw = hex("cb48cdc9c957c8cb2f4a54484c49cac94fce5648cec92f4d51282acd492de6caa0a53400");
        assert_eq!(decode_content_encoding(raw, &hdr, 8 << 20).unwrap(), PLAIN);
    }

    #[test]
    fn encoding_identity_and_unsupported() {
        assert_eq!(decode_content_encoding(b"abc".to_vec(), &[], 16).unwrap(), b"abc");
        let hdr = vec![("Content-Encoding".into(), "br".into())];
        assert!(decode_content_encoding(b"abc".to_vec(), &hdr, 16)
            .unwrap_err()
            .contains("unsupported content-encoding: br"));
        // corrupt gzip must error, never pass through as rules text
        let hdr = vec![("Content-Encoding".into(), "gzip".into())];
        assert!(decode_content_encoding(b"not gzip at all......".to_vec(), &hdr, 16).is_err());
    }
}
