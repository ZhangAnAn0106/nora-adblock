//! fetch/probe subcommands: own DNS pool + rustls HTTPS client.
//! Port of Go fetch.go/fetchdns.go semantics: https-only, redirects
//! never downgrade (max 5), 8MB cap, SelfMark on sockets, Android CAs
//! + Mozilla roots, EWMA/stagger upstream race, TTL cache, A+AAAA
//! grace, CNAME follow, TC->TCP, fake-ip filtering.
//! Proxy: http CONNECT and socks5 (shell passes http://127.0.0.1:7890);
//! https proxy unsupported (Go http.ProxyURL accepted it) — reported.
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
        if ewma[first] == 0.0 {
            Duration::from_millis(150)
        } else {
            Duration::from_millis((ewma[first] / 2.0).clamp(50.0, 300.0) as u64)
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

fn mark_socket_fd(fd: i32) {
    let _ = crate::sys::setsockopt_int(fd, crate::sys::SOL_SOCKET, crate::sys::SO_MARK, crate::rules::SELF_MARK as i32);
}

fn query_one(upstream: SocketAddr, host: &str, qtype: u16, timeout: Duration) -> Result<DnsAnswer, String> {
    let (query, id) = build_query(host, qtype).ok_or("bad host")?;
    let bind: SocketAddr = if upstream.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    {
        use std::os::unix::io::AsRawFd;
        mark_socket_fd(sock.as_raw_fd());
    }
    sock.connect(upstream).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    sock.send(&query).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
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
    let mut stream = TcpStream::connect_timeout(&upstream, timeout.max(Duration::from_millis(100)))
        .map_err(|e| e.to_string())?;
    {
        use std::os::unix::io::AsRawFd;
        mark_socket_fd(stream.as_raw_fd());
    }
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

fn race_once(pool: &Arc<Pool>, host: &str, qtype: u16, timeout: Duration) -> Result<DnsAnswer, String> {
    let order = pool.ordered();
    let (tx, rx) = std::sync::mpsc::channel::<Result<DnsAnswer, String>>();
    let mut started = 0usize;
    let mut last_err = "dns: no upstreams".to_string();
    let stagger = if order.is_empty() { Duration::ZERO } else { pool.stagger(order[0]) };
    let overall = Instant::now() + timeout + stagger * (order.len().saturating_sub(1) as u32);
    loop {
        if started < order.len() {
            let i = order[started];
            started += 1;
            let tx = tx.clone();
            let pool = pool.clone();
            let host = host.to_string();
            let upstream = pool.addrs[i];
            std::thread::spawn(move || {
                let t = Instant::now();
                let r = query_one(upstream, &host, qtype, timeout);
                pool.note(i, t.elapsed().as_secs_f64() * 1000.0, r.is_ok());
                let _ = tx.send(r);
            });
            if started == order.len() {
                // all started: wait for any success
                let remain = overall.saturating_duration_since(Instant::now());
                match rx.recv_timeout(remain.max(Duration::from_millis(1))) {
                    Ok(Ok(ans)) => return Ok(ans),
                    Ok(Err(e)) => {
                        last_err = e;
                        // keep waiting for others until overall
                        loop {
                            let remain = overall.saturating_duration_since(Instant::now());
                            if remain.is_zero() {
                                return Err(last_err);
                            }
                            match rx.recv_timeout(remain) {
                                Ok(Ok(ans)) => return Ok(ans),
                                Ok(Err(e)) => last_err = e,
                                Err(_) => return Err(last_err),
                            }
                        }
                    }
                    Err(_) => return Err(last_err),
                }
            }
        }
        // wait stagger or fast failure
        match rx.recv_timeout(stagger) {
            Ok(Ok(ans)) => return Ok(ans),
            Ok(Err(e)) => last_err = e, // fast failure: start next now
            Err(_) => {}                // stagger elapsed: start next
        }
        if Instant::now() >= overall {
            return Err(last_err);
        }
    }
}

fn query_family(pool: &Arc<Pool>, host: &str, qtype: u16) -> Result<DnsAnswer, String> {
    match race_once(pool, host, qtype, Duration::from_millis(1200)) {
        Ok(ans) => Ok(ans),
        Err(e1) => race_once(pool, host, qtype, Duration::from_millis(2500)).map_err(|_| e1),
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
    // A + AAAA parallel with 120ms grace
    let (tx, rx) = std::sync::mpsc::channel::<Result<DnsAnswer, String>>();
    for qtype in [1u16, 28] {
        let tx = tx.clone();
        let pool = pool.clone();
        let host = host.to_string();
        std::thread::spawn(move || {
            let _ = tx.send(query_family(&pool, &host, qtype));
        });
    }
    drop(tx);
    let mut addrs: Vec<IpAddr> = Vec::new();
    let mut cname: Option<String> = None;
    let mut ttl = 300u32;
    let mut got = 0;
    let mut last_err = String::new();
    while got < 2 {
        let wait = if got == 0 {
            Duration::from_secs(10)
        } else {
            Duration::from_millis(120)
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
                    match rx.recv_timeout(Duration::from_millis(120)) {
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
                last_err = e;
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
        return Err(if last_err.is_empty() {
            "dns: definitive empty answer".into()
        } else {
            last_err
        });
    }
    {
        let mut cache = pool.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() > 256 {
            cache.clear();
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
            std::thread::spawn(move || {
                let addr = SocketAddr::new(ip, port);
                let remain = deadline.saturating_duration_since(Instant::now());
                let r = TcpStream::connect_timeout(&addr, remain.max(Duration::from_millis(100)))
                    .map_err(|e| format!("dial tcp {addr}: {}", crate::sys::err_str(&e)));
                let _ = tx.send(r);
            });
        }
        let wait = if started < ips.len() {
            Duration::from_millis(200)
        } else {
            deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))
        };
        match rx.recv_timeout(wait) {
            Ok(Ok(stream)) => {
                use std::os::unix::io::AsRawFd;
                mark_socket_fd(stream.as_raw_fd());
                return Ok(stream);
            }
            Ok(Err(e)) => {
                last_err = e;
                if started >= ips.len() {
                    // wait remaining attempts briefly
                    let remain = deadline.saturating_duration_since(Instant::now());
                    if remain.is_zero() {
                        return Err(last_err);
                    }
                    match rx.recv_timeout(remain) {
                        Ok(Ok(stream)) => {
                            use std::os::unix::io::AsRawFd;
                            mark_socket_fd(stream.as_raw_fd());
                            return Ok(stream);
                        }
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
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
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
                    let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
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
                let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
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
            Err(e) => return Err(e.to_string()),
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
        if range {
            req.push_str("Range: bytes=0-1023\r\n");
        }
        req.push_str("Connection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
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
        return Ok(HttpResponse {
            status,
            headers,
            body,
            remote_ip: remote_ip.clone(),
        });
    }
    Err("too many redirects".into())
}

pub fn fetch_cmd(args: &[String]) -> i32 {
    if args.len() < 4 {
        println!("000 ");
        return 1;
    }
    let (raw_url, out) = (&args[0], &args[1]);
    let max_sec = args[2].parse::<i64>().unwrap_or(0);
    let max_sec = if max_sec <= 0 { 20 } else { max_sec };
    let proxy_s = &args[3];
    if parse_https_url(raw_url).is_none() {
        println!("000 ");
        return 1;
    }
    let proxy = match parse_proxy(proxy_s) {
        Ok(p) => p,
        Err(_) => {
            println!("000 ");
            return 1;
        }
    };
    let header = args.get(4).cloned().unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(max_sec as u64);
    let mut remote_ip = String::new();
    match do_request(raw_url, &proxy, &header, false, 8 << 20, deadline, &mut remote_ip) {
        Ok(resp) => {
            // body already capped at 8MB during read; write atomically
            let out_path = std::path::Path::new(out);
            match write_body_atomic(out_path, &resp.body) {
                Ok(()) => {
                    println!("{} {}", resp.status, remote_ip);
                    0
                }
                Err(e) => {
                    eprintln!("fetch error: {e}");
                    println!("{} {}", resp.status, remote_ip);
                    1
                }
            }
        }
        Err(e) => {
            eprintln!("fetch error: {e}");
            println!("000 {remote_ip}");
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
    let max_sec = if max_sec <= 0 { 6 } else { max_sec };
    let proxy_s = &args[2];
    if parse_https_url(raw_url).is_none() {
        println!("000 999999 ");
        return 1;
    }
    let proxy = match parse_proxy(proxy_s) {
        Ok(p) => p,
        Err(_) => {
            println!("000 999999 ");
            return 1;
        }
    };
    let header = args.get(3).cloned().unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(max_sec as u64);
    let mut remote_ip = String::new();
    let start = Instant::now();
    match do_request(raw_url, &proxy, &header, true, 8192, deadline, &mut remote_ip) {
        Ok(resp) => {
            let ms = start.elapsed().as_millis() as i64;
            println!("{} {} {}", resp.status, ms.max(0), remote_ip);
            0
        }
        Err(e) => {
            eprintln!("probe error: {e}");
            println!("000 999999 {remote_ip}");
            1
        }
    }
}
