// Domain lists, cache (ipcache.tsv), bogus filtering, list building,
// state rendering, atomic writes. Faithful port of the Go store.go.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

// ---------- IP helpers (Go netip semantics) ----------

/// Parse like Go netip.ParseAddr, then Unmap (v4-in-v6 -> v4).
/// A %zone suffix on IPv6 is accepted and dropped (Go keeps the
/// zone; nothing downstream here prints it back into the list,
/// and cache rendering of a zoned entry loses the zone — noted
/// in README as a known difference).
pub fn parse_addr_go(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    if let Some((addr, _zone)) = s.split_once('%') {
        // Go: zone only valid on IPv6.
        let ip: Ipv6Addr = addr.parse().ok()?;
        return Some(unmap(IpAddr::V6(ip)));
    }
    let ip: IpAddr = s.parse().ok()?;
    Some(unmap(ip))
}

pub fn unmap(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Format like Go netip.Addr.String (unmapped first).
pub fn format_ip(ip: IpAddr) -> String {
    match unmap(ip) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // Longest run of zero groups, at least 2, first wins ties.
            let (mut best, mut best_len) = (usize::MAX, 0usize);
            let (mut run, mut run_len) = (0usize, 0usize);
            for i in 0..8 {
                if seg[i] == 0 {
                    if run_len == 0 {
                        run = i;
                    }
                    run_len += 1;
                    if run_len > best_len {
                        best = run;
                        best_len = run_len;
                    }
                } else {
                    run_len = 0;
                }
            }
            if best_len < 2 {
                best = usize::MAX;
            }
            let mut out = String::new();
            let mut i = 0;
            while i < 8 {
                if i == best {
                    out.push_str("::");
                    i += best_len;
                    if i >= 8 {
                        break;
                    }
                } else {
                    if i > 0 && !out.ends_with(':') {
                        out.push(':');
                    }
                    out.push_str(&format!("{:x}", seg[i]));
                    i += 1;
                }
            }
            if out.is_empty() {
                out.push_str("::");
            }
            out
        }
    }
}

/// v4 before v6, numeric within family (Go netip.Addr.Compare).
pub fn compare_ips(a: IpAddr, b: IpAddr) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (unmap(a), unmap(b)) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets().cmp(&y.octets()),
        (IpAddr::V6(x), IpAddr::V6(y)) => x.octets().cmp(&y.octets()),
        (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
    }
}

// ---------- domain lists ----------

pub const BLOCK_FILES: [&str; 2] = ["blocklist.txt", "user_blocklist.txt"];
pub const ALLOW_FILES: [&str; 3] = [
    "whitelist.txt",
    "user_whitelist.txt",
    "safety_whitelist.txt",
];

#[derive(Default)]
pub struct DomainSets {
    pub block: HashSet<String>,
    pub allow: HashSet<String>,
    /// Allow-side wildcard patterns (fix54r7).
    pub allow_wild: Vec<String>,
    /// $important block domains ("!domain" in blocklist, fix54r46).
    pub important: HashSet<String>,
    pub skipped_wildcard: i64,
    pub files_missing: Vec<String>,
    wild_idx: WildIndex,
}

/// fix54r7: key-app bare domains never enter the IP table.
pub const PROTECTED_BARE_DOMAINS: [&str; 30] = [
    "gifshow.com", "ksapisrv.com", "kwaizt.com", "kuaishouzt.com",
    "wsukwai.com", "yximgs.com", "kuaishou.com", "kwai.com",
    "kwaishop.com", "kuaixiaodian.com", "k-dyn.com", "kwaicdn.com",
    "douyin.com", "snssdk.com", "toutiao.com", "byteimg.com",
    "bytedance.com", "qq.com", "wechat.com", "alipay.com",
    "taobao.com", "tmall.com", "jd.com", "pinduoduo.com",
    "yangkeduo.com", "bilibili.com", "bilivideo.com", "weibo.com",
    "weibo.cn", "baidu.com",
];

pub fn is_protected_bare_domain(name: &str) -> bool {
    PROTECTED_BARE_DOMAINS.contains(&normalize_domain(name).as_str())
}

/// fix54r46: shared-suffix bare entries never resolve into the table.
pub const SHARED_SUFFIX_BARE: [&str; 35] = [
    "cloudfront.net", "github.io", "gitlab.io", "googleapis.com",
    "googleusercontent.com", "amazonaws.com", "amazonaws.com.cn",
    "akamai.net", "akamaiedge.net", "akamaized.net", "edgesuite.net",
    "edgekey.net", "fastly.net", "azureedge.net", "azurefd.net",
    "cloudflare.net", "githubusercontent.com", "appspot.com",
    "firebaseapp.com", "web.app", "netlify.app", "vercel.app",
    "herokuapp.com", "s3.amazonaws.com", "com.cn", "net.cn",
    "org.cn", "gov.cn", "co.uk", "com.tw", "com.hk", "co.jp",
    "co.kr", "com.au", "com.br",
];

pub fn is_shared_suffix_bare(name: &str) -> bool {
    SHARED_SUFFIX_BARE.contains(&normalize_domain(name).as_str())
}

pub fn shared_suffix_bare_contains(name: &str) -> bool {
    SHARED_SUFFIX_BARE.contains(&name)
}

// --- wildcard matching (fix54r7 / r37 index) ---

#[derive(Clone)]
struct CompiledWild {
    raw: String,
    segs: Vec<String>,
    leading: bool,
    trailing: bool,
    bare: String, // "*.x" also matches "x"
}

fn compile_wild(pattern: &str) -> CompiledWild {
    CompiledWild {
        raw: pattern.to_string(),
        segs: pattern.split('*').map(|s| s.to_string()).collect(),
        leading: pattern.starts_with('*'),
        trailing: pattern.ends_with('*'),
        bare: pattern.strip_prefix("*.").unwrap_or("").to_string(),
    }
}

impl CompiledWild {
    fn matches(&self, domain: &str) -> bool {
        if self.raw.is_empty() || domain.is_empty() {
            return false;
        }
        if !self.bare.is_empty() && domain == self.bare {
            return true;
        }
        let segs = &self.segs;
        let mut pos = 0usize;
        let lo = 1usize;
        if !self.leading {
            if !domain.starts_with(&segs[0]) {
                return false;
            }
            pos = segs[0].len();
        }
        let mut hi = segs.len();
        let mut tail = "";
        if !self.trailing && hi > lo {
            tail = &segs[hi - 1];
            hi -= 1;
        }
        for seg in &segs[lo..hi] {
            if seg.is_empty() {
                continue;
            }
            match domain[pos..].find(seg.as_str()) {
                Some(i) => pos += i + seg.len(),
                None => return false,
            }
        }
        if !tail.is_empty() {
            if !domain.ends_with(tail) || domain.len() - tail.len() < pos {
                return false;
            }
        }
        true
    }
}

#[derive(Default)]
struct WildIndex {
    by_suffix: HashMap<String, Vec<CompiledWild>>,
    others: Vec<CompiledWild>,
}

fn build_wild_index(patterns: &[String]) -> WildIndex {
    let mut idx = WildIndex::default();
    for pat in patterns {
        let cw = compile_wild(pat);
        let last = cw.segs.last().cloned().unwrap_or_default();
        if last.starts_with('.') && last.len() > 3 {
            idx.by_suffix.entry(last[1..].to_string()).or_default().push(cw);
        } else {
            idx.others.push(cw);
        }
    }
    idx
}

impl WildIndex {
    fn matches(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }
        if self.others.iter().any(|cw| cw.matches(domain)) {
            return true;
        }
        let mut d = domain;
        loop {
            if let Some(list) = self.by_suffix.get(d) {
                if list.iter().any(|cw| cw.matches(domain)) {
                    return true;
                }
            }
            match d.find('.') {
                Some(i) => d = &d[i + 1..],
                None => return false,
            }
        }
    }
}

/// Single-pattern glob: '*' matches any run (incl. dots), whole
/// domain must match; "*.x" also matches bare "x". Both inputs
/// must already be lowercase-normalised. (Parity with Go; batch
/// checks go through WildIndex.)
#[allow(dead_code)]
pub fn match_allow_wildcard(pattern: &str, domain: &str) -> bool {
    compile_wild(pattern).matches(domain)
}

impl DomainSets {
    /// Covered by allow side: suffix match on plain entries
    /// (single-label entries like "com" never cover) or glob.
    pub fn allow_covered(&self, domain: &str) -> bool {
        let domain = normalize_domain(domain);
        if domain.is_empty() {
            return false;
        }
        let mut d = domain.as_str();
        while d.contains('.') {
            if self.allow.contains(d) {
                return true;
            }
            let i = d.find('.').unwrap();
            d = &d[i + 1..];
        }
        self.wild_idx.matches(&domain)
    }

    pub fn rebuild_wild_index(&mut self) {
        self.wild_idx = build_wild_index(&self.allow_wild);
    }
}

pub fn normalize_domain(s: &str) -> String {
    s.trim().to_lowercase().trim_end_matches('.').to_string()
}

/// Read lines like Go bufio.Scanner (1MiB max token; an over-long
/// line stops the scan silently, dropping it and the rest).
fn scan_lines<F: FnMut(&str)>(path: &Path, mut f: F) -> bool {
    // Returns false if the file could not be opened ("missing").
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut reader = BufReader::new(file);
    let mut buf: Vec<u8> = Vec::new();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {
                let mut line: &[u8] = &buf;
                if line.last() == Some(&b'\n') {
                    line = &line[..line.len() - 1];
                }
                if line.len() > 1024 * 1024 {
                    break; // scanner token-too-long: stop, drop rest
                }
                if line.last() == Some(&b'\r') {
                    line = &line[..line.len() - 1];
                }
                f(&String::from_utf8_lossy(line));
            }
            Err(_) => break,
        }
    }
    true
}

/// One list file into `set`. Returns (missing, wildcard_lines).
/// wild=None (block side): '*' lines counted skipped; wild=Some
/// (allow side): patterns kept and effective (fix54r7).
fn read_domain_file(
    path: &Path,
    set: &mut HashSet<String>,
    mut wild: Option<&mut Vec<String>>,
    mut imp: Option<&mut HashSet<String>>,
) -> (bool, i64) {
    let mut wildcards: i64 = 0;
    let opened = scan_lines(path, |raw| {
        let line = raw.strip_suffix('\r').unwrap_or(raw).trim();
        if line.is_empty() || line.starts_with('#') {
            return;
        }
        // fix54r46: "!domain" = $important; "! comment" stays a comment.
        let mut important = false;
        let mut line = line;
        if let Some(rest) = line.strip_prefix('!') {
            if rest.is_empty() || rest.contains([' ', '\t']) {
                return;
            }
            line = rest;
            important = true;
        }
        let field = match line.split_whitespace().next() {
            Some(f) => f,
            None => return,
        };
        if field.contains('*') {
            match wild.as_deref_mut() {
                None => {
                    wildcards += 1;
                }
                Some(w) => {
                    // Tolerate AdGuard syntax (||*-plat.wsukwai.com^).
                    let mut pat = field.to_lowercase();
                    for prefix in ["@@||", "||", "@@", "|"] {
                        if let Some(rest) = pat.strip_prefix(prefix) {
                            pat = rest.to_string();
                        }
                    }
                    if let Some(i) = pat.find('^') {
                        pat.truncate(i);
                    }
                    if let Some(i) = pat.find('$') {
                        pat.truncate(i);
                    }
                    let pat = pat.trim_end_matches('.').to_string();
                    if pat.is_empty() || !pat.contains('*') {
                        wildcards += 1;
                    } else {
                        w.push(pat);
                    }
                }
            }
            return;
        }
        let d = normalize_domain(field);
        if !d.is_empty() {
            if important {
                if let Some(imp) = imp.as_deref_mut() {
                    imp.insert(d.clone());
                }
            }
            set.insert(d);
        }
    });
    (!opened, wildcards)
}

/// r29: cloud lists live in the module dir data/, fallback data dir.
pub fn list_path(data_dir: &Path, name: &str) -> PathBuf {
    if matches!(name, "blocklist.txt" | "whitelist.txt" | "allow_wildcard.txt") {
        let ld = std::env::var("NORA_LIST_DIR")
            .unwrap_or_else(|_| "/data/adb/modules/nora_adblock/data".to_string());
        let p = Path::new(&ld).join(name);
        if p.exists() {
            return p;
        }
    }
    data_dir.join(name)
}

pub fn load_domains(data_dir: &Path) -> DomainSets {
    let mut ds = DomainSets::default();
    for name in BLOCK_FILES {
        // fix54r46: only the cloud blocklist carries $important.
        let (missing, wc) = if name == "blocklist.txt" {
            // Split borrows: block + important are distinct fields.
            let DomainSets { block, important, .. } = &mut ds;
            read_domain_file(&list_path(data_dir, name), block, None, Some(important))
        } else {
            read_domain_file(&list_path(data_dir, name), &mut ds.block, None, None)
        };
        ds.skipped_wildcard += wc;
        if missing {
            ds.files_missing.push(name.to_string());
        }
    }
    for name in ALLOW_FILES {
        let DomainSets { allow, allow_wild, .. } = &mut ds;
        let (missing, wc) =
            read_domain_file(&list_path(data_dir, name), allow, Some(allow_wild), None);
        ds.skipped_wildcard += wc;
        if missing {
            ds.files_missing.push(name.to_string());
        }
    }
    // fix55-taskB: cloud allow_wildcard.txt, optional, not in files_missing.
    {
        let DomainSets { allow, allow_wild, .. } = &mut ds;
        let (_, wc) = read_domain_file(
            &list_path(data_dir, "allow_wildcard.txt"),
            allow,
            Some(allow_wild),
            None,
        );
        ds.skipped_wildcard += wc;
    }
    // r41: per-app allow synced domains, optional file in data dir.
    {
        let DomainSets { allow, allow_wild, .. } = &mut ds;
        let (_, wc) = read_domain_file(
            &data_dir.join("app_allow_domains.txt"),
            allow,
            Some(allow_wild),
            None,
        );
        ds.skipped_wildcard += wc;
    }
    // Dedupe allow wildcards, keep order.
    if ds.allow_wild.len() > 1 {
        let mut seen = HashSet::new();
        ds.allow_wild.retain(|p| seen.insert(p.clone()));
    }
    ds.rebuild_wild_index();
    // fix54r7/r46: drop protected bare / shared-suffix bare /
    // allow-covered block domains ($important survives coverage).
    let doomed: Vec<String> = ds
        .block
        .iter()
        .filter(|d| {
            is_protected_bare_domain(d)
                || is_shared_suffix_bare(d)
                || (!ds.important.contains(*d) && ds.allow_covered(d))
        })
        .cloned()
        .collect();
    for d in doomed {
        ds.block.remove(&d);
        ds.important.remove(&d);
    }
    ds
}

pub fn sorted_keys(set: &HashSet<String>) -> Vec<String> {
    let mut out: Vec<String> = set.iter().cloned().collect();
    out.sort();
    out
}

// ---------- cache ipcache.tsv ----------

pub const CACHE_HEADER: &str =
    "# kind\tip\texpire_epoch\tdomain —— nora-ipblock 的解析缓存；过期条目会在下次刷新时清掉";
pub const LIST_HEADER: &str =
    "# family\tip —— 由 nora-ipblock 生成，adblock.sh 灌进集合；别手工编辑";

#[derive(Clone, Debug, PartialEq)]
pub struct CacheEntry {
    pub kind: u8, // b'b' block / b'a' allow
    pub ip: IpAddr,
    pub expire: i64,
    pub domain: String,
}

impl CacheEntry {
    /// Negative-cache marker (0.0.0.0 / ::): a hit marker only,
    /// NEVER emitted into ipblock.list.
    pub fn is_negative(&self) -> bool {
        self.ip.is_unspecified()
    }
}

#[derive(Default)]
pub struct Cache {
    pub entries: Vec<CacheEntry>,
    pub exists: bool,
    pub pruned: i64,
    pub stale: i64,
    pub loaded_at: i64,
}

/// fix54r46: stale grace 24h hard expiry.
pub const STALE_GRACE_SECONDS: i64 = 24 * 3600;

pub fn load_cache(data_dir: &Path, now_epoch: i64) -> Cache {
    let mut c = Cache { loaded_at: now_epoch, ..Default::default() };
    let mut best: HashMap<(u8, IpAddr, String), CacheEntry> = HashMap::new();
    let mut pruned: i64 = 0;
    let opened = scan_lines(&data_dir.join("ipcache.tsv"), |line| {
        if line.is_empty() || line.starts_with('#') {
            return;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 4 || (f[0] != "a" && f[0] != "b") {
            return;
        }
        let ip = match parse_addr_go(f[1].trim()) {
            Some(ip) => ip,
            None => return,
        };
        let expire: i64 = match crate::config::atoi(f[2].trim()) {
            Ok(v) => v,
            Err(_) => return,
        };
        let domain = normalize_domain(f[3]);
        if domain.is_empty() {
            return;
        }
        if expire <= now_epoch - STALE_GRACE_SECONDS {
            pruned += 1;
            return;
        }
        let e = CacheEntry { kind: f[0].as_bytes()[0], ip, expire, domain };
        let k = (e.kind, e.ip, e.domain.clone());
        match best.get(&k) {
            Some(old) if old.expire >= e.expire => {}
            _ => {
                best.insert(k, e);
            }
        }
    });
    if !opened {
        return c;
    }
    c.exists = true;
    c.pruned = pruned;
    for e in best.into_values() {
        if e.expire <= now_epoch {
            c.stale += 1;
        }
        c.entries.push(e);
    }
    c
}

impl Cache {
    pub fn is_stale_entry(&self, e: &CacheEntry) -> bool {
        self.loaded_at > 0 && e.expire <= self.loaded_at
    }

    /// (kind, domain) pairs with a fresh entry (negative counts).
    pub fn hit_set(&self) -> HashSet<(u8, String)> {
        let mut set = HashSet::with_capacity(self.entries.len());
        for e in &self.entries {
            if self.is_stale_entry(e) {
                continue;
            }
            set.insert((e.kind, e.domain.clone()));
        }
        set
    }

    pub fn counts(&self) -> (i64, i64, i64) {
        let mut blocked = 0i64;
        let mut allowed = 0i64;
        for e in &self.entries {
            if e.kind == b'b' {
                blocked += 1;
            } else {
                allowed += 1;
            }
        }
        (self.entries.len() as i64, blocked, allowed)
    }
}

pub fn render_cache(entries: &[CacheEntry]) -> String {
    let mut sorted: Vec<&CacheEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| compare_ips(a.ip, b.ip))
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.expire.cmp(&b.expire))
    });
    let mut sb = String::with_capacity(entries.len() * 48 + 128);
    sb.push_str(CACHE_HEADER);
    sb.push('\n');
    for e in sorted {
        sb.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            e.kind as char,
            format_ip(e.ip),
            e.expire,
            e.domain
        ));
    }
    sb
}

// ---------- bogus IP filtering ----------

/// (network octets, prefix bits, is_v6) — aligned with the script's
/// ipblk_is_bogus_ip / net_filter bogus() table.
const BOGUS_PREFIXES: &[(&str, u32)] = &[
    ("0.0.0.0", 8),
    ("10.0.0.0", 8),
    ("100.64.0.0", 10),
    ("127.0.0.0", 8),
    ("169.254.0.0", 16),
    ("172.16.0.0", 12),
    ("192.0.2.0", 24),
    ("192.168.0.0", 16),
    ("198.18.0.0", 15),
    ("198.51.100.0", 24),
    ("203.0.113.0", 24),
    ("224.0.0.0", 4),
    ("240.0.0.0", 4),
    ("::", 16),
    ("64:ff9b::", 96),
    ("64:ff9b:1::", 48),
    ("100::", 64),
    ("2001:db8::", 32),
    ("fc00::", 7),
    ("fe80::", 10),
    ("ff00::", 8),
];

fn prefix_contains(net: IpAddr, bits: u32, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            prefix_contains_u128(u32::from(n) as u128, u32::from(i) as u128, bits, 32)
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            prefix_contains_u128(u128::from(n), u128::from(i), bits, 128)
        }
        _ => false,
    }
}

fn prefix_contains_u128(net: u128, ip: u128, bits: u32, width: u32) -> bool {
    if bits == 0 {
        return true;
    }
    let shift = width - bits;
    (net >> shift) == (ip >> shift)
}

/// Bogus IPs never enter the list and are NOT counted in ips_vetoed.
/// They stay in the cache (script net_filter uses them to spot
/// fake-ip hijack).
pub fn is_bogus_ip(ip: IpAddr) -> bool {
    let ip = unmap(ip);
    if ip.is_unspecified() {
        return true;
    }
    BOGUS_PREFIXES.iter().any(|(net, bits)| {
        let net: IpAddr = net.parse().unwrap();
        prefix_contains(net, *bits, ip)
    })
}

// ---------- list building ----------

#[derive(Default)]
pub struct BuiltList {
    pub ips4: Vec<IpAddr>,
    pub ips6: Vec<IpAddr>,
    pub vetoed: i64,
}

pub fn build_list(entries: &[CacheEntry], ds: &DomainSets) -> BuiltList {
    let mut allow_ips: HashSet<IpAddr> = HashSet::new();
    let mut block_ips: HashSet<IpAddr> = HashSet::new();
    // r50: memoise per-domain guard verdict.
    let mut guarded: HashMap<&str, bool> = HashMap::new();
    for e in entries {
        if e.is_negative() {
            continue; // negative markers never enter the list
        }
        if e.kind == b'b' {
            let g = *guarded.entry(e.domain.as_str()).or_insert_with(|| {
                is_protected_bare_domain(&e.domain)
                    || is_shared_suffix_bare(&e.domain)
                    || (!ds.important.contains(&e.domain) && ds.allow_covered(&e.domain))
            });
            if g {
                continue;
            }
        }
        if e.kind == b'a' && ds.allow.contains(&e.domain) {
            allow_ips.insert(e.ip);
        } else if e.kind == b'b' && ds.block.contains(&e.domain) {
            block_ips.insert(e.ip);
        }
    }
    let mut out = BuiltList::default();
    for ip in block_ips {
        if is_bogus_ip(ip) {
            continue; // bogus: dropped, not vetoed
        }
        if allow_ips.contains(&ip) {
            out.vetoed += 1;
            continue;
        }
        if ip.is_ipv4() {
            out.ips4.push(ip);
        } else {
            out.ips6.push(ip);
        }
    }
    out.ips4.sort_by(|a, b| compare_ips(*a, *b));
    out.ips6.sort_by(|a, b| compare_ips(*a, *b));
    out
}

pub fn render_list(bl: &BuiltList) -> String {
    let mut sb = String::with_capacity((bl.ips4.len() + bl.ips6.len()) * 24 + 128);
    sb.push_str(LIST_HEADER);
    sb.push('\n');
    for ip in &bl.ips4 {
        sb.push_str(&format!("4\t{}\n", format_ip(*ip)));
    }
    for ip in &bl.ips6 {
        sb.push_str(&format!("6\t{}\n", format_ip(*ip)));
    }
    sb
}

// ---------- state ----------

#[derive(Default)]
pub struct State {
    pub last_run: String,
    pub last_epoch: i64,
    pub kind: String,
    pub ok: i64,
    pub note: String,
    pub upstream: String,
    pub interval_h: i64,
    pub ttl_min: i64,
    pub ttl_max: i64,
    pub domains_block: i64,
    pub domains_allow: i64,
    pub skipped_wildcard: i64,
    pub queried: i64,
    pub query_ok: i64,
    pub query_fail: i64,
    pub fail_domains: i64,
    pub fail_nodata: i64,
    pub fail_examples: String,
    pub files_missing: String,
    pub cache_total: i64,
    pub cache_blocked: i64,
    pub cache_allowed: i64,
    pub cache_pruned: i64,
    pub ips4: i64,
    pub ips6: i64,
    pub ips_vetoed: i64,
    pub budget_s: i64,
    pub elapsed_ms: i64,
    pub stale_kept: i64,
    pub skipped_shared: i64,
}

impl State {
    /// Field order exactly as the original (skipped_shared last, r49).
    pub fn render(&self) -> String {
        format!(
            "last_run={}\nlast_epoch={}\nkind={}\nok={}\nnote={}\nupstream={}\n\
             interval_h={}\nttl_min={}\nttl_max={}\ndomains_block={}\n\
             domains_allow={}\nskipped_wildcard={}\nqueried={}\nquery_ok={}\n\
             query_fail={}\nfail_domains={}\nfail_nodata={}\nfail_examples={}\n\
             files_missing={}\ncache_total={}\ncache_blocked={}\n\
             cache_allowed={}\ncache_pruned={}\nips4={}\nips6={}\n\
             ips_vetoed={}\nbudget_s={}\nelapsed_ms={}\nstale_kept={}\n\
             skipped_shared={}\n",
            self.last_run,
            self.last_epoch,
            self.kind,
            self.ok,
            self.note,
            self.upstream,
            self.interval_h,
            self.ttl_min,
            self.ttl_max,
            self.domains_block,
            self.domains_allow,
            self.skipped_wildcard,
            self.queried,
            self.query_ok,
            self.query_fail,
            self.fail_domains,
            self.fail_nodata,
            self.fail_examples,
            self.files_missing,
            self.cache_total,
            self.cache_blocked,
            self.cache_allowed,
            self.cache_pruned,
            self.ips4,
            self.ips6,
            self.ips_vetoed,
            self.budget_s,
            self.elapsed_ms,
            self.stale_kept,
            self.skipped_shared,
        )
    }
}

// ---------- atomic write ----------

/// Same-directory temp file (O_EXCL) + fsync + rename, mode 0644.
/// Rename replaces a symlink itself rather than following it.
pub fn write_file_atomic(dir: &Path, name: &str, content: &str) -> std::io::Result<()> {
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..16 {
        let tmp_path = dir.join(format!(".nora-ipblock-{}", random_suffix()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(mut tmp) => {
                let result = (|| -> std::io::Result<()> {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        tmp.set_permissions(std::fs::Permissions::from_mode(0o644))?;
                    }
                    tmp.write_all(content.as_bytes())?;
                    tmp.sync_all()?;
                    drop(tmp);
                    std::fs::rename(&tmp_path, dir.join(name))
                })();
                match result {
                    Ok(()) => {
                        // Directory fsync, best effort (power-loss durability).
                        if let Ok(d) = std::fs::File::open(dir) {
                            let _ = d.sync_all();
                        }
                        return Ok(());
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err(e);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp name collision")))
}

fn random_suffix() -> String {
    let mut b = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut b).is_ok() {
            return b.iter().map(|x| format!("{:02x}", x)).collect();
        }
    }
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64) << 32;
    format!("{:016x}", n)
}

// Keep Ipv4Addr import used on all cfgs.
#[allow(dead_code)]
fn _t(_: Ipv4Addr) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: u8, ip: &str, domain: &str) -> CacheEntry {
        CacheEntry {
            kind,
            ip: parse_addr_go(ip).unwrap(),
            expire: 9999999999,
            domain: domain.to_string(),
        }
    }

    #[test]
    fn format_ip_go_style() {
        assert_eq!(format_ip(parse_addr_go("1.2.3.4").unwrap()), "1.2.3.4");
        assert_eq!(format_ip(parse_addr_go("::").unwrap()), "::");
        assert_eq!(format_ip(parse_addr_go("::1").unwrap()), "::1");
        assert_eq!(
            format_ip(parse_addr_go("2606:4700:4700::1111").unwrap()),
            "2606:4700:4700::1111"
        );
        // Single zero group is not compressed (Go netip).
        assert_eq!(
            format_ip(parse_addr_go("2001:db8:0:1:1:1:1:1").unwrap()),
            "2001:db8:0:1:1:1:1:1"
        );
        // v4-in-v6 unmaps.
        assert_eq!(
            format_ip(parse_addr_go("::ffff:1.2.3.4").unwrap()),
            "1.2.3.4"
        );
        assert_eq!(
            format_ip(parse_addr_go("2001:0:0:1:0:0:0:1").unwrap()),
            "2001:0:0:1::1"
        );
    }

    #[test]
    fn bogus_table() {
        for ip in [
            "0.0.0.0", "10.1.2.3", "100.64.1.1", "127.0.0.1",
            "169.254.1.1", "172.16.0.1", "172.31.255.1", "192.0.2.1",
            "192.168.1.1", "198.18.0.1", "198.19.255.1", "198.51.100.1",
            "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "::", "::1", "64:ff9b::1.2.3.4", "64:ff9b:1::1", "100::1",
            "2001:db8::1", "fd00::1", "fe80::1", "ff02::1",
        ] {
            assert!(is_bogus_ip(parse_addr_go(ip).unwrap()), "{ip} bogus");
        }
        for ip in [
            "1.2.3.4", "8.8.8.8", "100.63.255.1", "100.128.0.1",
            "172.32.0.1", "198.20.0.1", "223.5.5.5",
            "2606:4700:4700::1111", "2001:4860:4860::8888",
        ] {
            assert!(!is_bogus_ip(parse_addr_go(ip).unwrap()), "{ip} clean");
        }
    }

    #[test]
    fn negative_and_bogus_never_in_list_veto_counts_only_allow() {
        let mut ds = DomainSets::default();
        ds.block.insert("ads.example.com".into());
        ds.block.insert("neg.example.com".into());
        ds.allow.insert("good.example.com".into());
        let entries = vec![
            entry(b'b', "45.33.32.5", "ads.example.com"),
            entry(b'b', "45.33.32.6", "ads.example.com"),
            entry(b'b', "0.0.0.0", "neg.example.com"), // negative marker
            entry(b'b', "::", "neg.example.com"),
            entry(b'b', "198.18.0.9", "ads.example.com"), // bogus fake-ip
            entry(b'b', "10.0.0.9", "ads.example.com"),   // bogus private
            entry(b'a', "45.33.32.6", "good.example.com"), // veto one
            entry(b'a', "198.18.0.9", "good.example.com"), // bogus+allow: not veto
        ];
        let bl = build_list(&entries, &ds);
        assert_eq!(bl.ips4.len(), 1);
        assert_eq!(format_ip(bl.ips4[0]), "45.33.32.5");
        assert!(bl.ips6.is_empty());
        assert_eq!(bl.vetoed, 1);
    }

    #[test]
    fn wildcard_and_coverage() {
        assert!(match_allow_wildcard("*-plat.wsukwai.com", "x-plat.wsukwai.com"));
        assert!(match_allow_wildcard("*.example.com", "example.com"));
        assert!(match_allow_wildcard("*.example.com", "a.b.example.com"));
        assert!(!match_allow_wildcard("*.example.com", "badexample.com"));
        assert!(match_allow_wildcard("*snssdk*", "api.snssdk.com"));
        let mut ds = DomainSets::default();
        ds.allow.insert("example.com".into());
        ds.allow.insert("com".into());
        assert!(ds.allow_covered("a.example.com"));
        assert!(ds.allow_covered("example.com"));
        assert!(!ds.allow_covered("other.com")); // single-label never covers
    }

    #[test]
    fn atomic_write_replaces_symlink_and_mode() {
        let d = std::env::temp_dir().join(format!("nora-ipblock-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("target"), "old").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(d.join("target"), d.join("ipblock.list")).unwrap();
        write_file_atomic(&d, "ipblock.list", "new\n").unwrap();
        assert_eq!(std::fs::read_to_string(d.join("ipblock.list")).unwrap(), "new\n");
        assert_eq!(std::fs::read_to_string(d.join("target")).unwrap(), "old");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join("ipblock.list")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o644);
        }
        // No temp litter.
        let names: Vec<_> = std::fs::read_dir(&d).unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        assert!(!names.iter().any(|n| n.starts_with(".nora-ipblock-")), "{names:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
