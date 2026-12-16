//! 通配 glob 集。移植 Go list.go WildcardSet: "*": 任意串 (含点), 整域匹配;
//! 前导 "*." 亦命中裸域。索引: 尾部字面后缀桶 + 最长字面段 4-gram 桶 + others。
//! 内存: 模式只存一份 Box<str>, 段以 (off,len) 引用, 无 Vec<String> 分配。
use crate::domain::{normalize_domain, PROTECTED_BARE_DOMAINS};
use crate::hash::{fx_map, FxMap};

pub const COMMON_TLDS: &[&str] = &[
    "app", "arpa", "asia", "audio", "biz", "blog", "cc", "click", "cloud",
    "club", "cn", "com", "company", "corp", "dev", "digital", "download",
    "edu", "fun", "game", "games", "global", "gov", "group", "home", "host",
    "icu", "info", "int", "internal", "io", "lan", "link", "live", "local",
    "lol", "mail", "me", "media", "mil", "mobi", "name", "net", "network",
    "news", "online", "onion", "org", "photo", "pics", "play", "press", "pro",
    "run", "shop", "site", "space", "store", "stream", "systems", "tech",
    "today", "top", "tv", "video", "vip", "wang", "website", "wiki", "work",
    "world", "xin", "xyz", "zone",
];

/// 去 AdGuard 语法 (||/@@||/| 前缀, ^/$ 后缀), 小写; 非域名 glob -> None。
pub fn normalize_wildcard(s: &str) -> Option<String> {
    let mut s = s.trim().to_ascii_lowercase();
    for p in ["@@||", "||", "@@", "|"] {
        if let Some(r) = s.strip_prefix(p) {
            s = r.to_owned();
            break;
        }
    }
    if let Some(i) = s.find(['^', '$']) {
        s.truncate(i);
    }
    let s = s.trim().trim_end_matches('.');
    if s.contains('/') || !valid_wildcard_pattern(s) {
        return None;
    }
    Some(s.to_owned())
}

/// 防毒通配全网封: charset [a-z0-9.*-], 长<=253, 最长字面段>=3,
/// 且有具体标签 (多标签: 一个 >=3 且非通用 TLD; 单标签: >=4 且非 TLD)。
/// "*com*"/"*.com"/"*a*" 拒; "*snssdk*"/"ads*.example.com" 收。
pub fn valid_wildcard_pattern(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let mut has_alnum = false;
    for c in s.bytes() {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'*')) {
            return false;
        }
        has_alnum |= c.is_ascii_alphanumeric();
    }
    if !has_alnum || s.split('*').map(|g| g.len()).max().unwrap_or(0) < 3 {
        return false;
    }
    // Go: 先删全部 '*' 再切点 ("*a*b.com" 标签为 "ab","com")。
    let joined: String = s.chars().filter(|&c| c != '*').collect();
    let labels: Vec<&str> = joined.split('.').filter(|l| !l.is_empty()).collect();
    match labels.len() {
        0 => false,
        1 => labels[0].len() >= 4 && !COMMON_TLDS.contains(&labels[0]),
        _ => labels
            .iter()
            .any(|l| l.len() >= 3 && !COMMON_TLDS.contains(l)),
    }
}

#[derive(Clone)]
struct Pattern {
    raw: Box<str>,
    /// '*' 切分的段 (off,len), 指向 raw。
    segs: Box<[(u16, u16)]>,
    /// 最长字面段 (off,len); 命中必含此串。
    req: (u16, u16),
    leading_star: bool,
    trailing_star: bool,
    /// "*.x" 亦命中 "x": bare 起始偏移, 0 = 无。
    bare_off: u16,
}

impl Pattern {
    fn compile(raw: &str) -> Self {
        let mut segs = Vec::new();
        let mut start = 0usize;
        for (i, c) in raw.bytes().enumerate() {
            if c == b'*' {
                segs.push((start as u16, (i - start) as u16));
                start = i + 1;
            }
        }
        segs.push((start as u16, (raw.len() - start) as u16));
        let req = *segs.iter().max_by_key(|s| s.1).unwrap();
        Self {
            leading_star: raw.starts_with('*'),
            trailing_star: raw.ends_with('*'),
            bare_off: if raw.starts_with("*.") { 2 } else { 0 },
            raw: Box::from(raw),
            segs: segs.into_boxed_slice(),
            req,
        }
    }
    #[inline]
    fn seg(&self, i: usize) -> &str {
        let (o, l) = self.segs[i];
        &self.raw[o as usize..(o + l) as usize]
    }
    /// domain 须已归一。
    fn matches(&self, domain: &str) -> bool {
        if domain.is_empty() || self.raw.is_empty() {
            return false;
        }
        if !self.leading_star && !self.trailing_star && self.segs.len() == 1 {
            return domain == &*self.raw;
        }
        if self.bare_off > 0 && domain == &self.raw[self.bare_off as usize..] {
            return true;
        }
        let (ro, rl) = self.req;
        if rl > 0 && !domain.contains(&self.raw[ro as usize..(ro + rl) as usize]) {
            return false;
        }
        let mut pos = 0usize;
        let lo = 1usize;
        if !self.leading_star {
            let first = self.seg(0);
            if !domain.starts_with(first) {
                return false;
            }
            pos = first.len();
        }
        let mut hi = self.segs.len();
        let mut trailing = "";
        if !self.trailing_star && hi > lo {
            trailing = self.seg(hi - 1);
            hi -= 1;
        }
        for i in lo..hi {
            let seg = self.seg(i);
            if seg.is_empty() {
                continue;
            }
            match domain[pos..].find(seg) {
                Some(j) => pos += j + seg.len(),
                None => return false,
            }
        }
        if !trailing.is_empty() {
            if !domain.ends_with(trailing) || domain.len() - trailing.len() < pos {
                return false;
            }
        }
        true
    }
}

/// 原始模式串对域名的 glob 匹配 (测试/单条用)。
pub fn match_wildcard(pattern: &str, domain: &str) -> bool {
    let domain = normalize_domain(domain);
    let pattern = pattern.trim().to_ascii_lowercase();
    if domain.is_empty() || pattern.is_empty() {
        return false;
    }
    Pattern::compile(&pattern).matches(&domain)
}

/// fix54r46: 通配是否等效整域封保护域 (同时命中裸域与任意子域)。
pub fn wildcard_equivalent_protected(pattern: &str) -> bool {
    if pattern.is_empty() || !pattern.contains('*') {
        return false;
    }
    let wp = Pattern::compile(pattern);
    PROTECTED_BARE_DOMAINS
        .iter()
        .any(|dom| wp.matches(dom) && wp.matches(&format!("x.{dom}")))
}

#[inline]
fn gram_key(s: &[u8]) -> u32 {
    u32::from_be_bytes([s[0], s[1], s[2], s[3]])
}

#[derive(Default, Clone)]
pub struct WildcardSet {
    len: usize,
    by_suffix: FxMap<Box<str>, Vec<Pattern>>,
    by_gram: FxMap<u32, Vec<Pattern>>,
    others: Vec<Pattern>,
}

impl WildcardSet {
    pub fn new() -> Self {
        Self {
            len: 0,
            by_suffix: fx_map(),
            by_gram: fx_map(),
            others: Vec::new(),
        }
    }
    pub fn add(&mut self, pattern: &str) {
        let Some(pattern) = normalize_wildcard(pattern) else {
            return;
        };
        if !pattern.contains('*') {
            return;
        }
        let wp = Pattern::compile(&pattern);
        self.len += 1;
        let last = wp.seg(wp.segs.len() - 1).to_owned();
        if last.starts_with('.') && last.len() > 3 && !last[1..].contains('*') {
            self.by_suffix
                .entry(Box::from(&last[1..]))
                .or_default()
                .push(wp);
        } else if wp.req.1 >= 4 {
            let (o, _) = wp.req;
            let g = gram_key(&wp.raw.as_bytes()[o as usize..]);
            self.by_gram.entry(g).or_default().push(wp);
        } else {
            self.others.push(wp);
        }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn matches(&self, name: &str) -> bool {
        self.match_norm(&normalize_domain(name))
    }
    pub fn match_norm(&self, name: &str) -> bool {
        if name.is_empty() || self.len == 0 {
            return false;
        }
        if !self.by_suffix.is_empty() {
            let mut n = name;
            loop {
                if let Some(bucket) = self.by_suffix.get(n) {
                    if bucket.iter().any(|p| p.matches(name)) {
                        return true;
                    }
                }
                match n.find('.') {
                    Some(i) => n = &n[i + 1..],
                    None => break,
                }
            }
        }
        if self.others.iter().any(|p| p.matches(name)) {
            return true;
        }
        let b = name.as_bytes();
        if !self.by_gram.is_empty() && b.len() >= 4 {
            let mut seen = [0u32; 16];
            let mut n_seen = 0usize;
            for i in 0..=b.len() - 4 {
                let g = gram_key(&b[i..]);
                if seen[..n_seen].contains(&g) {
                    continue;
                }
                if n_seen < seen.len() {
                    seen[n_seen] = g;
                    n_seen += 1;
                }
                if let Some(bucket) = self.by_gram.get(&g) {
                    if bucket.iter().any(|p| p.matches(name)) {
                        return true;
                    }
                }
            }
        }
        false
    }
}
