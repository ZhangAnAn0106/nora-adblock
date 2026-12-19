//! ECH IP 兜底判定缓存。移植 Go ipverdict.go 判定/学习逻辑 (落盘/文件
//! 重载属守护层): allow 否决优先, 学习条目优先于文件条目, 过期不判,
//! 共享 CDN 护栏 (>=3 不同普通后缀 -> allow 否决), 30min TTL, 20 万封顶。
//! 时间以 unix 秒传入, 判定路径无时钟读、无锁 (快照由调用方 Arc 交换;
//! 学习需 &mut, 守护层串行化)。
use crate::domain::{normalize_domain, SHARED_SUFFIX_DENYLIST};
use crate::hash::{fx_map, FxMap};
use std::net::IpAddr;

pub const LEARN_TTL_SECS: i64 = 30 * 60;
pub const MAX_ENTRIES: usize = 200_000;
pub const SHARED_SUFFIXES: usize = 3;
const SEEN_IP_CAP: usize = 65_536;

#[derive(Clone)]
struct Entry {
    domain: Box<str>,
    exp: i64,
}

#[derive(Default, Clone)]
pub struct IpVerdictCache {
    file_block: FxMap<IpAddr, Entry>,
    file_allow: FxMap<IpAddr, i64>,
    learned_block: FxMap<IpAddr, Entry>,
    learned_allow: FxMap<IpAddr, Entry>,
    seen: FxMap<IpAddr, FxMap<Box<str>, i64>>,
    version: u64,
}

/// 可用 IP: 非未指定/回环/私网/链路本地/组播; v4-mapped 先 unmap。
/// r201: 与建表侧 is_bogus_ip 对齐 —— fake-ip(198.18/15)/CGNAT
/// (100.64/10)/文档段/240/4/2001:db8/64:ff9b 不学不查, 防假 IP
/// 在域名间复用串话误杀。
pub fn ip_usable(ip: IpAddr) -> Option<IpAddr> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    let bad = ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_private()
                    || v4.is_link_local()
                    || o[0] == 0
                    || o[0] >= 240
                    || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                    || (o[0] == 100 && (64..=127).contains(&o[1]))
                    || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                    || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                    || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                    || (o[0] == 192 && o[1] == 0 && o[2] == 0)
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                (s[0] & 0xfe00) == 0xfc00
                    || (s[0] & 0xffc0) == 0xfe80
                    || (s[0] == 0x2001 && s[1] == 0x0db8)
                    || (s[0] == 0x0064 && s[1] == 0xff9b)
                    || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
            }
        };
    (!bad).then_some(ip)
}

/// 共享护栏计数键: 末两段; 末两段是公共后缀/共享托管
/// (co.uk/com.cn/github.io/cloudfront.net 等) 时取末三段,
/// 否则不同租户全算一个后缀、否决永不触发 (r201)。
pub fn domain_suffix(name: &str) -> &str {
    let mut dots = name.rmatch_indices('.');
    let two = match (dots.next(), dots.next()) {
        (Some(_), Some((i, _))) => &name[i + 1..],
        _ => return name,
    };
    if SHARED_SUFFIX_DENYLIST.contains(&two) {
        if let Some((i, _)) = dots.next() {
            return &name[i + 1..];
        }
    }
    two
}

impl IpVerdictCache {
    pub fn new() -> Self {
        Self {
            file_block: fx_map(),
            file_allow: fx_map(),
            learned_block: fx_map(),
            learned_allow: fx_map(),
            seen: fx_map(),
            version: 0,
        }
    }
    fn total(&self) -> usize {
        self.file_block.len()
            + self.file_allow.len()
            + self.learned_block.len()
            + self.learned_allow.len()
    }
    /// ipcache.tsv 文件条目整表替换 (kind b/a + 过期)。
    pub fn set_file_entries(
        &mut self,
        block: impl IntoIterator<Item = (IpAddr, Box<str>, i64)>,
        allow: impl IntoIterator<Item = (IpAddr, i64)>,
    ) {
        self.file_block = block
            .into_iter()
            .filter_map(|(ip, d, exp)| ip_usable(ip).map(|ip| (ip, Entry { domain: d, exp })))
            .collect();
        self.file_allow = allow
            .into_iter()
            .filter_map(|(ip, exp)| ip_usable(ip).map(|ip| (ip, exp)))
            .collect();
    }
    /// 学习一条: blocked+域名 -> block; 明确放行 -> allow 否决;
    /// 普通域名 -> 共享计数, 满 3 后缀记空域 allow 否决。
    /// 剩余 TTL 过半不续期 (防每流滑动写盘)。
    /// r166: 学习是否无操作 (同条目且剩余 TTL 过半 / seen 后缀已记)。
    /// 守护层先读锁查此, 命中跳过写锁与版本 bump (每流学习是热路径)。
    pub fn learn_noop(&self, ip: IpAddr, domain: &str, blocked: bool, explicit_allow: bool, now: i64) -> bool {
        let Some(ip) = ip_usable(ip) else { return true };
        let domain = normalize_domain(domain);
        let fresh = |e: Option<&Entry>| {
            e.is_some_and(|e| &*e.domain == &*domain && e.exp - now >= LEARN_TTL_SECS / 2)
        };
        if blocked && !domain.is_empty() {
            return fresh(self.learned_block.get(&ip));
        }
        if !blocked && explicit_allow {
            return fresh(self.learned_allow.get(&ip));
        }
        if !blocked && !domain.is_empty() {
            if let Some(m) = self.seen.get(&ip) {
                if let Some(exp) = m.get(domain_suffix(&domain)) {
                    return *exp - now >= LEARN_TTL_SECS / 2;
                }
            }
            return false;
        }
        true
    }

    pub fn learn(&mut self, ip: IpAddr, domain: &str, blocked: bool, explicit_allow: bool, now: i64) -> bool {
        let Some(ip) = ip_usable(ip) else { return false };
        let domain = normalize_domain(domain);
        if self.total() >= MAX_ENTRIES {
            self.cleanup(now);
        }
        if self.total() >= MAX_ENTRIES
            && !self.learned_block.contains_key(&ip)
            && !self.learned_allow.contains_key(&ip)
            && !self.seen.contains_key(&ip)
        {
            return false;
        }
        let exp = now + LEARN_TTL_SECS;
        let refresh = |old: Option<&Entry>| {
            old.is_none_or(|e| &*e.domain != &*domain || e.exp - now < LEARN_TTL_SECS / 2)
        };
        if blocked && !domain.is_empty() {
            if refresh(self.learned_block.get(&ip)) {
                self.learned_block.insert(
                    ip,
                    Entry {
                        domain: domain.into_owned().into_boxed_str(),
                        exp,
                    },
                );
                return true;
            }
        } else if !blocked && explicit_allow {
            if refresh(self.learned_allow.get(&ip)) {
                self.learned_allow.insert(
                    ip,
                    Entry {
                        domain: domain.into_owned().into_boxed_str(),
                        exp,
                    },
                );
                return true;
            }
        } else if !blocked && !domain.is_empty() {
            if !self.seen.contains_key(&ip) && self.seen.len() >= SEEN_IP_CAP {
                return false;
            }
            let sfx = Box::from(domain_suffix(&domain));
            let m = self.seen.entry(ip).or_insert_with(fx_map);
            // r201: 先清过期再判满, 8 条全过期时新后缀不被堵。
            m.retain(|_, t| now < *t);
            if !m.contains_key(&sfx) && m.len() >= 8 {
                return false;
            }
            let changed = m.insert(sfx, exp).is_none_or(|old| exp - old >= LEARN_TTL_SECS / 2);
            if m.len() >= SHARED_SUFFIXES {
                let old = self.learned_allow.get(&ip);
                if old.is_none_or(|e| !e.domain.is_empty() || e.exp - now < LEARN_TTL_SECS / 2) {
                    self.learned_allow.insert(
                        ip,
                        Entry {
                            domain: Box::from(""),
                            exp,
                        },
                    );
                    return true;
                }
            }
            return changed;
        }
        false
    }
    pub fn learned_version(&self) -> u64 { self.version }
    pub fn bump_version(&mut self) { self.version = self.version.wrapping_add(1); }
    /// (is_block, ip, expire, domain) rows for persist.
    pub fn learned_entries(&self) -> Vec<(bool, IpAddr, i64, Box<str>)> {
        let mut out = Vec::with_capacity(self.learned_block.len() + self.learned_allow.len());
        for (ip, e) in &self.learned_block { out.push((true, *ip, e.exp, e.domain.clone())); }
        for (ip, e) in &self.learned_allow { out.push((false, *ip, e.exp, e.domain.clone())); }
        out
    }
    pub fn load_learned_entry(&mut self, is_block: bool, ip: IpAddr, exp: i64, domain: &str) {
        let Some(ip) = ip_usable(ip) else { return };
        let map = if is_block { &mut self.learned_block } else { &mut self.learned_allow };
        if map.get(&ip).is_none_or(|e| exp > e.exp) {
            map.insert(ip, Entry { domain: Box::from(domain), exp });
        }
    }
    pub fn learned_counts(&self) -> (usize, usize) {
        (self.learned_block.len(), self.learned_allow.len())
    }
    pub fn cleanup(&mut self, now: i64) {
        self.file_block.retain(|_, e| now < e.exp);
        self.file_allow.retain(|_, e| now < *e);
        self.learned_block.retain(|_, e| now < e.exp);
        self.learned_allow.retain(|_, e| now < e.exp);
        self.seen.retain(|_, m| {
            m.retain(|_, t| now < *t);
            !m.is_empty()
        });
    }
    /// 目的 IP 关联的已判定广告域。allow 否决 (文件/学习) 优先。
    pub fn lookup(&self, ip: IpAddr, now: i64) -> Option<&str> {
        let ip = ip_usable(ip)?;
        if self.file_allow.get(&ip).is_some_and(|e| now < *e) {
            return None;
        }
        if self.learned_allow.get(&ip).is_some_and(|e| now < e.exp) {
            return None;
        }
        if let Some(e) = self.learned_block.get(&ip) {
            if now < e.exp {
                return Some(&e.domain);
            }
        }
        match self.file_block.get(&ip) {
            Some(e) if now < e.exp => Some(&e.domain),
            _ => None,
        }
    }
    pub fn counts(&self) -> (usize, usize) {
        (
            self.file_block.len() + self.learned_block.len(),
            self.file_allow.len() + self.learned_allow.len(),
        )
    }
}

/// DoH CIDR 表校验 (doh.go validCIDR): 前缀下限 v4 /24, v6 /64;
/// 拒未指定/回环/链路本地/组播 (含 v4-mapped 形式); 私网允许。
pub fn valid_doh_cidr(s: &str, v6: bool) -> bool {
    let Some((addr, bits)) = s.split_once('/') else {
        return false;
    };
    let (Ok(ip), Ok(bits)) = (addr.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    // Go netip.ParsePrefix 拒前导零等; Rust parse 同样严格。另拒
    // 地址带 zone / 非规范位长在下面范围检查兜底。
    let unmapped = match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if unmapped.is_unspecified()
        || unmapped.is_loopback()
        || unmapped.is_multicast()
        || matches!(unmapped, IpAddr::V4(a) if a.is_link_local())
        || matches!(unmapped, IpAddr::V6(a) if (a.segments()[0] & 0xffc0) == 0xfe80)
    {
        return false;
    }
    if v6 {
        ip.is_ipv6() && (64..=128).contains(&bits)
    } else {
        ip.is_ipv4() && (24..=32).contains(&bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ip(s: &str) -> IpAddr { s.parse().unwrap() }
    #[test]
    fn usable_rejects_bogus() {
        for s in ["198.18.0.1","198.19.255.1","100.64.0.1","100.127.0.1",
                  "192.0.2.1","198.51.100.1","203.0.113.1","240.0.0.1",
                  "192.0.0.1","2001:db8::1","64:ff9b::1.2.3.4","10.0.0.1"] {
            assert!(ip_usable(ip(s)).is_none(), "{s}");
        }
        for s in ["1.2.3.4","223.5.5.5","100.63.0.1","100.128.0.1","2606:4700:4700::1111"] {
            assert!(ip_usable(ip(s)).is_some(), "{s}");
        }
    }
    #[test]
    fn suffix_public_suffix_three_labels() {
        assert_eq!(domain_suffix("a.example.co.uk"), "example.co.uk");
        assert_eq!(domain_suffix("x.other.co.uk"), "other.co.uk");
        assert_eq!(domain_suffix("a.b.example.com"), "example.com");
        assert_eq!(domain_suffix("example.com"), "example.com");
    }
    #[test]
    fn shared_veto_public_suffix_tenants() {
        let mut c = IpVerdictCache::new();
        let a = ip("1.2.3.4");
        c.learn(a, "ads.example.com", true, false, 1000);
        assert!(c.lookup(a, 1000).is_some());
        for d in ["www.a.co.uk", "www.b.co.uk", "www.c.co.uk"] {
            c.learn(a, d, false, false, 1000);
        }
        assert!(c.lookup(a, 1000).is_none(), "3 tenants veto");
    }
}
