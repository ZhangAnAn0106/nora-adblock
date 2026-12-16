//! ECH IP 兜底判定缓存。移植 Go ipverdict.go 判定/学习逻辑 (落盘/文件
//! 重载属守护层): allow 否决优先, 学习条目优先于文件条目, 过期不判,
//! 共享 CDN 护栏 (>=3 不同普通后缀 -> allow 否决), 30min TTL, 20 万封顶。
//! 时间以 unix 秒传入, 判定路径无时钟读、无锁 (快照由调用方 Arc 交换;
//! 学习需 &mut, 守护层串行化)。
use crate::domain::normalize_domain;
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
pub fn ip_usable(ip: IpAddr) -> Option<IpAddr> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    let bad = ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
            }
        };
    (!bad).then_some(ip)
}

/// 末两段后缀 (共享护栏计数键)。
pub fn domain_suffix(name: &str) -> &str {
    let mut dots = name.rmatch_indices('.');
    match (dots.next(), dots.next()) {
        (Some(_), Some((i, _))) => &name[i + 1..],
        _ => name,
    }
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
    pub fn learn(&mut self, ip: IpAddr, domain: &str, blocked: bool, explicit_allow: bool, now: i64) {
        let Some(ip) = ip_usable(ip) else { return };
        let domain = normalize_domain(domain);
        if self.total() >= MAX_ENTRIES {
            self.cleanup(now);
        }
        if self.total() >= MAX_ENTRIES
            && !self.learned_block.contains_key(&ip)
            && !self.learned_allow.contains_key(&ip)
            && !self.seen.contains_key(&ip)
        {
            return;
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
            }
        } else if !blocked && !domain.is_empty() {
            if !self.seen.contains_key(&ip) && self.seen.len() >= SEEN_IP_CAP {
                return;
            }
            let sfx = Box::from(domain_suffix(&domain));
            let m = self.seen.entry(ip).or_insert_with(fx_map);
            if !m.contains_key(&sfx) && m.len() >= 8 {
                return;
            }
            m.retain(|_, t| now < *t);
            m.insert(sfx, exp);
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
                }
            }
        }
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
