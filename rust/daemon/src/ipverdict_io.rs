//! IP verdict cache IO: ipcache.tsv reload + ipverdict_learn.tsv persist,
//! port of Go ipverdict.go IO half. Judging/learning in engine crate.
use crate::util::{stat_sig, FileSig};
use nora_adblock_engine::ipverdict::{ip_usable, IpVerdictCache, MAX_ENTRIES};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

pub const IP_VERDICT_LEARN_FILE: &str = "ipverdict_learn.tsv";

struct Inner {
    cache: IpVerdictCache,
    sig: FileSig,
    dir: PathBuf,
    persisted_version: u64,
    last_persist: i64,
}

pub struct IpVerdictStore {
    inner: RwLock<Inner>,
    /// r220 IP 查表快: lookup memo (含负结果), 30s TTL。
    /// 学习/重载/清理即失效对应条目, 不产生陈旧判定:
    /// learn/learn_many 删该 IP, reload/cleanup 清全表。
    memo: RwLock<nora_adblock_engine::hash::FxMap<IpAddr, (Option<std::sync::Arc<str>>, i64)>>,
}

pub fn parse_ipcache_verdicts(
    text: &str,
    now: i64,
) -> (nora_adblock_engine::hash::FxMap<IpAddr, (Box<str>, i64)>, nora_adblock_engine::hash::FxMap<IpAddr, i64>) {
    // r220: FxMap+逐字段迭代 (旧版 SipHash+每行 Vec 收集,
    // 20 万行重载时维护线程被拖)。
    let mut block = nora_adblock_engine::hash::fx_map();
    let mut allow = nora_adblock_engine::hash::fx_map();
    for line in text.lines() {
        if block.len() + allow.len() >= MAX_ENTRIES {
            break;
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.split('\t');
        let (Some(kind), Some(ip_s), Some(exp_s), Some(dom_s)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        if kind != "a" && kind != "b" {
            continue;
        }
        let Ok(ip) = ip_s.trim().parse::<IpAddr>() else { continue };
        let Some(ip) = ip_usable(ip) else { continue };
        let Ok(expire) = exp_s.trim().parse::<i64>() else { continue };
        if expire <= now {
            continue;
        }
        let domain = nora_adblock_engine::domain::normalize_domain(dom_s).into_owned();
        if domain.is_empty() || (domain == "-" && kind != "a") {
            continue;
        }
        if kind == "a" {
            let e = allow.entry(ip).or_insert(expire);
            if expire > *e {
                *e = expire;
            }
            continue;
        }
        match block.get(&ip) {
            Some((_, old)) if *old >= expire => {}
            _ => {
                block.insert(ip, (domain.into_boxed_str(), expire));
            }
        }
    }
    (block, allow)
}

impl IpVerdictStore {
    pub fn new() -> Self {
        IpVerdictStore {
            memo: RwLock::new(nora_adblock_engine::hash::fx_map()),
            inner: RwLock::new(Inner {
                cache: IpVerdictCache::new(),
                sig: FileSig::default(),
                dir: PathBuf::new(),
                persisted_version: 0,
                last_persist: 0,
            }),
        }
    }

    pub fn lookup(&self, ip: IpAddr, now: i64) -> Option<String> {
        // r220: memo 命中一次 Fx 查表 (旧版四表查+String 克隆);
        // 未命中走原四表并回填。Arc<str> 克隆零分配。
        if let Some(ip) = ip_usable(ip) {
            let g = self.memo.read().unwrap_or_else(|e| e.into_inner());
            if let Some((v, exp)) = g.get(&ip) {
                if now < *exp {
                    return v.as_ref().map(|s| s.to_string());
                }
            }
        }
        let out = {
            let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
            g.cache.lookup(ip, now).map(|s| std::sync::Arc::<str>::from(s))
        };
        if let Some(ip) = ip_usable(ip) {
            let mut g = self.memo.write().unwrap_or_else(|e| e.into_inner());
            if g.len() >= 8192 && !g.contains_key(&ip) {
                g.retain(|_, (_, exp)| now < *exp);
                if g.len() >= 8192 {
                    let keys: Vec<IpAddr> = g.keys().take(1024).copied().collect();
                    for k in keys { g.remove(&k); }
                }
            }
            g.insert(ip, (out.clone(), now + 30));
        }
        out.map(|s| s.to_string())
    }

    fn memo_invalidate(&self, ips: &[IpAddr]) {
        let mut g = self.memo.write().unwrap_or_else(|e| e.into_inner());
        for ip in ips {
            if let Some(ip) = ip_usable(*ip) {
                g.remove(&ip);
            }
        }
    }

    pub fn learn(&self, ip: IpAddr, domain: &str, blocked: bool, explicit_allow: bool, now: i64) {
        // r166: 同条目重复学习先读锁判 noop, 跳过写锁+落盘版本 bump
        {
            let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if g.cache.learn_noop(ip, domain, blocked, explicit_allow, now) {
                return;
            }
        }
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if g.cache.learn(ip, domain, blocked, explicit_allow, now) {
            g.cache.bump_version();
        }
        drop(g);
        self.memo_invalidate(&[ip]);
    }

    /// DNS 响应多地址同域学习: 一把写锁、一次 bump。
    pub fn learn_many(&self, ips: &[IpAddr], domain: &str, blocked: bool, explicit_allow: bool, now: i64) {
        if ips.is_empty() {
            return;
        }
        {
            let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if ips.iter().all(|ip| g.cache.learn_noop(*ip, domain, blocked, explicit_allow, now)) {
                return;
            }
        }
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        for ip in ips {
            changed |= g.cache.learn(*ip, domain, blocked, explicit_allow, now);
        }
        if changed {
            g.cache.bump_version();
        }
        drop(g);
        self.memo_invalidate(ips);
    }

    pub fn counts(&self) -> (usize, usize) {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).cache.counts()
    }

    pub fn cleanup(&self, now: i64) {
        self.memo.write().unwrap_or_else(|e| e.into_inner()).clear();
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let before = g.cache.counts();
        g.cache.cleanup(now);
        if g.cache.counts() != before {
            g.cache.bump_version();
        }
    }

    pub fn reload_if_changed(&self, dir: &Path, now: i64) -> bool {
        let path = dir.join("ipcache.tsv");
        let sig = stat_sig(&path);
        {
            let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if (sig.exists && sig.equal(&g.sig)) || !sig.exists {
                return false;
            }
        }
        let Ok(raw) = std::fs::read(&path) else { return false };
        let (mut block, mut allow) =
            parse_ipcache_verdicts(&String::from_utf8_lossy(&raw), now);
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let (lb, la) = g.cache.learned_counts();
        while block.len() + allow.len() + lb + la > MAX_ENTRIES {
            if let Some(ip) = allow.keys().next().copied() {
                allow.remove(&ip);
            } else if let Some(ip) = block.keys().next().copied() {
                block.remove(&ip);
            } else {
                break;
            }
        }
        self.memo.write().unwrap_or_else(|e| e.into_inner()).clear();
        g.cache.set_file_entries(
            block.into_iter().map(|(ip, (d, exp))| (ip, d, exp)),
            allow.into_iter(),
        );
        g.sig = sig;
        true
    }

    pub fn load_learned(&self, dir: &Path, now: i64) {
        {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            g.dir = dir.to_path_buf();
        }
        let Ok(raw) = std::fs::read(dir.join(IP_VERDICT_LEARN_FILE)) else { return };
        let (block, allow) = parse_ipcache_verdicts(&String::from_utf8_lossy(&raw), now);
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        for (ip, (domain, exp)) in block {
            g.cache.load_learned_entry(true, ip, exp, &domain);
        }
        for (ip, exp) in allow {
            // Go loadLearned drops allow domain (exp only).
            g.cache.load_learned_entry(false, ip, exp, "");
        }
        g.persisted_version = g.cache.learned_version();
    }

    pub fn persist_if_due(&self, now: i64, force: bool) {
        let (dir, rows, version) = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            if g.dir.as_os_str().is_empty()
                || g.cache.learned_version() == g.persisted_version
                || (!force && now - g.last_persist < 30)
            {
                return;
            }
            g.cache.cleanup(now);
            let rows = g.cache.learned_entries();
            let version = g.cache.learned_version();
            g.last_persist = now;
            (g.dir.clone(), rows, version)
        };
        let mut rows = rows;
        rows.sort_by(|a, b| {
            let ka = if a.0 { "b" } else { "a" };
            let kb = if b.0 { "b" } else { "a" };
            ka.cmp(kb).then_with(|| ip_cmp(a.1, b.1))
        });
        let mut sb = String::from("# nora-adblockd ECH IP verdict learned entries (r44)\n");
        for (is_block, ip, exp, domain) in &rows {
            let domain = if domain.is_empty() { "-" } else { domain.as_ref() };
            sb.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                if *is_block { "b" } else { "a" },
                ip,
                exp,
                domain
            ));
        }
        match crate::util::write_file_atomic(&dir.join(IP_VERDICT_LEARN_FILE), sb.as_bytes()) {
            Ok(()) => {
                let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
                g.persisted_version = version;
            }
            Err(_) => {
                // write failed: version stays unpersisted, retry next tick
                let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
                g.last_persist = 0;
            }
        }
    }
}

fn ip_cmp(a: IpAddr, b: IpAddr) -> std::cmp::Ordering {
    let key = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => (0u8, v4.octets().to_vec()),
        IpAddr::V6(v6) => (1u8, v6.octets().to_vec()),
    };
    key(a).cmp(&key(b))
}
