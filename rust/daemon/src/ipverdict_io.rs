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
}

pub fn parse_ipcache_verdicts(
    text: &str,
    now: i64,
) -> (HashMap<IpAddr, (Box<str>, i64)>, HashMap<IpAddr, i64>) {
    let mut block: HashMap<IpAddr, (Box<str>, i64)> = HashMap::new();
    let mut allow: HashMap<IpAddr, i64> = HashMap::new();
    for line in text.lines() {
        if block.len() + allow.len() >= MAX_ENTRIES {
            break;
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 4 || (f[0] != "a" && f[0] != "b") {
            continue;
        }
        let Ok(ip) = f[1].trim().parse::<IpAddr>() else { continue };
        let Some(ip) = ip_usable(ip) else { continue };
        let Ok(expire) = f[2].trim().parse::<i64>() else { continue };
        if expire <= now {
            continue;
        }
        let domain = nora_adblock_engine::domain::normalize_domain(f[3]).into_owned();
        if domain.is_empty() || (domain == "-" && f[0] != "a") {
            continue;
        }
        if f[0] == "a" {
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
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        g.cache.lookup(ip, now).map(|s| s.to_string())
    }

    pub fn learn(&self, ip: IpAddr, domain: &str, blocked: bool, explicit_allow: bool, now: i64) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        g.cache.learn(ip, domain, blocked, explicit_allow, now);
        g.cache.bump_version();
    }

    pub fn counts(&self) -> (usize, usize) {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).cache.counts()
    }

    pub fn cleanup(&self, now: i64) {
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
