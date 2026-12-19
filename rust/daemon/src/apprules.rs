//! Per-app rules port of Go apprules.go: app_rules.tsv reload with
//! empty-set guard, uid->domain learning map (app_domains.tsv), allow
//! sync sets (seed + learned + history pool), union file + sync counts,
//! 1.5s merged flush, TTL/cap pruning.
use crate::util::{stat_sig, FileSig};
use nora_adblock_engine::app::{
    app_allow_bad_domain, parse_app_rule_entries, valid_learn_domain, AppAllowSync, AppRuleMode,
};
use nora_adblock_engine::AppRuleEntry;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

pub const APP_RULES_FILE: &str = "app_rules.tsv";
const APP_ALLOW_DOMAINS_FILE: &str = "lists/app_allow_domains.txt";
const APP_ALLOW_SYNC_FILE: &str = "run/app_allow_sync.tsv";
const APP_DOMAINS_FILE: &str = "run/app_domains.tsv";
const APP_DOMAIN_PER_UID_MAX: usize = 300;
const APP_DOMAIN_TOTAL_MAX: usize = 5000;
const APP_DOMAIN_TTL: i64 = 30 * 24 * 3600;
const APP_SYNC_PER_UID_MAX: usize = 2000;
const APP_SYNC_TOTAL_MAX: usize = 8000;

pub fn load_app_rule_entries(dir: &Path) -> Vec<AppRuleEntry> {
    match std::fs::read(dir.join(APP_RULES_FILE)) {
        Ok(data) => parse_app_rule_entries(&String::from_utf8_lossy(&data)),
        Err(_) => Vec::new(),
    }
}

fn entries_equal(a: &[AppRuleEntry], b: &[AppRuleEntry]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(x, y)| {
            x.uid == y.uid
                && x.mode == y.mode
                && x.pkgs.len() == y.pkgs.len()
                && x.pkgs.iter().zip(y.pkgs.iter()).all(|(p, q)| p == q)
        })
}

const APP_ALLOW_SEED: &[(&str, &[&str])] = &[
    ("com.sankuai.meituan", &["catfront.dianping.com", "cube.meituan.com", "httpdns.meituan.com", "mapi.meituan.com", "passport.meituan.com", "api.meituan.com"]),
    ("com.dianping", &["catfront.dianping.com", "mapi.dianping.com", "passport.dianping.com"]),
    ("me.ele", &["api.ele.me", "h5.ele.me", "cube.elemecdn.com"]),
    ("com.tencent.mm", &["mp.weixin.qq.com", "mmbiz.qpic.cn", "wx.qlogo.cn", "res.wx.qq.com", "servicewechat.com", "open.weixin.qq.com", "api.mch.weixin.qq.com"]),
    ("com.tencent.mobileqq", &["api.qq.com", "graph.qq.com", "qun.qq.com", "imgcache.qq.com", "cdn.qq.com"]),
    ("com.tencent", &["api.qq.com", "imgcache.qq.com"]),
    ("com.taobao", &["api.m.taobao.com", "h5.m.taobao.com", "gw.alicdn.com", "img.alicdn.com"]),
    ("com.tmall", &["api.m.taobao.com", "gw.alicdn.com", "img.alicdn.com"]),
    ("com.eg.android.AlipayGphone", &["api.alipay.com", "mapi.alipay.com", "auth.alipay.com", "gw.alipayobjects.com", "mdn.alipayobjects.com"]),
    ("com.alibaba", &["api.m.taobao.com", "gw.alicdn.com", "img.alicdn.com"]),
    ("com.ss.android.ugc.aweme", &["api.amemv.com", "webcast.amemv.com", "aweme.snssdk.com"]),
    ("com.ss.android.article", &["api.snssdk.com", "is.snssdk.com"]),
    ("com.phoenix.read", &["api.snssdk.com", "is.snssdk.com"]),
    ("com.dragon.read", &["api.snssdk.com", "is.snssdk.com"]),
    ("com.bytedance", &["api.snssdk.com"]),
    ("com.jingdong", &["api.m.jd.com", "m.jd.com", "passport.jd.com", "pay.jd.com", "img10.360buyimg.com", "storage.360buyimg.com"]),
    ("com.xunmeng.pinduoduo", &["api.pinduoduo.com", "mobile.yangkeduo.com", "img.pddpic.com", "commimg.pddpic.com"]),
    ("com.smile.gifmaker", &["api.kuaishou.com", "www.kuaishou.com", "img2.a.kwimgs.com"]),
    ("com.kuaishou", &["api.kuaishou.com", "www.kuaishou.com", "img2.a.kwimgs.com"]),
    ("com.baidu", &["api.map.baidu.com", "map.baidu.com", "passport.baidu.com", "aip.baidubce.com"]),
    ("com.netease.cloudmusic", &["api.music.163.com", "music.163.com", "interface.music.163.com", "p1.music.126.net"]),
    ("com.netease", &["api.music.163.com", "music.163.com"]),
    ("com.miui", &["api.account.xiaomi.com", "account.xiaomi.com", "api.io.mi.com"]),
    ("com.xiaomi", &["api.account.xiaomi.com", "account.xiaomi.com", "api.io.mi.com"]),
    ("com.coloros", &["conn1.oppomobile.com", "conn2.oppomobile.com"]),
    ("com.heytap", &["conn1.oppomobile.com", "conn2.oppomobile.com"]),
    ("com.oppo", &["conn1.oppomobile.com", "conn2.oppomobile.com"]),
    ("tv.danmaku.bili", &["api.bilibili.com", "app.bilibili.com", "passport.bilibili.com", "i0.hdslb.com", "i1.hdslb.com"]),
    ("com.xingin.xhs", &["edith.xiaohongshu.com", "api.xiaohongshu.com", "sns-img-qc.xhscdn.com"]),
    ("com.sina.weibo", &["api.weibo.cn", "passport.weibo.cn", "wx1.sinaimg.cn"]),
    ("com.autonavi.minimap", &["api.amap.com", "restapi.amap.com", "m5.amap.com"]),
    ("com.UCMobile", &["api.uc.cn", "image.uc.cn"]),
    ("com.quark.browser", &["api.quark.cn", "image.quark.cn"]),
    // r208: 酷安自身业务域 (按应用放行时种子; 默认检测放行走
    // ecom-guard COOLAPK_ALLOW, 广告投放域不在种子内)。
    ("com.coolapk.market", &["api.coolapk.com", "api2.coolapk.com", "account.coolapk.com", "dl.coolapk.com", "image.coolapk.com", "static.coolapk.com"]),
];

fn add_sync_name(set: &mut HashSet<String>, name: &str) {
    for n in nora_adblock_engine::app::app_allow_parents(name) {
        set.insert(n.to_string());
    }
}

fn set_covers(set: &HashSet<String>, name: &str) -> bool {
    let mut n = name;
    loop {
        if set.contains(n) {
            return true;
        }
        match n.find('.') {
            Some(i) => {
                n = &n[i + 1..];
                if !n.contains('.') {
                    return false;
                }
            }
            None => return false,
        }
    }
}

struct RulesState {
    entries: Vec<AppRuleEntry>,
    sig: FileSig,
    empty_seen: bool,
    empty_sig: FileSig,
}

struct DomainsState {
    map: HashMap<u32, HashMap<String, i64>>,
    dirty: bool,
    flush_at_unix: i64,
}

struct SyncState {
    sets: HashMap<u32, HashSet<String>>,
    seen: HashMap<u32, HashMap<String, i64>>,
    pkgs: HashMap<u32, Vec<String>>,
    flush_gen: u64,
    flush_armed: bool,
}

pub struct AppState {
    rules: RwLock<Arc<HashMap<u32, AppRuleMode>>>,
    rules_state: Mutex<RulesState>,
    domains: RwLock<DomainsState>,
    sync: Mutex<SyncState>,
    union: RwLock<Option<Arc<AppAllowSync>>>,
    clear_cb: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl AppState {
    pub fn new() -> Arc<Self> {
        Arc::new(AppState {
            rules: RwLock::new(Arc::new(HashMap::new())),
            rules_state: Mutex::new(RulesState {
                entries: Vec::new(),
                sig: FileSig::default(),
                empty_seen: false,
                empty_sig: FileSig::default(),
            }),
            domains: RwLock::new(DomainsState {
                map: HashMap::new(),
                dirty: false,
                flush_at_unix: 0,
            }),
            sync: Mutex::new(SyncState {
                sets: HashMap::new(),
                seen: HashMap::new(),
                pkgs: HashMap::new(),
                flush_gen: 0,
                flush_armed: false,
            }),
            union: RwLock::new(None),
            clear_cb: Mutex::new(None),
        })
    }

    pub fn set_clear_cb(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.clear_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
    }
    fn clear_caches(&self) {
        if let Some(cb) = self.clear_cb.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            cb();
        }
    }

    pub fn rule_for(&self, uid: u32) -> AppRuleMode {
        if uid < 10000 {
            return AppRuleMode::None;
        }
        self.rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&uid)
            .copied()
            .unwrap_or_default()
    }

    pub fn mode_for(&self, uid: Option<u32>, mark: Option<u32>) -> AppRuleMode {
        if let Some(uid) = uid {
            if uid >= 10000 {
                return self.rule_for(uid);
            }
        }
        let Some(mark) = mark else {
            return AppRuleMode::None;
        };
        let mark = mark & crate::rules::APP_MARK_MASK;
        if mark & crate::rules::APP_BLOCK_MARK != 0 {
            AppRuleMode::Block
        } else if mark & crate::rules::APP_ALLOW_MARK != 0 {
            AppRuleMode::Allow
        } else {
            AppRuleMode::None
        }
    }

    pub fn union_snapshot(&self) -> Arc<AppAllowSync> {
        // r200: 空集静态 OnceLock, 不每包新建 Arc<AppAllowSync>。
        static EMPTY: std::sync::OnceLock<Arc<AppAllowSync>> = std::sync::OnceLock::new();
        self.union
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| EMPTY.get_or_init(|| Arc::new(AppAllowSync::new())).clone())
    }

    pub fn app_allow_domain(&self, name: &str) -> bool {
        let g = self.union.read().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some(s) => s.covers(name),
            None => false,
        }
    }

    fn app_allow_uids_for(&self, name: &str) -> Vec<u32> {
        let g = self.sync.lock().unwrap_or_else(|e| e.into_inner());
        g.sets
            .iter()
            .filter(|(_, set)| set_covers(set, name))
            .map(|(uid, _)| *uid)
            .collect()
    }

    pub fn learn_dns_resp_targets(self: &Arc<Self>, dir: &Path, qnames: &[String], target_names: &[&str]) {
        if target_names.is_empty() || qnames.is_empty() {
            return;
        }
        for uid in self.app_allow_uids_for(&qnames[0]) {
            for t in target_names {
                self.learn_app_domain(dir, uid, t);
            }
        }
    }

    pub fn reload_app_rules(self: &Arc<Self>, dir: &Path, force: bool) -> bool {
        let p = dir.join(APP_RULES_FILE);
        let mut sig = stat_sig(&p);
        let mut entries: Vec<AppRuleEntry>;
        {
            let st = self.rules_state.lock().unwrap_or_else(|e| e.into_inner());
            if !force && sig.equal(&st.sig) {
                return false;
            }
        }
        let mut stable = false;
        entries = Vec::new();
        for _ in 0..3 {
            if !sig.exists {
                entries = Vec::new();
                stable = true;
                break;
            }
            let data = match std::fs::read(&p) {
                Ok(d) => d,
                Err(_) => return false,
            };
            let after = stat_sig(&p);
            if after.equal(&sig) {
                entries = parse_app_rule_entries(&String::from_utf8_lossy(&data));
                stable = true;
                break;
            }
            sig = after;
        }
        if !stable {
            return false;
        }
        let (changed, allow, need_rebuild_only) = {
            let mut st = self.rules_state.lock().unwrap_or_else(|e| e.into_inner());
            if entries.is_empty() && !st.entries.is_empty() {
                if !(st.empty_seen && sig.equal(&st.empty_sig)) {
                    st.empty_sig = sig;
                    st.empty_seen = true;
                    return false;
                }
            }
            st.empty_seen = false;
            st.sig = sig;
            let changed = !entries_equal(&st.entries, &entries);
            let allow: Vec<AppRuleEntry> = entries
                .iter()
                .filter(|e| e.mode == AppRuleMode::Allow)
                .cloned()
                .collect();
            let next: HashMap<u32, AppRuleMode> =
                entries.iter().map(|e| (e.uid, e.mode)).collect();
            let n = next.len();
            st.entries = entries;
            *self.rules.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
            if changed {
                crate::logf!("app rules reloaded: {} uid rules", n);
            }
            let union_none = self.union.read().unwrap_or_else(|e| e.into_inner()).is_none();
            (changed, allow, !changed && union_none)
        };
        if changed || need_rebuild_only {
            self.rebuild_app_allow_domains(dir, &allow);
        }
        changed
    }

    fn rebuild_union_locked(&self, sync: &SyncState) -> HashSet<String> {
        let mut union = HashSet::new();
        for set in sync.sets.values() {
            for name in set {
                union.insert(name.clone());
            }
        }
        let mut sync_set = AppAllowSync::new();
        for name in &union {
            sync_set.add_exact(name);
        }
        *self.union.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(sync_set));
        union
    }

    fn prune_sync_locked(&self, sync: &mut SyncState, now: i64, protect_uid: u32, protect: &HashSet<String>) -> bool {
        let mut changed = false;
        for (uid, set) in sync.sets.iter_mut() {
            let seen = sync.seen.entry(*uid).or_default();
            let expired: Vec<String> = set
                .iter()
                .filter(|name| {
                    !(*uid == protect_uid && protect.contains(*name))
                        && seen.get(*name).map(|ts| *ts > 0 && now - ts > APP_DOMAIN_TTL).unwrap_or(false)
                })
                .cloned()
                .collect();
            for name in expired {
                set.remove(&name);
                seen.remove(&name);
                changed = true;
            }
        }
        let evict_oldest = |sync: &mut SyncState, uid: u32, changed: &mut bool| -> bool {
            let Some(set) = sync.sets.get(&uid) else { return false };
            let seen = sync.seen.get(&uid);
            let mut old: Option<String> = None;
            let mut old_ts = i64::MAX;
            for name in set {
                if uid == protect_uid && protect.contains(name) {
                    continue;
                }
                let ts = seen.and_then(|m| m.get(name)).copied().unwrap_or(0);
                if ts < old_ts {
                    old = Some(name.clone());
                    old_ts = ts;
                }
            }
            match old {
                Some(name) => {
                    if let Some(set) = sync.sets.get_mut(&uid) {
                        set.remove(&name);
                    }
                    if let Some(seen) = sync.seen.get_mut(&uid) {
                        seen.remove(&name);
                    }
                    *changed = true;
                    true
                }
                None => false,
            }
        };
        let uids: Vec<u32> = sync.sets.keys().copied().collect();
        for uid in uids {
            while sync.sets.get(&uid).map(|s| s.len()).unwrap_or(0) > APP_SYNC_PER_UID_MAX
                && evict_oldest(sync, uid, &mut changed)
            {}
        }
        loop {
            let total: usize = sync.sets.values().map(|s| s.len()).sum();
            if total <= APP_SYNC_TOTAL_MAX {
                break;
            }
            let mut old_uid = 0u32;
            let mut old_ts = i64::MAX;
            let mut found = false;
            for (uid, set) in &sync.sets {
                let seen = sync.seen.get(uid);
                for name in set {
                    if *uid == protect_uid && protect.contains(name) {
                        continue;
                    }
                    let ts = seen.and_then(|m| m.get(name)).copied().unwrap_or(0);
                    if ts < old_ts {
                        old_uid = *uid;
                        old_ts = ts;
                        found = true;
                    }
                }
            }
            if !found || !evict_oldest(sync, old_uid, &mut changed) {
                break;
            }
        }
        changed
    }

    pub fn prune_app_sync(self: &Arc<Self>, dir: &Path) {
        let changed = {
            let mut sync = self.sync.lock().unwrap_or_else(|e| e.into_inner());
            if sync.sets.is_empty() {
                return;
            }
            if !self.prune_sync_locked(&mut sync, crate::sys::now_unix(), 0, &HashSet::new()) {
                return;
            }
            let union = self.rebuild_union_locked(&sync);
            write_app_allow_domains(dir, &union);
            write_app_allow_sync(dir, &sync.sets, &sync.pkgs);
            true
        };
        if changed {
            self.clear_caches();
        }
    }

    fn ensure_app_allow_sync(self: &Arc<Self>, dir: &Path, uid: u32, name: &str) {
        let mut sync = self.sync.lock().unwrap_or_else(|e| e.into_inner());
        let now = crate::sys::now_unix();
        let names: Vec<String> = nora_adblock_engine::app::app_allow_parents(name)
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        let protect: HashSet<String> = names.iter().cloned().collect();
        let mut grew = false;
        {
            for n in &names {
                if sync.sets.entry(uid).or_default().insert(n.clone()) {
                    grew = true;
                }
                sync.seen.entry(uid).or_default().insert(n.clone(), now);
            }
        }
        let union_covered = self.app_allow_domain(name);
        if !grew && union_covered {
            return;
        }
        self.prune_sync_locked(&mut sync, now, uid, &protect);
        self.rebuild_union_locked(&sync);
        self.schedule_flush_locked(&mut sync, dir);
    }

    fn schedule_flush_locked(self: &Arc<Self>, sync: &mut SyncState, dir: &Path) {
        if sync.flush_armed {
            return;
        }
        sync.flush_gen += 1;
        let gen = sync.flush_gen;
        sync.flush_armed = true;
        let me = self.clone();
        let dir = dir.to_path_buf();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            me.flush_app_allow_pending(&dir, gen);
        });
    }

    fn flush_app_allow_pending(self: &Arc<Self>, dir: &Path, gen: u64) {
        {
            let mut sync = self.sync.lock().unwrap_or_else(|e| e.into_inner());
            if gen != sync.flush_gen {
                return;
            }
            sync.flush_armed = false;
            self.prune_sync_locked(&mut sync, crate::sys::now_unix(), 0, &HashSet::new());
            let union = self.rebuild_union_locked(&sync);
            write_app_allow_domains(dir, &union);
            write_app_allow_sync(dir, &sync.sets, &sync.pkgs);
        }
        self.clear_caches();
    }

    fn cancel_flush_locked(&self, sync: &mut SyncState) {
        sync.flush_gen += 1;
        sync.flush_armed = false;
    }

    pub fn learn_app_domain(self: &Arc<Self>, dir: &Path, uid: u32, name_in: &str) {
        if uid < 10000 {
            return;
        }
        let now = crate::sys::now_unix();
        if canonical_learn_name(name_in) {
            let known_ts = {
                let g = self.domains.read().unwrap_or_else(|e| e.into_inner());
                g.map.get(&uid).and_then(|m| m.get(name_in)).copied()
            };
            if let Some(ts) = known_ts {
                if self.rule_for(uid) == AppRuleMode::Allow && !self.app_allow_domain(name_in) {
                    self.ensure_app_allow_sync(dir, uid, name_in);
                }
                if ts < now - 3600 {
                    let mut g = self.domains.write().unwrap_or_else(|e| e.into_inner());
                    if let Some(m) = g.map.get_mut(&uid) {
                        if let Some(cur) = m.get(name_in) {
                            if *cur < now - 3600 {
                                m.insert(name_in.to_string(), now);
                                g.dirty = true;
                            }
                        }
                    }
                }
                return;
            }
        }
        let name = name_in.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_learn_domain(&name)
            || (app_allow_bad_domain(&name) && self.rule_for(uid) != AppRuleMode::Allow)
        {
            return;
        }
        {
            let mut g = self.domains.write().unwrap_or_else(|e| e.into_inner());
            let is_new = !g.map.get(&uid).map(|m| m.contains_key(&name)).unwrap_or(false);
            if is_new {
                if g.map.get(&uid).map(|m| m.len()).unwrap_or(0) >= APP_DOMAIN_PER_UID_MAX {
                    if let Some(m) = g.map.get_mut(&uid) {
                        evict_oldest(m, m.len() - APP_DOMAIN_PER_UID_MAX + 1);
                    }
                }
                let total: usize = g.map.values().map(|m| m.len()).sum();
                if total >= APP_DOMAIN_TOTAL_MAX {
                    let mut old: Option<(u32, String)> = None;
                    let mut old_ts = now + 1;
                    for (u, mm) in &g.map {
                        for (n, ts) in mm {
                            if *ts < old_ts {
                                old = Some((*u, n.clone()));
                                old_ts = *ts;
                            }
                        }
                    }
                    if let Some((u, n)) = old {
                        if let Some(m) = g.map.get_mut(&u) {
                            m.remove(&n);
                        }
                    }
                }
            }
            let m = g.map.entry(uid).or_default();
            if m.get(&name).copied().unwrap_or(0) < now - 3600 {
                m.insert(name.clone(), now);
                g.dirty = true;
            }
        }
        if self.rule_for(uid) != AppRuleMode::Allow {
            return;
        }
        self.ensure_app_allow_sync(dir, uid, &name);
    }

    pub fn load_app_domains(&self, dir: &Path) {
        let Ok(data) = std::fs::read(dir.join(APP_DOMAINS_FILE)) else {
            return;
        };
        let now = crate::sys::now_unix();
        let mut out: HashMap<u32, HashMap<String, i64>> = HashMap::new();
        let mut total = 0usize;
        for line in String::from_utf8_lossy(&data).lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() != 3 {
                continue;
            }
            let (Ok(uid), Ok(ts)) = (f[0].parse::<u32>(), f[2].parse::<i64>()) else {
                continue;
            };
            let name = f[1].to_ascii_lowercase();
            if uid < 10000 || now - ts > APP_DOMAIN_TTL || !valid_learn_domain(&name) {
                continue;
            }
            let m = out.entry(uid).or_default();
            if m.len() >= APP_DOMAIN_PER_UID_MAX || total >= APP_DOMAIN_TOTAL_MAX {
                continue;
            }
            if !m.contains_key(&name) {
                total += 1;
            }
            m.insert(name, ts);
        }
        let nuids = out.len();
        {
            let mut g = self.domains.write().unwrap_or_else(|e| e.into_inner());
            g.map = out;
        }
        if total > 0 {
            crate::logf!("app domains learned map loaded: {} entries, {} uids", total, nuids);
        }
    }

    pub fn flush_app_domains(&self, dir: &Path) {
        let body = {
            let mut g = self.domains.write().unwrap_or_else(|e| e.into_inner());
            let now = crate::sys::now_unix();
            if !g.dirty || now - g.flush_at_unix < 30 {
                return;
            }
            g.dirty = false;
            g.flush_at_unix = now;
            let mut sb = String::from("# uid 域名 最近见到（守护学习，勿手改）\n");
            let mut uids: Vec<u32> = g.map.keys().copied().collect();
            uids.sort_unstable();
            for u in uids {
                let mut names: Vec<String> = Vec::new();
                if let Some(m) = g.map.get_mut(&u) {
                    m.retain(|_, ts| now - *ts <= APP_DOMAIN_TTL);
                    names = m.keys().cloned().collect();
                }
                names.sort();
                if let Some(m) = g.map.get(&u) {
                    for n in &names {
                        sb.push_str(&format!("{u}\t{n}\t{}\n", m[n]));
                    }
                }
                if g.map.get(&u).map(|m| m.is_empty()).unwrap_or(false) {
                    g.map.remove(&u);
                }
            }
            sb
        };
        let _ = crate::util::write_file_atomic_mode(&dir.join(APP_DOMAINS_FILE), body.as_bytes(), 0o600);
    }

    fn rebuild_app_allow_domains(&self, dir: &Path, allow: &[AppRuleEntry]) {
        let mut sets: HashMap<u32, HashSet<String>> = HashMap::new();
        let mut pkgs: HashMap<u32, Vec<String>> = HashMap::new();
        let mut hist_pool: Vec<String> = Vec::new();
        if !allow.is_empty() {
            let mut seen: HashSet<String> = HashSet::new();
            for f in ["blocked_stats", "block_observe.tsv"] {
                if let Ok(data) = std::fs::read(crate::paths::data_path(dir, f)) {
                    for line in String::from_utf8_lossy(&data).lines() {
                        for fld in line.split(|c: char| c == '\t' || c.is_whitespace()) {
                            if fld.is_empty() {
                                continue;
                            }
                            let dom = fld.to_ascii_lowercase();
                            if valid_learn_domain(&dom) && seen.insert(dom.clone()) {
                                hist_pool.push(dom);
                            }
                        }
                    }
                }
            }
        }
        let learned: HashMap<u32, Vec<String>> = {
            let g = self.domains.read().unwrap_or_else(|e| e.into_inner());
            allow
                .iter()
                .map(|e| {
                    (
                        e.uid,
                        g.map
                            .get(&e.uid)
                            .map(|m| m.keys().cloned().collect())
                            .unwrap_or_default(),
                    )
                })
                .collect()
        };
        for e in allow {
            let mut set: HashSet<String> = HashSet::new();
            pkgs.insert(e.uid, e.pkgs.iter().map(|p| p.to_string()).collect());
            for pkg in &e.pkgs {
                for (prefix, domains) in APP_ALLOW_SEED {
                    if pkg.starts_with(prefix) {
                        for dom in *domains {
                            add_sync_name(&mut set, dom);
                        }
                    }
                }
            }
            if let Some(names) = learned.get(&e.uid) {
                for name in names {
                    add_sync_name(&mut set, name);
                }
            }
            let mut tokens: Vec<String> = Vec::new();
            for pkg in &e.pkgs {
                for tok in pkg.split('.') {
                    if tok.len() >= 4
                        && !matches!(
                            tok,
                            "android" | "mobile" | "client" | "lite" | "main" | "app" | "com"
                                | "cn" | "www"
                        )
                    {
                        tokens.push(tok.to_string());
                    }
                }
                if pkg.contains("sankuai") {
                    tokens.push("meituan".to_string());
                    tokens.push("dianping".to_string());
                }
            }
            for dom in &hist_pool {
                if set.len() >= APP_SYNC_PER_UID_MAX {
                    break;
                }
                if tokens.iter().any(|tok| dom.contains(tok.as_str())) {
                    add_sync_name(&mut set, dom);
                }
            }
            sets.insert(e.uid, set);
        }
        let union_len;
        let nsets;
        {
            let mut sync = self.sync.lock().unwrap_or_else(|e| e.into_inner());
            self.cancel_flush_locked(&mut sync);
            let now = crate::sys::now_unix();
            let mut seen: HashMap<u32, HashMap<String, i64>> = HashMap::new();
            for (uid, set) in &sets {
                let mut m: HashMap<String, i64> = HashMap::new();
                for name in set {
                    let ts = sync
                        .seen
                        .get(uid)
                        .and_then(|mm| mm.get(name))
                        .copied()
                        .filter(|ts| *ts > 0)
                        .unwrap_or(now);
                    m.insert(name.clone(), ts);
                }
                seen.insert(*uid, m);
            }
            sync.sets = sets;
            sync.seen = seen;
            sync.pkgs = pkgs;
            self.prune_sync_locked(&mut sync, now, 0, &HashSet::new());
            let union = self.rebuild_union_locked(&sync);
            union_len = union.len();
            nsets = sync.sets.len();
            write_app_allow_domains(dir, &union);
            write_app_allow_sync(dir, &sync.sets, &sync.pkgs);
        }
        if union_len > 0 {
            crate::logf!("app allow domains synced: {} domains, {} apps", union_len, nsets);
        }
    }
}

fn canonical_learn_name(name: &str) -> bool {
    !name.is_empty()
        && !name.ends_with('.')
        && name.bytes().all(|c| !(c.is_ascii_uppercase() || c <= b' ' || c >= 0x7f))
}

fn evict_oldest(m: &mut HashMap<String, i64>, mut n: usize) {
    while n > 0 && !m.is_empty() {
        let old = m
            .iter()
            .min_by_key(|(_, ts)| *ts)
            .map(|(name, _)| name.clone());
        match old {
            Some(name) => {
                m.remove(&name);
                n -= 1;
            }
            None => break,
        }
    }
}

fn write_app_allow_domains(dir: &Path, set: &HashSet<String>) {
    let mut sb = String::from("# 按应用放行同步域名（守护自动生成，勿手改）\n");
    let mut names: Vec<&String> = set.iter().collect();
    names.sort();
    for n in names {
        sb.push_str(n);
        sb.push('\n');
    }
    let _ = crate::util::write_file_atomic_mode(
        &dir.join(APP_ALLOW_DOMAINS_FILE),
        sb.as_bytes(),
        0o600,
    );
}

fn write_app_allow_sync(
    dir: &Path,
    sets: &HashMap<u32, HashSet<String>>,
    pkgs: &HashMap<u32, Vec<String>>,
) {
    let mut sb = String::from("# uid 包名 已同步域名数（守护自动生成）\n");
    let mut uids: Vec<u32> = sets.keys().copied().collect();
    uids.sort_unstable();
    for u in uids {
        let count = sets[&u].len();
        match pkgs.get(&u) {
            Some(ps) if !ps.is_empty() => {
                for pkg in ps {
                    sb.push_str(&format!("{u}\t{pkg}\t{count}\n"));
                }
            }
            _ => sb.push_str(&format!("{u}\t\t{count}\n")),
        }
    }
    let _ = crate::util::write_file_atomic_mode(&dir.join(APP_ALLOW_SYNC_FILE), sb.as_bytes(), 0o600);
}

pub fn app_domains_path(dir: &Path) -> PathBuf {
    dir.join(APP_DOMAINS_FILE)
}
