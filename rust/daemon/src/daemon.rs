//! Daemon core: state, verdict helpers, flow table, maintenance ticks,
//! run/stop/status. Port of Go main.go (handlers in handlers.rs).
use crate::apprules::AppState;
use crate::config::{exempt_uid_set, load_config, sorted_uids, Config};
use crate::connlog::ConnLogger;
use crate::ebpf::EbpfManager;
use crate::ipverdict_io::IpVerdictStore;
use crate::lists::ListManager;
use crate::nfqueue::{recv_loop, Attribute, Queue, QueueErrHandler};
use crate::paths::{data_dir, module_version, DAEMON_VERSION};
use crate::rules::{warn_bad_doh_nets, DohRecorder, QUEUE_DNS, QUEUE_DNS_RESP, QUEUE_QUIC, QUEUE_SNI, SELF_MARK};
use crate::stats::BlockLog;
use crate::util::{go_list_int, go_list_str, proc_cmdline, proc_starttime, stat_sig, FileSig};
use nora_adblock_engine::AppRuleMode;
use nora_packet::{DnsTcpBuffer, PktInfo, QuicProbeBuffer, TcpProbeBuffer};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub const BP_ABSENT_SAMPLES: i32 = 5;

#[derive(Clone)]
pub struct FlowEntry {
    pub blocked: bool,
    pub exp_unix: i64,
    pub name: String,
}

pub struct FlowTable {
    m: Mutex<HashMap<Vec<u8>, FlowEntry>>,
}
impl FlowTable {
    pub fn new() -> Self {
        FlowTable { m: Mutex::new(HashMap::new()) }
    }
    pub fn get_entry(&self, key: &[u8]) -> Option<FlowEntry> {
        let mut g = self.m.lock().unwrap_or_else(|e| e.into_inner());
        match g.get(key) {
            Some(e) if crate::sys::now_unix() <= e.exp_unix => Some(e.clone()),
            Some(_) => {
                g.remove(key);
                None
            }
            None => None,
        }
    }
    pub fn put(&self, key: Vec<u8>, blocked: bool) {
        self.put_ttl_named(key, blocked, 120, "");
    }
    pub fn put_named(&self, key: Vec<u8>, blocked: bool, name: &str) {
        self.put_ttl_named(key, blocked, 120, name);
    }
    pub fn put_ttl(&self, key: Vec<u8>, blocked: bool, ttl_secs: i64) {
        self.put_ttl_named(key, blocked, ttl_secs, "");
    }
    fn put_ttl_named(&self, key: Vec<u8>, blocked: bool, ttl_secs: i64, name: &str) {
        let now = crate::sys::now_unix();
        let mut g = self.m.lock().unwrap_or_else(|e| e.into_inner());
        if !g.contains_key(&key) && g.len() >= 20000 {
            g.retain(|_, e| now <= e.exp_unix);
        }
        if !g.contains_key(&key) && g.len() >= 20000 {
            let mut all: Vec<(Vec<u8>, i64)> =
                g.iter().map(|(k, e)| (k.clone(), e.exp_unix)).collect();
            all.sort_by_key(|(_, exp)| *exp);
            for (k, _) in all.into_iter().take(20000 / 8) {
                g.remove(&k);
            }
        }
        g.insert(
            key,
            FlowEntry { blocked, exp_unix: now + ttl_secs, name: name.to_string() },
        );
    }
    pub fn clear(&self) {
        self.m.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    pub fn cleanup_expired(&self) {
        let now = crate::sys::now_unix();
        self.m
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, e| now <= e.exp_unix);
    }
}

pub fn flow_key(pi: &PktInfo) -> Vec<u8> {
    let mut buf = Vec::with_capacity(44);
    let push_ip = |buf: &mut Vec<u8>, ip: std::net::IpAddr| match ip {
        std::net::IpAddr::V4(v4) => buf.extend_from_slice(&v4.octets()),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => buf.extend_from_slice(&v4.octets()),
            None => buf.extend_from_slice(&v6.octets()),
        },
    };
    push_ip(&mut buf, pi.src);
    buf.extend_from_slice(&pi.src_port.to_be_bytes());
    push_ip(&mut buf, pi.dst);
    buf.extend_from_slice(&pi.dst_port.to_be_bytes());
    let proto = if pi.proto == 0 {
        if pi.tcp { 6 } else { 17 }
    } else {
        pi.proto
    };
    buf.push(b'/');
    buf.push(b'0' + pi.family);
    buf.push(b'/');
    if proto >= 10 {
        buf.push(b'0' + proto / 10);
    }
    buf.push(b'0' + proto % 10);
    buf
}

fn packet_shard(pi: Option<&PktInfo>, queue: u16) -> u32 {
    let Some(pi) = pi else { return 0 };
    let mut h: u32 = 2166136261;
    let mut mix = |bytes: &[u8]| {
        for c in bytes {
            h ^= *c as u32;
            h = h.wrapping_mul(16777619);
        }
    };
    match pi.src {
        std::net::IpAddr::V4(v4) => mix(&v4.octets()),
        std::net::IpAddr::V6(v6) => mix(&v6.octets()),
    }
    match pi.dst {
        std::net::IpAddr::V4(v4) => mix(&v4.octets()),
        std::net::IpAddr::V6(v6) => mix(&v6.octets()),
    }
    mix(&[
        pi.proto,
        (pi.src_port >> 8) as u8,
        pi.src_port as u8,
        (pi.dst_port >> 8) as u8,
        pi.dst_port as u8,
    ]);
    if (queue == QUEUE_DNS || queue == QUEUE_DNS_RESP) && !pi.tcp && pi.payload.len() > 12 {
        let n = pi.payload.len().min(76);
        mix(&pi.payload[..n]);
    }
    h
}

// ---- verdict fail / queue overflow accounting ----

static VERDICT_FAIL: AtomicU64 = AtomicU64::new(0);
static VERDICT_LOG_AT_MS: AtomicU64 = AtomicU64::new(0);
static LAST_VERDICT_ID: AtomicU64 = AtomicU64::new(0);
static QUEUE_OVERFLOW: [AtomicU64; 4] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
static QUEUE_OVERFLOW_LOG_AT: [AtomicU64; 4] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

pub fn note_verdict_fail(err: &std::io::Error, id: u32, accept: bool) {
    let n = VERDICT_FAIL.fetch_add(1, Ordering::Relaxed) + 1;
    let now = crate::sys::mono_ms();
    let last = VERDICT_LOG_AT_MS.load(Ordering::Relaxed);
    if now.saturating_sub(last) > 1000
        && VERDICT_LOG_AT_MS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        crate::logf!(
            "set verdict failed (id={} accept={} count={}): {}",
            id,
            accept,
            n,
            crate::sys::err_str(err)
        );
        let _ = std::fs::write(data_dir().join("verdict_fail"), format!("verdict_fail={n}\n"));
    }
}

pub fn read_verdict_fail() -> u64 {
    let Ok(b) = std::fs::read(data_dir().join("verdict_fail")) else { return 0 };
    for line in String::from_utf8_lossy(&b).lines() {
        if let Some(v) = line.strip_prefix("verdict_fail=") {
            if let Ok(n) = v.trim().parse() {
                return n;
            }
        }
    }
    0
}

fn note_queue_overflow(num: u16) {
    if num as usize >= 4 {
        return;
    }
    let n = QUEUE_OVERFLOW[num as usize].fetch_add(1, Ordering::Relaxed) + 1;
    let now_ns = crate::sys::mono_ms() * 1_000_000;
    let last = QUEUE_OVERFLOW_LOG_AT[num as usize].load(Ordering::Relaxed);
    if now_ns.saturating_sub(last) < 60_000_000_000 {
        return;
    }
    if QUEUE_OVERFLOW_LOG_AT[num as usize]
        .compare_exchange(last, now_ns, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    crate::logf!("queue {} worker pool full: packet failed open (overflow total {})", num, n);
    write_queue_overflow_file();
}

fn write_queue_overflow_file() {
    let mut sb = String::new();
    let mut total = 0u64;
    for i in 0..4 {
        let v = QUEUE_OVERFLOW[i].load(Ordering::Relaxed);
        total += v;
        sb.push_str(&format!("queue{i}={v}\n"));
    }
    sb.push_str(&format!("total={total}\n"));
    let _ = std::fs::write(data_dir().join("queue_overflow"), sb);
}

pub fn read_queue_overflow_total() -> u64 {
    let Ok(b) = std::fs::read(data_dir().join("queue_overflow")) else { return 0 };
    for line in String::from_utf8_lossy(&b).lines() {
        if let Some(v) = line.trim().strip_prefix("total=") {
            if let Ok(n) = v.parse() {
                return n;
            }
        }
    }
    0
}

pub fn verdict(q: &Queue, a: &Attribute, accept: bool) {
    let Some(id) = a.packet_id else { return };
    if let Err(e) = q.set_verdict(id, accept) {
        note_verdict_fail(&e, id, accept);
    }
    LAST_VERDICT_ID.store(id as u64, Ordering::Relaxed);
}

pub fn verdict_decided(q: &Queue, a: &Attribute, accept: bool) {
    let Some(id) = a.packet_id else { return };
    let mark = if accept {
        crate::rules::CONN_MARK_ALLOW
    } else {
        crate::rules::CONN_MARK_BLOCK
    };
    if let Err(e) = q.set_verdict_connmark(id, accept, mark) {
        note_verdict_fail(&e, id, accept);
        if let Err(e) = q.set_verdict(id, accept) {
            note_verdict_fail(&e, id, accept);
        }
    }
    LAST_VERDICT_ID.store(id as u64, Ordering::Relaxed);
}

pub fn verdict_quic(q: &Queue, a: &Attribute, accept: bool) {
    if accept {
        verdict(q, a, true);
        return;
    }
    let Some(id) = a.packet_id else { return };
    if let Err(e) = q.set_verdict_connmark(id, false, crate::rules::CONN_MARK_BLOCK) {
        note_verdict_fail(&e, id, accept);
        if let Err(e) = q.set_verdict(id, false) {
            note_verdict_fail(&e, id, accept);
        }
    }
    LAST_VERDICT_ID.store(id as u64, Ordering::Relaxed);
}

pub fn packet_uid(a: &Attribute) -> u32 {
    a.uid.unwrap_or(0)
}

// ---- daemon state ----

struct MaintState {
    cfg_sig: FileSig,
    cfg_sig_init: bool,
    cfg_warned: bool,
    doh_sig: FileSig,
    doh_seen: bool,
    doh_warned: bool,
    bp_absent: i32,
    chain_heal_at: i64,
    chain_check_at: i64,
    ebpf: EbpfManager,
}

pub struct Daemon {
    pub dir: PathBuf,
    cfg: RwLock<Arc<Config>>,
    pub lists: ListManager,
    pub blog: Arc<BlockLog>,
    pub doh_log: DohRecorder,
    pub conn_log: ConnLogger,
    pub flows: FlowTable,
    pub probes: Mutex<TcpProbeBuffer>,
    pub quic_probes: Mutex<QuicProbeBuffer>,
    pub dns_probes: Mutex<DnsTcpBuffer>,
    exempt: RwLock<HashSet<i32>>,
    pub bp_present: AtomicBool,
    pub app: Arc<AppState>,
    pub ip_verdict: IpVerdictStore,
    dns_seen: Mutex<HashMap<(String, u32), i64>>,
    dns_cache: RwLock<HashMap<String, (bool, bool, bool, bool, bool, i64)>>,
    tcp_dns_blocked: AtomicU64,
    tcp_dns_log_at: Mutex<i64>,
    maint: Mutex<MaintState>,
    pub quit: Arc<AtomicBool>,
}

impl Daemon {
    pub fn config(&self) -> Arc<Config> {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn set_config(&self, c: Config) {
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(c);
    }

    pub fn clear_decision_caches(&self) {
        self.flows.clear();
        self.probes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.dns_probes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.dns_cache.write().unwrap_or_else(|e| e.into_inner()).clear();
        for m in [
            crate::rules::CONN_MARK_ALLOW,
            crate::rules::CONN_MARK_BLOCK,
            crate::rules::CONN_MARK_APP_ALLOW_DNS,
            crate::rules::CONN_MARK_APP_BLOCK_DNS,
        ] {
            crate::ipt::conntrack_delete_connmark(m);
        }
    }

    pub fn note_tcp_dns_blocked(&self, name: &str) {
        let n = self.tcp_dns_blocked.fetch_add(1, Ordering::Relaxed) + 1;
        let now = crate::sys::now_unix();
        let mut at = self.tcp_dns_log_at.lock().unwrap_or_else(|e| e.into_inner());
        if now - *at > 60 {
            *at = now;
            crate::logf!(
                "tcp dns blocked: {} (tcp_blocked_total={}; tcp queries cannot be answered NXDOMAIN, rst or drop)",
                name,
                n
            );
        }
    }

    pub fn refresh_exempt(&self) -> Vec<i32> {
        let set: HashSet<i32> = if self.bp_present.load(Ordering::Relaxed) {
            exempt_uid_set(&self.config())
        } else {
            HashSet::from([0])
        };
        let out = sorted_uids(&set);
        *self.exempt.write().unwrap_or_else(|e| e.into_inner()) = set;
        out
    }

    pub fn current_exempt_uids(&self) -> Vec<i32> {
        sorted_uids(&self.exempt.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn is_mark_exempt_cfg(&self, a: &Attribute, cfg: &Config) -> bool {
        let Some(mark) = a.mark else { return false };
        if mark & SELF_MARK == SELF_MARK {
            return true;
        }
        cfg.proxy_marks.iter().any(|m| *m != 0 && mark & m == *m)
    }

    pub fn is_uid_exempt(&self, a: &Attribute) -> bool {
        match a.uid {
            Some(0) => true,
            Some(uid) => {
                self.bp_present.load(Ordering::Relaxed)
                    && self
                        .exempt
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains(&(uid as i32))
            }
            None => false,
        }
    }

    pub fn is_exempt_cfg(&self, a: &Attribute, cfg: &Config) -> bool {
        self.is_mark_exempt_cfg(a, cfg) || self.is_uid_exempt(a)
    }

    pub fn app_mode_for(&self, a: &Attribute) -> AppRuleMode {
        self.app.mode_for(a.uid, a.mark)
    }

    pub fn dns_decide(&self, name: &str, cfg: &Config) -> (bool, bool, bool) {
        let now_ms = crate::sys::mono_ms() as i64;
        {
            let g = self.dns_cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(v) = g.get(name) {
                if now_ms < v.5 && v.3 == cfg.doh_filter && v.4 == cfg.doh_watch {
                    return (v.0, v.1, v.2);
                }
            }
        }
        let engine = self.lists.engine();
        let (blocked, doh_only, doh_match) =
            engine.decide_dns(name, cfg.doh_filter, cfg.doh_watch, crate::sys::now_unix());
        let mut g = self.dns_cache.write().unwrap_or_else(|e| e.into_inner());
        if g.len() >= 8192 {
            g.retain(|_, v| now_ms < v.5);
            if g.len() >= 8192 {
                g.clear();
            }
        }
        g.insert(
            name.to_string(),
            (blocked, doh_only, doh_match, cfg.doh_filter, cfg.doh_watch, now_ms + 60_000),
        );
        (blocked, doh_only, doh_match)
    }

    pub fn dns_count_once(&self, name: &str, uid: u32) -> bool {
        let now = crate::sys::mono_ms() as i64;
        let mut g = self.dns_seen.lock().unwrap_or_else(|e| e.into_inner());
        let key = (name.to_string(), uid);
        if let Some(last) = g.get(&key) {
            if now - last < 1000 {
                return false;
            }
        }
        if g.len() >= 8192 {
            g.retain(|_, v| now - *v >= 1000);
            if g.len() >= 8192 {
                return true;
            }
        }
        g.insert(key, now);
        true
    }

    pub fn note_conn(&self, a: &Attribute, pi: Option<&PktInfo>, name: &str, verdict: &'static str, queue: u16) {
        if !self.conn_log.enabled_fast.load(Ordering::Relaxed) {
            return;
        }
        let sni = if name.is_empty() { "-" } else { name };
        let (dst, port) = match pi {
            Some(pi) => (pi.dst.to_string(), pi.dst_port),
            None => ("<nil>".to_string(), 0),
        };
        self.conn_log.log(packet_uid(a), &dst, port, sni, verdict, queue);
    }

    /// ECH IP fallback (Go echFallbackBlocked): counts ech sub-layer
    /// on every real check.
    pub fn ech_fallback_blocked(&self, pi: &PktInfo, cfg: &Config) -> Option<String> {
        if !cfg.sni_filter || !crate::rules::is_https_port(pi.dst_port) {
            return None;
        }
        let now = crate::sys::now_unix();
        let domain = self.ip_verdict.lookup(pi.dst, now);
        let hit = match &domain {
            Some(d) => {
                !d.is_empty()
                    && !nora_adblock_engine::domain::is_protected_bare_domain(d)
                    && !self.app.app_allow_domain(d)
                    && self.lists.engine().blocked(d, now)
            }
            None => false,
        };
        self.blog.record_judged_layer(crate::stats::Layer::Ech, hit, 0);
        if hit {
            domain
        } else {
            None
        }
    }

    pub fn learn_ip_verdict_judged(&self, pi: &PktInfo, name: &str, blocked: bool, explicit_allow: bool) {
        if !crate::rules::is_https_port(pi.dst_port) {
            return;
        }
        self.ip_verdict
            .learn(pi.dst, name, blocked, explicit_allow, crate::sys::now_unix());
    }

    // ---- maintenance ----

    fn load_config_hot(&self, maint: &mut MaintState) -> Config {
        let path = self.dir.join("config");
        let sig = stat_sig(&path);
        if maint.cfg_sig_init && sig.equal(&maint.cfg_sig) {
            return (*self.config()).clone();
        }
        if !sig.exists {
            if maint.cfg_sig_init && maint.cfg_sig.exists && !maint.cfg_warned {
                maint.cfg_warned = true;
                crate::logf!("warning: config file disappeared — keeping running switches");
            }
            if maint.cfg_sig_init {
                return (*self.config()).clone();
            }
            maint.cfg_sig = sig;
            maint.cfg_sig_init = true;
            return load_config(&path);
        }
        let mut sig = sig;
        for _ in 0..3 {
            let nc = load_config(&path);
            let after = stat_sig(&path);
            if after.equal(&sig) {
                maint.cfg_sig = sig;
                maint.cfg_sig_init = true;
                maint.cfg_warned = false;
                return nc;
            }
            sig = after;
            if !sig.exists {
                return (*self.config()).clone();
            }
        }
        crate::logf!("warning: config file changing under load — keeping running switches this tick");
        (*self.config()).clone()
    }

    fn note_enabled(&self, nc: &Config) -> bool {
        if !(self.config().enabled && !nc.enabled) {
            return false;
        }
        crate::logf!("ENABLED=0 in config: daemon stopping itself");
        self.quit.store(true, Ordering::Relaxed);
        true
    }

    fn sync_switches(&self, nc: &Config) -> bool {
        if nc.logging != crate::log::logging_on() {
            if nc.logging {
                crate::log::set_logging(true);
                crate::logf!("logging enabled");
            } else {
                crate::logf!("logging disabled");
                crate::log::set_logging(false);
            }
        }
        let old = self.config();
        let mut next = (*old).clone();
        next.logging = nc.logging;
        next.doh_watch = nc.doh_watch;
        next.sni_reasm = nc.sni_reasm;
        let observe_changed = nc.block_observe != old.block_observe
            || nc.block_observe_keep != old.block_observe_keep
            || nc.block_observe_uid != old.block_observe_uid;
        next.block_observe = nc.block_observe;
        next.block_observe_keep = nc.block_observe_keep;
        next.block_observe_uid = nc.block_observe_uid;
        let conn_changed = nc.conn_log != old.conn_log
            || nc.conn_log_keep != old.conn_log_keep
            || nc.conn_log_max != old.conn_log_max;
        next.conn_log = nc.conn_log;
        next.conn_log_keep = nc.conn_log_keep;
        next.conn_log_max = nc.conn_log_max;
        let filters_changed = nc.dns_filter != old.dns_filter
            || nc.sni_filter != old.sni_filter
            || nc.quic_filter != old.quic_filter
            || nc.dot_filter != old.dot_filter
            || nc.doh_filter != old.doh_filter
            || nc.quic_mode != old.quic_mode
            || nc.dns_capture_root != old.dns_capture_root
            || nc.quic_exempt_pkgs != old.quic_exempt_pkgs
            || nc.proxy_uids != old.proxy_uids
            || nc.proxy_pkgs != old.proxy_pkgs
            || nc.proxy_marks != old.proxy_marks;
        next.dns_filter = nc.dns_filter;
        next.sni_filter = nc.sni_filter;
        next.quic_filter = nc.quic_filter;
        next.dot_filter = nc.dot_filter;
        next.doh_filter = nc.doh_filter;
        next.quic_mode = nc.quic_mode;
        next.dns_capture_root = nc.dns_capture_root;
        next.quic_exempt_pkgs = nc.quic_exempt_pkgs.clone();
        next.proxy_uids = nc.proxy_uids.clone();
        next.proxy_pkgs = nc.proxy_pkgs.clone();
        next.proxy_marks = nc.proxy_marks.clone();
        next.ipblk_mode = nc.ipblk_mode;
        self.set_config(next.clone());
        if observe_changed {
            self.blog.set_observe(next.block_observe, next.block_observe_keep, next.block_observe_uid);
        }
        if conn_changed {
            self.conn_log.set(next.conn_log, next.conn_log_keep, next.conn_log_max);
        }
        filters_changed
    }

    fn log_filter_change(&self, cfg: &Config) {
        crate::logf!(
            "filter switches changed: dns={} sni={} quic={} dot={} doh={} quic_mode={} dns_capture_root={} proxy_uids={} proxy_pkgs={} proxy_marks={} (rules re-applied)",
            cfg.dns_filter,
            cfg.sni_filter,
            cfg.quic_filter,
            cfg.dot_filter,
            cfg.doh_filter,
            cfg.quic_mode,
            cfg.dns_capture_root,
            go_list_int(&cfg.proxy_uids),
            go_list_str(&cfg.proxy_pkgs),
            go_list_int(&cfg.proxy_marks)
        );
    }

    pub fn fast_tick(&self) {
        let dir = self.dir.clone();
        let nc = {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            self.load_config_hot(&mut maint)
        };
        if self.note_enabled(&nc) {
            return;
        }
        let trig = dir.join(crate::lists::RELOAD_TRIGGER_FILE).exists();
        if self.app.reload_app_rules(&dir, trig) {
            crate::ipt::apply_rules(&self.config(), &self.current_exempt_uids(), self.bp_present.load(Ordering::Relaxed));
            self.clear_decision_caches();
        }
        self.app.flush_app_domains(&dir);
        if self.lists.reload_small_if_changed(self.lists.consume_reload_trigger()) {
            self.clear_decision_caches();
            let (_, _, ub, uw, sc) = self.lists.counts();
            crate::logf!(
                "small lists reloaded: user_block={} user_white={} safety={} safety_wild={}",
                ub,
                uw,
                sc,
                self.lists.safety_wild_count()
            );
            self.lists.write_counts(&dir);
        }
        if self.sync_switches(&nc) {
            let cfg = self.config();
            crate::ipt::apply_rules(&cfg, &self.refresh_exempt(), self.bp_present.load(Ordering::Relaxed));
            self.clear_decision_caches();
            self.log_filter_change(&cfg);
        }
        // doh_nets signature watch
        let sig = stat_sig(&dir.join("doh_nets.txt"));
        let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
        if !sig.exists && maint.doh_seen {
            if !maint.doh_warned {
                maint.doh_warned = true;
                crate::logf!("warning: doh_nets.txt disappeared — keeping previous DoH CIDR rules");
            }
        } else if sig.exists && !sig.equal(&maint.doh_sig) {
            maint.doh_seen = true;
            maint.doh_warned = false;
            if self.config().doh_filter {
                drop(maint);
                crate::ipt::apply_rules(&self.config(), &self.current_exempt_uids(), self.bp_present.load(Ordering::Relaxed));
                self.clear_decision_caches();
                crate::logf!("doh_nets.txt changed, rules re-applied");
                let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                if stat_sig(&dir.join("doh_nets.txt")).equal(&sig) {
                    maint.doh_sig = sig;
                }
            } else {
                maint.doh_sig = sig;
            }
        } else if sig.exists {
            maint.doh_seen = true;
        }
    }

    pub fn slow_tick(&self) {
        let dir = self.dir.clone();
        let nc = {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            self.load_config_hot(&mut maint)
        };
        if self.note_enabled(&nc) {
            return;
        }
        let filters_changed = self.sync_switches(&nc);
        {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            maint.ebpf.sync(&dir, nc.ipblk_mode);
        }
        if self.lists.reload_if_changed() {
            self.clear_decision_caches();
            let (bc, wc, _, _, sc) = self.lists.counts();
            let (wb, ww) = self.lists.wild_counts();
            crate::logf!(
                "lists reloaded: rules={} whitelist={} safety={} safety_wild={} wild_block={} wild_allow={}",
                bc,
                wc,
                sc,
                self.lists.safety_wild_count(),
                wb,
                ww
            );
            self.lists.write_counts(&dir);
        }
        let mut presence_changed = false;
        let (now_present, why) = crate::boxproxy::detect_box_proxy_detail();
        {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            if now_present {
                maint.bp_absent = 0;
                if !self.bp_present.load(Ordering::Relaxed) {
                    self.bp_present.store(true, Ordering::Relaxed);
                    crate::boxproxy::write_box_proxy_state(&dir, true);
                    crate::logf!("boxproxy detection changed: present (exemptions on, reason={})", why);
                    presence_changed = true;
                }
            } else if self.bp_present.load(Ordering::Relaxed) {
                maint.bp_absent += 1;
                if maint.bp_absent >= BP_ABSENT_SAMPLES {
                    maint.bp_absent = 0;
                    self.bp_present.store(false, Ordering::Relaxed);
                    crate::boxproxy::write_box_proxy_state(&dir, false);
                    crate::logf!(
                        "boxproxy detection changed: absent (exemptions off, reason={}, confirmed over {} samples)",
                        why,
                        BP_ABSENT_SAMPLES
                    );
                    presence_changed = true;
                }
            }
        }
        let before = self.current_exempt_uids();
        let uids = self.refresh_exempt();
        if filters_changed || presence_changed || uids != before {
            let cfg = self.config();
            crate::ipt::apply_rules(&cfg, &uids, self.bp_present.load(Ordering::Relaxed));
            self.clear_decision_caches();
            if filters_changed {
                self.log_filter_change(&cfg);
            } else if !presence_changed {
                crate::logf!("proxy uid exemptions refreshed: {}", go_list_int(&uids));
            }
        }
        self.app.prune_app_sync(&dir);
        self.flows.cleanup_expired();
        let now_mono = crate::sys::mono_secs();
        self.probes.lock().unwrap_or_else(|e| e.into_inner()).sweep(now_mono);
        self.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).sweep(now_mono);
        self.dns_probes.lock().unwrap_or_else(|e| e.into_inner()).sweep(now_mono);
        let now = crate::sys::now_unix();
        if self.ip_verdict.reload_if_changed(&dir, now) {
            let (b, a) = self.ip_verdict.counts();
            crate::logf!("ip verdict cache reloaded: block_ips={} allow_ips={}", b, a);
        }
        self.ip_verdict.cleanup(now);
        self.ip_verdict.persist_if_due(now, false);
        // chain self-heal, probe at most once a minute
        let do_check = {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            if now - maint.chain_check_at >= 60 {
                maint.chain_check_at = now;
                true
            } else {
                false
            }
        };
        if do_check && !crate::ipt::chain_hooked(&self.config()) {
            crate::ipt::apply_rules(&self.config(), &self.current_exempt_uids(), self.bp_present.load(Ordering::Relaxed));
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            if now - maint.chain_heal_at > 600 {
                maint.chain_heal_at = now;
                crate::logf!("chain missing (early boot?), re-applying rules");
            }
        }
        let (bc, wc, _, _, _) = self.lists.counts();
        self.blog.flush_if_dirty(bc, wc);
        self.blog.flush_observe_if_due();
        self.conn_log.persist(&dir);
    }
}

// ---- queue opening with worker shards ----

type HandlerFn = fn(&Daemon, &Queue, Attribute);

fn open_queue(
    daemon: &Arc<Daemon>,
    num: u16,
    handler: HandlerFn,
    on_fatal: Arc<dyn Fn() + Send + Sync>,
) -> std::io::Result<(Arc<Queue>, std::thread::JoinHandle<()>)> {
    let max_pkt: u32 = match num {
        QUEUE_DNS | QUEUE_DNS_RESP => 4096,
        QUEUE_QUIC => 8192,
        _ => 16384,
    };
    let q = Queue::open(num, max_pkt)?;
    let workers = if num == QUEUE_DNS || num == QUEUE_DNS_RESP { 4 } else { 2 };
    let mut senders = Vec::new();
    for _ in 0..workers {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Attribute>(512);
        senders.push(tx);
        let daemon = daemon.clone();
        let q2 = q.clone();
        std::thread::spawn(move || {
            while let Ok(attr) = rx.recv() {
                handler(&daemon, &q2, attr);
            }
        });
    }
    let mut qeh = QueueErrHandler::new(num);
    qeh.on_fatal = Some(on_fatal);
    let qeh = Arc::new(qeh);
    let q_recv = q.clone();
    let handle = std::thread::spawn(move || {
        let senders = senders;
        let q_hook = q_recv.clone();
        recv_loop(q_recv, qeh, move |attr| {
            let pi = attr
                .payload
                .as_ref()
                .and_then(|p| nora_packet::parse_packet(p));
            let shard = (packet_shard(pi.as_ref(), num) % workers as u32) as usize;
            match senders[shard].try_send(attr.clone()) {
                Ok(()) => {}
                Err(std::sync::mpsc::TrySendError::Full(attr)) => {
                    verdict(&q_hook, &attr, true);
                    note_queue_overflow(num);
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(attr)) => {
                    verdict(&q_hook, &attr, true);
                }
            }
        });
    });
    Ok((q, handle))
}

// ---- locks ----

fn acquire_lock(path: &Path) -> std::io::Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)?;
    use std::os::unix::io::AsRawFd;
    let r = unsafe { crate::sys::flock(f.as_raw_fd(), crate::sys::LOCK_EX | crate::sys::LOCK_NB) };
    if r != 0 {
        return Err(crate::sys::last_err());
    }
    let _ = f.set_len(0);
    use std::io::Write;
    let _ = writeln!(&f, "{}", crate::sys::getpid_safe());
    Ok(f)
}

// ---- run / stop / status ----

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn on_signal(_sig: i32) {
    SIGNAL_STOP.store(true, Ordering::Relaxed);
}

pub fn run() -> i32 {
    crate::detach::close_inherited_fds();
    crate::tz::init_timezone();
    let dir = data_dir();
    let cfg = load_config(&dir.join("config"));
    crate::log::set_logging(cfg.logging);
    if !cfg.enabled {
        crate::logf!("ENABLED=0, not starting");
        return 0;
    }
    if let Err(e) = std::fs::create_dir_all(&dir) {
        crate::logf!("cannot acquire daemon lock in {}: {} — refusing to start", dir.display(), crate::sys::err_str(&e));
        return 4;
    }
    let _lock = match acquire_lock(&dir.join("daemon.lock")) {
        Ok(f) => f,
        Err(e) => {
            if e.raw_os_error() == Some(11) {
                crate::logf!(
                    "another nora-adblockd instance holds the lock in {} — refusing to start (not touching its rules/pidfile)",
                    dir.display()
                );
            } else {
                crate::logf!(
                    "cannot acquire daemon lock in {}: {} — refusing to start",
                    dir.display(),
                    crate::sys::err_str(&e)
                );
            }
            return 4;
        }
    };
    let global_path = std::env::var("NORA_ADBLOCK_GLOBAL_LOCK")
        .unwrap_or_else(|_| "/data/adb/nora_adblock.daemon.lock".to_string());
    let _global_lock = match acquire_lock(Path::new(&global_path)) {
        Ok(f) => Some(f),
        Err(e) if e.raw_os_error() == Some(11) => {
            crate::logf!("another nora-adblockd track holds the global lock — refusing to start (not touching its rules/pidfile)");
            return 4;
        }
        Err(_) => None, // best effort
    };
    warn_bad_doh_nets();
    let mv = module_version();
    if std::env::var("NORA_ADBLOCK_ALLOW_VERSION_MISMATCH").as_deref() != Ok("1")
        && !mv.is_empty()
        && mv != DAEMON_VERSION
    {
        crate::logf!(
            "version mismatch: daemon={} module={} — refusing to start (old binary or partial install)",
            DAEMON_VERSION,
            mv
        );
        return 3;
    }
    let _ = std::fs::remove_file(dir.join("counts.env"));
    let _ = std::fs::remove_file(dir.join("verdict_fail"));
    let _ = std::fs::remove_file(dir.join("queue_overflow"));
    let pid = crate::sys::getpid_safe();
    let Some(start) = proc_starttime(pid) else {
        crate::logf!("cannot read own starttime from /proc — refusing to start with an unverifiable pidfile");
        return 5;
    };
    if start == 0 {
        crate::logf!("cannot read own starttime from /proc — refusing to start with an unverifiable pidfile");
        return 5;
    }
    let pid_path = dir.join("daemon.pid");
    let pid_body = format!("{pid} {start} {DAEMON_VERSION}\n");
    if let Err(e) = crate::util::write_file_atomic(&pid_path, pid_body.as_bytes()) {
        crate::logf!("write pidfile failed: {} — refusing to start", crate::sys::err_str(&e));
        return 5;
    }

    let quit = Arc::new(AtomicBool::new(false));
    let app = AppState::new();
    let daemon = Arc::new(Daemon {
        dir: dir.clone(),
        cfg: RwLock::new(Arc::new(cfg.clone())),
        lists: ListManager::new(&dir),
        blog: BlockLog::new(&dir),
        doh_log: DohRecorder::new(&dir),
        conn_log: ConnLogger::new(cfg.conn_log, cfg.conn_log_keep, cfg.conn_log_max),
        flows: FlowTable::new(),
        probes: Mutex::new(TcpProbeBuffer::new()),
        quic_probes: Mutex::new(QuicProbeBuffer::new()),
        dns_probes: Mutex::new(DnsTcpBuffer::new()),
        exempt: RwLock::new(HashSet::new()),
        bp_present: AtomicBool::new(false),
        app: app.clone(),
        ip_verdict: IpVerdictStore::new(),
        dns_seen: Mutex::new(HashMap::new()),
        dns_cache: RwLock::new(HashMap::new()),
        tcp_dns_blocked: AtomicU64::new(0),
        tcp_dns_log_at: Mutex::new(0),
        maint: Mutex::new(MaintState {
            cfg_sig: stat_sig(&dir.join("config")),
            cfg_sig_init: true,
            cfg_warned: false,
            doh_sig: stat_sig(&dir.join("doh_nets.txt")),
            doh_seen: stat_sig(&dir.join("doh_nets.txt")).exists,
            doh_warned: false,
            bp_absent: 0,
            chain_heal_at: 0,
            chain_check_at: 0,
            ebpf: EbpfManager::new(),
        }),
        quit: quit.clone(),
    });
    {
        let weak = Arc::downgrade(&daemon);
        app.set_clear_cb(Arc::new(move || {
            if let Some(d) = weak.upgrade() {
                d.clear_decision_caches();
            }
        }));
    }
    daemon.lists.reload_if_changed();
    daemon.app.load_app_domains(&dir);
    daemon.app.reload_app_rules(&dir, true);
    let now = crate::sys::now_unix();
    daemon.ip_verdict.load_learned(&dir, now);
    daemon.ip_verdict.reload_if_changed(&dir, now);
    daemon.lists.write_counts(&dir);
    daemon.blog.set_observe(cfg.block_observe, cfg.block_observe_keep, cfg.block_observe_uid);
    let (mut present, mut why) = crate::boxproxy::detect_box_proxy_detail();
    for _ in 0..5 {
        if present {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        let (p, w) = crate::boxproxy::detect_box_proxy_detail();
        present = p;
        why = w;
    }
    daemon.bp_present.store(present, Ordering::Relaxed);
    let (prev, prev_ok) = crate::boxproxy::read_box_proxy_state(&dir);
    if prev_ok && prev != present {
        crate::logf!(
            "boxproxy detection changed: {} -> {} (exemptions {}, reason={})",
            crate::boxproxy::box_proxy_word(prev),
            crate::boxproxy::box_proxy_word(present),
            crate::boxproxy::exemptions_word(present),
            why
        );
    } else if !present {
        crate::logf!(
            "boxproxy not detected at startup (reason={}) — uid 10381 exemptions are OFF until the core shows up",
            why
        );
    }
    crate::boxproxy::write_box_proxy_state(&dir, present);
    let bins = crate::ipt::iptables_bins();
    if bins.len() < 2 {
        crate::logf!(
            "warning: only {} iptables binary found — the missing address family is NOT filtered",
            go_list_str(&bins)
        );
    }
    let uids = daemon.refresh_exempt();
    crate::ipt::apply_rules(&cfg, &uids, present);
    let (bc, wc, _, _, sc) = daemon.lists.counts();
    let (wb, ww) = daemon.lists.wild_counts();
    crate::logf!(
        "started: version={} rules={} whitelist={} safety={} safety_wild={} wild_block={} wild_allow={} doh={} exempt_uids={} marks={} dns={} sni={} quic={} dot={} doh_filter={} doh_watch={} sni_reasm={} quic_mode={} dns_capture_root={} logging={} cloud_rules={} cloud_auto={} cloud_interval_h={} boxproxy={} exemptions={}",
        DAEMON_VERSION,
        bc,
        wc,
        sc,
        daemon.lists.safety_wild_count(),
        wb,
        ww,
        daemon.lists.doh_counts(),
        go_list_int(&uids),
        go_list_int(&cfg.proxy_marks),
        cfg.dns_filter,
        cfg.sni_filter,
        cfg.quic_filter,
        cfg.dot_filter,
        cfg.doh_filter,
        cfg.doh_watch,
        cfg.sni_reasm,
        cfg.quic_mode,
        cfg.dns_capture_root,
        cfg.logging,
        cfg.cloud_rules,
        cfg.cloud_auto,
        cfg.cloud_interval_hours,
        crate::boxproxy::box_proxy_word(present),
        crate::boxproxy::exemptions_word(present)
    );

    // open 4 queues, EPERM retry 30x500ms (hot takeover)
    let queue_specs: [(u16, &str, HandlerFn); 4] = [
        (QUEUE_DNS, "DNS", crate::handlers::handle_dns),
        (QUEUE_SNI, "SNI", crate::handlers::handle_sni),
        (QUEUE_QUIC, "QUIC", crate::handlers::handle_quic),
        (QUEUE_DNS_RESP, "DNSResp", crate::handlers::handle_dns_resp),
    ];
    let mut queues: Vec<Arc<Queue>> = Vec::new();
    let mut recv_handles = Vec::new();
    for (num, name, handler) in queue_specs {
        let quit2 = quit.clone();
        let on_fatal: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            crate::logf!("queue {} receive loop died — daemon stopping", num);
            quit2.store(true, Ordering::Relaxed);
        });
        let mut attempt = 0;
        let opened = loop {
            match open_queue(&daemon, num, handler, on_fatal.clone()) {
                Ok(v) => break Ok(v),
                Err(e) => {
                    if e.raw_os_error() != Some(crate::sys::EPERM) || attempt >= 30 {
                        break Err(e);
                    }
                    if attempt == 0 {
                        crate::logf!(
                            "open {} queue: {} — old daemon may still hold it, retrying",
                            name,
                            crate::sys::err_str(&e)
                        );
                    }
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            }
        };
        match opened {
            Ok((q, h)) => {
                queues.push(q);
                recv_handles.push(h);
            }
            Err(e) => {
                crate::logf!(
                    "open {} queue failed: {} — exiting, clearing rules",
                    name,
                    crate::sys::err_str(&e)
                );
                for q in &queues {
                    q.close();
                }
                crate::ipt::clear_rules();
                remove_pidfile_if_own(&pid_path, pid);
                return 1;
            }
        }
    }
    {
        let mut maint = daemon.maint.lock().unwrap_or_else(|e| e.into_inner());
        maint.ebpf.sync(&dir, cfg.ipblk_mode);
    }
    // maintenance thread
    let maint_done = Arc::new(AtomicBool::new(false));
    let maint_handle = {
        let daemon = daemon.clone();
        let quit = quit.clone();
        let maint_done = maint_done.clone();
        std::thread::spawn(move || {
            let mut last_fast = std::time::Instant::now();
            let mut last_slow = std::time::Instant::now();
            loop {
                if quit.load(Ordering::Relaxed) || SIGNAL_STOP.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
                if last_fast.elapsed() >= std::time::Duration::from_secs(2) {
                    last_fast = std::time::Instant::now();
                    daemon.fast_tick();
                }
                if last_slow.elapsed() >= std::time::Duration::from_secs(15) {
                    last_slow = std::time::Instant::now();
                    daemon.slow_tick();
                }
            }
            maint_done.store(true, Ordering::Relaxed);
        })
    };
    unsafe {
        crate::sys::signal(crate::sys::SIGTERM, on_signal as usize);
        crate::sys::signal(crate::sys::SIGINT, on_signal as usize);
        crate::sys::signal(crate::sys::SIGPIPE, 1); // SIG_IGN
    }
    loop {
        if SIGNAL_STOP.load(Ordering::Relaxed) {
            crate::logf!("stopping (signal)");
            break;
        }
        if quit.load(Ordering::Relaxed) {
            crate::logf!("stopping (ENABLED=0 in config)");
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    quit.store(true, Ordering::Relaxed);
    // wait maintenance <=30s
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !maint_done.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !maint_done.load(Ordering::Relaxed) {
        crate::logf!("maintenance tick did not exit within 30s — clearing rules anyway");
    }
    let _ = maint_handle;
    for q in &queues {
        q.close();
    }
    for h in recv_handles {
        let _ = h.join();
    }
    for q in &queues {
        q.close_fd();
    }
    {
        let mut maint = daemon.maint.lock().unwrap_or_else(|e| e.into_inner());
        maint.ebpf.shutdown(&dir);
    }
    daemon.ip_verdict.persist_if_due(crate::sys::now_unix(), true);
    let (bc, wc, _, _, _) = daemon.lists.counts();
    daemon.blog.flush(bc, wc);
    crate::ipt::clear_rules();
    remove_pidfile_if_own(&pid_path, pid);
    0
}

fn remove_pidfile_if_own(pid_path: &Path, pid: i32) {
    if let Ok(b) = std::fs::read(pid_path) {
        let text = String::from_utf8_lossy(&b);
        if let Some(first) = text.split_whitespace().next() {
            if first.parse::<i32>() == Ok(pid) {
                let _ = std::fs::remove_file(pid_path);
            }
        }
    }
}

fn read_pid() -> i32 {
    let Ok(b) = std::fs::read(data_dir().join("daemon.pid")) else { return 0 };
    let text = String::from_utf8_lossy(&b);
    match text.split_whitespace().next().and_then(|s| s.parse::<i32>().ok()) {
        Some(pid) if pid > 0 => pid,
        _ => 0,
    }
}

fn argv0_is_daemon(pid: i32) -> bool {
    match proc_cmdline(pid) {
        Some(parts) if !parts.is_empty() => crate::util::basename(parts[0].trim()) == "nora-adblockd",
        _ => false,
    }
}

fn owned_daemon(pid: i32) -> bool {
    if pid <= 0 || !argv0_is_daemon(pid) {
        return false;
    }
    let Ok(b) = std::fs::read(data_dir().join("daemon.pid")) else { return false };
    let text = String::from_utf8_lossy(&b);
    let fields: Vec<&str> = text.split_whitespace().collect();
    if fields.len() < 2 || fields[0] != pid.to_string() {
        return false;
    }
    let valid = fields[1].parse::<u64>().map(|n| n > 0).unwrap_or(false);
    valid
        && proc_starttime(pid)
            .map(|s| s.to_string() == fields[1])
            .unwrap_or(false)
}

fn process_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    if let Ok(b) = std::fs::read(format!("/proc/{pid}/stat")) {
        let s = String::from_utf8_lossy(&b);
        if let Some(i) = s.rfind(')') {
            if let Some(state) = s[i + 1..].split_whitespace().next() {
                return state != "Z" && state != "X";
            }
        }
        return true;
    }
    unsafe { crate::sys::kill(pid, 0) == 0 }
}

fn wait_process_gone(pid: i32, timeout_secs: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        if !process_alive(pid) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return !process_alive(pid);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

pub fn stop() -> i32 {
    let pid = read_pid();
    if owned_daemon(pid) {
        unsafe { crate::sys::kill(pid, crate::sys::SIGTERM) };
        if !wait_process_gone(pid, 5) {
            println!("nora-adblockd: pid {pid} ignored SIGTERM, sending SIGKILL");
            unsafe { crate::sys::kill(pid, crate::sys::SIGKILL) };
            if !wait_process_gone(pid, 3) {
                println!("nora-adblockd: pid {pid} still alive after SIGKILL — NOT stopped");
                return 1;
            }
        }
    } else if pid > 0 && argv0_is_daemon(pid) {
        println!(
            "nora-adblockd: pid {pid} looks like the daemon but identity cannot be verified (pidfile starttime) — NOT stopped"
        );
        return 1;
    } else if pid > 0 {
        let _ = std::fs::remove_file(data_dir().join("daemon.pid"));
    }
    crate::ipt::clear_rules();
    if !crate::ipt::chains_gone() {
        println!("nora-adblockd: chains/jumps still present after clear — NOT stopped");
        return 1;
    }
    println!("nora-adblockd: rules cleared, daemon stopped");
    0
}

pub fn status() -> i32 {
    let pid = read_pid();
    if pid > 0 && owned_daemon(pid) {
        println!("running pid={pid}");
    } else {
        println!("stopped");
    }
    println!("verdict_fail={}", read_verdict_fail());
    println!("queue_overflow={}", read_queue_overflow_total());
    0
}
