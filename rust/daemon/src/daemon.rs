//! Daemon core: state, verdict helpers, flow table, maintenance ticks,
//! run/stop/status. Port of Go main.go (handlers in handlers.rs).
use crate::apprules::AppState;
use crate::config::{exempt_uid_set, load_config, sorted_uids, Config};
use crate::connlog::ConnLogger;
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
    /// r220: Arc<str> 克隆零分配 (旧 String 每包 get_entry 深拷贝)。
    pub name: std::sync::Arc<str>,
    /// r220: 上次 connmark 直写时刻; 旁路命中重打节流 10s。
    pub stamped_unix: i64,
    /// r166 重传识别: SNI=ClientHello 载荷哈希, QUIC=DCID 哈希, 0=无。
    /// 同流重传包 tag 相同直接复用判定, 不再解析/解密/查表。
    pub tag: u64,
}

pub struct FlowTable {
    // r220: FxMap 替 SipHash (键为自家流四元组, 无 DoS 面)。
    m: Mutex<nora_adblock_engine::hash::FxMap<Vec<u8>, FlowEntry>>,
}
impl FlowTable {
    pub fn new() -> Self {
        FlowTable { m: Mutex::new(nora_adblock_engine::hash::fx_map()) }
    }
    /// r220: 旁路重打后更新戳 (不刷新判定 TTL)。
    pub fn touch_stamp(&self, key: &[u8]) {
        let mut g = self.m.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.get_mut(key) {
            e.stamped_unix = crate::sys::now_unix();
        }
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
    pub fn put_tagged(&self, key: Vec<u8>, blocked: bool, name: &str, tag: u64) {
        self.put_ttl_named_tag(key, blocked, 120, name, tag);
    }
    pub fn put_ttl(&self, key: Vec<u8>, blocked: bool, ttl_secs: i64) {
        self.put_ttl_named(key, blocked, ttl_secs, "");
    }
    fn put_ttl_named(&self, key: Vec<u8>, blocked: bool, ttl_secs: i64, name: &str) {
        self.put_ttl_named_tag(key, blocked, ttl_secs, name, 0);
    }
    fn put_ttl_named_tag(&self, key: Vec<u8>, blocked: bool, ttl_secs: i64, name: &str, tag: u64) {
        let now = crate::sys::now_unix();
        let mut g = self.m.lock().unwrap_or_else(|e| e.into_inner());
        if !g.contains_key(&key) && g.len() >= 16384 {
            g.retain(|_, e| now <= e.exp_unix);
        }
        if !g.contains_key(&key) && g.len() >= 16384 {
            // r220: 任意淘汰 1/8, 不再克隆全部键+排序 (旧版持锁
            // O(n log n) 分配, 满表时新流首包被拖住)。
            let drop_n = 16384 / 8;
            let keys: Vec<Vec<u8>> = g.keys().take(drop_n).cloned().collect();
            for k in keys {
                g.remove(&k);
            }
        }
        g.insert(
            key,
            FlowEntry {
                blocked,
                exp_unix: now + ttl_secs,
                name: std::sync::Arc::from(name),
                stamped_unix: now,
                tag,
            },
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
        let _ = std::fs::write(data_dir().join("run/verdict_fail"), format!("verdict_fail={n}\n"));
    }
}

pub fn read_verdict_fail() -> u64 {
    let Ok(b) = std::fs::read(data_dir().join("run/verdict_fail")) else { return 0 };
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
    let _ = std::fs::write(data_dir().join("run/queue_overflow"), sb);
}

pub fn read_queue_overflow_total() -> u64 {
    let Ok(b) = std::fs::read(data_dir().join("run/queue_overflow")) else { return 0 };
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

/// r216: grace 期标志 (Box 核心未起、豁免预装窗口)。放行
/// connmark 改打 CONN_MARK_GRACE 保存量直连 (见 rules.rs)。
pub static BOOT_GRACE_ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn verdict_decided(q: &Queue, a: &Attribute, accept: bool) {
    verdict_decided_fast(q, a, accept, true);
}

/// r220 旁路快放行: restamp=false 时跳过 ctnetlink 直写 (已判流
/// 10s 内重打过, connmark 已在; verdict 本身的 mark 位照打)。
/// 旁路若未生效包仍进队列, 10s 后自动重打重试, 不丢旁路机会。
pub fn verdict_decided_fast(q: &Queue, a: &Attribute, accept: bool, restamp: bool) {
    let Some(id) = a.packet_id else { return };
    // r196: ctnetlink 直写 connmark (诊断0008 临时旁路恒 0)。
    if restamp {
        if let Some(pkt) = a.payload.as_deref() {
        crate::nfqueue::set_connmark_for_packet(
            pkt,
            if accept {
                if BOOT_GRACE_ACTIVE.load(Ordering::Relaxed) {
                    crate::rules::CONN_MARK_GRACE
                } else {
                    crate::rules::CONN_MARK_ALLOW
                }
            } else {
                crate::rules::CONN_MARK_BLOCK
            },
            );
        }
    }
    if accept {
        // r167: 放行置 DECISION_ALLOW_MARK (保留原 mark 位, 不
        // 冲 app/proxy mark), mangle 链尾 CONNMARK 存
        // CONN_MARK_ALLOW。内核不支持队列 CONNTRACK flag 时
        // verdict connmark 被忽略 (真机 1445), 这条路不依赖它;
        // 支持时也一样生效。QUIC 在 filter 链无 CONNMARK
        // target, 仍走 verdict_quic 的 connmark。
        let mark = a.mark.unwrap_or(0) | crate::rules::DECISION_ALLOW_MARK;
        if let Err(e) = q.set_verdict_mark(id, true, mark) {
            note_verdict_fail(&e, id, true);
            if let Err(e) = q.set_verdict(id, true) {
                note_verdict_fail(&e, id, true);
            }
        }
        LAST_VERDICT_ID.store(id as u64, Ordering::Relaxed);
        return;
    }
    let mark = crate::rules::CONN_MARK_BLOCK;
    if let Err(e) = q.set_verdict_connmark(id, accept, mark) {
        note_verdict_fail(&e, id, accept);
        if let Err(e) = q.set_verdict(id, accept) {
            note_verdict_fail(&e, id, accept);
        }
    }
    LAST_VERDICT_ID.store(id as u64, Ordering::Relaxed);
}

pub fn verdict_quic(q: &Queue, a: &Attribute, accept: bool) {
    verdict_quic_fast(q, a, accept, true);
}

/// r220: 同 verdict_decided_fast, restamp=false 跳 ctnetlink 直写,
/// verdict connmark 照打 (filter 链旁路双保险保留一层)。
pub fn verdict_quic_fast(q: &Queue, a: &Attribute, accept: bool, restamp: bool) {
    // r164: 放行也打 connmark。旧版 accept 只 plain verdict，
    // REJ 链无旁路，QUIC 每包都进 NFQUEUE 用户态判定（速度
    // 主因）；现与 SNI 一致，判定后同连接后续包链上 RETURN。
    let Some(id) = a.packet_id else { return };
    let mark = if accept {
        if BOOT_GRACE_ACTIVE.load(Ordering::Relaxed) {
            crate::rules::CONN_MARK_GRACE
        } else {
            crate::rules::CONN_MARK_ALLOW
        }
    } else {
        crate::rules::CONN_MARK_BLOCK
    };
    // r196: QUIC 同走 ctnetlink 直写 (filter 链旁路)。
    if restamp {
        if let Some(pkt) = a.payload.as_deref() {
            crate::nfqueue::set_connmark_for_packet(pkt, mark);
        }
    }
    if let Err(e) = q.set_verdict_connmark(id, accept, mark) {
        note_verdict_fail(&e, id, accept);
        if let Err(e) = q.set_verdict(id, accept) {
            note_verdict_fail(&e, id, accept);
        }
    }
    LAST_VERDICT_ID.store(id as u64, Ordering::Relaxed);
}

pub fn packet_uid(a: &Attribute) -> u32 {
    a.uid.unwrap_or(0)
}

/// mark 豁免的 uid 门: uid0 或 uid 缺失才认 mark。
pub(crate) fn mark_exempt_uid_ok(uid: Option<u32>) -> bool {
    matches!(uid, None | Some(0))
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
    bp_mode: crate::boxproxy::ProxyMode,
    bp_mode_at: i64,
    bp_evidence: String,
    bp_reason: String,
    bp_ipblk_at: i64,
    chain_heal_at: i64,
    chain_check_at: i64,
    ipblk_converge_at: i64,
    captive_at: i64,
    captive_sig: FileSig,
    /// r210: captive 变化重挂节流 (诊断1404 每 180s 解析
    /// 轮转就整链 apply 一轮, churn 打断抖音长连接)。
    captive_apply_at: i64,
    captive_pending: bool,
    /// r211: 最近一次整链 apply 完成时刻。启动期 Box 出现/
    /// doh_nets/captive 三触发在 10s 内连打三轮 3s apply
    /// (诊断1437), doh/captive 这类非紧急重挂距上轮
    /// <30s 时推迟合并, 不在抖音打开窗口 churn。
    last_apply_at: i64,
    doh_defer_logged: bool,
    /// r213: 守护启动时刻。开机/刷入后首分钟是 Box 核心
    /// 自启、云更新、IP 灌装叠加窗口 (诊断1520: 15:19:00
    /// Box absent 豁免 OFF -> 15:19:20 present -> 15:19:31
    /// 整链重挂 7.3s -> 15:20:08 doh 再重挂, 抖音第一次
    /// 搜索正撞此窗, blocked.log 无抖音域名被拦)。
    /// 非紧急重挂 (doh/captive) 与 IP 灌装在此窗内推迟合并。
    boot_at: i64,
    /// r213: 上次状态 Box present 但开机核心未起时的豁免
    /// 宽限截止。宽限内按 present 装链 (uid/mark/captive
    /// bypass 一次到位), 核心起来不再 OFF->ON 整链重挂+
    /// 清判定缓存; 宽限过后仍 absent 才走连续样本确认关。
    bp_boot_grace_until: i64,
    /// r218 诊断1733: Box 模式认出后 grace 打标再延 60s
    /// 才关 (settle)。核心刚插入劫持时 mihomo 未必已能
    /// 稳定接 tproxy 新连接, 首开抖音搜索正撞此窗仍报
    /// 无网络; 延后关让这 60s 的新连接继续直连 (开机前
    /// 本就直连, 连续性优先), 到点 slow_tick 关标+换尾。
    /// 0 = 未排程。
    bp_grace_off_at: i64,
    ipblk_sync_pending: bool,
    ipblk_boot_defer_logged: bool,
    /// r200: reap_orphan_iptables 节流戳 (15s->60s)。
    reap_at: i64,
    /// r220 apply 避高峰: 判定速率采样 (fast_tick 2s) 与非紧急
    /// apply (doh/captive) 待办起始, 推迟有上限不无限拖。
    judged_sample_at: i64,
    judged_sample_count: i64,
    peak_judged_per_sec: i64,
    doh_pending_since: i64,
    captive_peak_since: i64,
    /// r220: 无用文件清理节流 (1h 一轮, 开机 10min 后首轮)。
    file_cleanup_at: i64,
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
    pub dns_resp_probes: Mutex<DnsTcpBuffer>,
    exempt: RwLock<HashSet<i32>>,
    pub bp_present: AtomicBool,
    /// r154 有效豁免 mark 集（PROXY_MARKS + 安全 TPROXY mark），
    /// 与配置文件里的 PROXY_MARKS 分开存，避免热重载误判变更。
    eff_marks: RwLock<Vec<u32>>,
    pub app: Arc<AppState>,
    pub ip_verdict: IpVerdictStore,
    dns_seen: Mutex<nora_adblock_engine::hash::FxMap<u64, i64>>,
    dns_cache: RwLock<nora_adblock_engine::hash::FxMap<String, (bool, bool, bool, bool, bool, i64)>>,
    /// r166 SNI/QUIC 单名判定缓存 (name,class)->(blocked,doh_only,explicit,doh_match,exp_ms)。
    /// 名单/小名单/开关变更走 clear_decision_caches 清空; app 放行救回不进缓存、命中后现查。
    /// r200: name -> 32 个 class 槽 (class 5 bit), 查缓存零分配
    /// (旧版每包 (name.to_string(), class) 构造键)。
    cand_cache: RwLock<nora_adblock_engine::hash::FxMap<String, [Option<(bool, bool, bool, bool, i64)>; 32]>>,
    /// r219: AI 自学习打分 (engine::LearnAi), 落盘 learnai.tsv。
    pub learn_ai: Mutex<nora_adblock_engine::LearnAi>,
    learn_ai_saved_at: Mutex<i64>,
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

    /// r215 诊断1550: 名单重载只清名字缓存, 保留 flows/probes。
    /// 开机云更新 15:49:24 lists reloaded 全清, 首开抖音在途流
    /// 中途重新入队判定; 已判流保留到自然过期, 新连接按新名单。
    pub fn clear_name_caches(&self) {
        self.dns_cache.write().unwrap_or_else(|e| e.into_inner()).clear();
        self.cand_cache.write().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn clear_decision_caches(&self) {
        self.flows.clear();
        self.probes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.dns_probes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.dns_resp_probes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.dns_cache.write().unwrap_or_else(|e| e.into_inner()).clear();
        self.cand_cache.write().unwrap_or_else(|e| e.into_inner()).clear();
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

    pub fn effective_marks(&self) -> Vec<u32> {
        self.eff_marks.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 挂链统一入口：cfg 的 proxy_marks 换成有效集（配置+探测
    /// TPROXY mark），present 门控在 rules 生成层。
    pub fn apply_rules_now(&self, cfg: &Config, uids: &[i32]) {
        let mut c = cfg.clone();
        let eff = self.effective_marks();
        if !eff.is_empty() {
            c.proxy_marks = eff;
        }
        c.boot_grace = BOOT_GRACE_ACTIVE.load(Ordering::Relaxed);
        crate::ipt::apply_rules(&c, uids, self.bp_present.load(Ordering::Relaxed));
        // r211: 记录完成时刻供 doh/captive 防抖 (见 MaintState)。
        // r214 诊断1536: 本轮 apply 已带最新 captive_ips 装链,
        // pending 必须清掉且节流从本轮起算。旧版 captive_apply_at
        // 恒 0, Box 出现整链重挂后 31s captive 又单独 apply
        // 一轮 (658ms), 开机窗口连打两轮打断首开应用。
        let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
        maint.last_apply_at = crate::sys::now_unix();
        maint.captive_pending = false;
        maint.captive_apply_at = maint.last_apply_at;
        maint.doh_defer_logged = false;
    }


    fn cfg_for_chain_check(&self) -> Config {
        let mut c = (*self.config()).clone();
        let eff = self.effective_marks();
        if !eff.is_empty() {
            c.proxy_marks = eff;
        }
        c
    }

    pub fn is_mark_exempt_cfg(&self, a: &Attribute, cfg: &Config) -> bool {
        // 补漏: mark 豁免加 uid 条件与 QUIC 对齐 —— 只认
        // uid0 (Box 核心/root 代发) 或 uid 缺失 (入站/内核
        // 代发拿不到 uid); 已知 app uid 带 proxy/self mark
        // 不豁免, 照常判定 (r172 QUIC 已双认, SNI/DNS/DNSResp
        // 此前只认 mark, app 包带 mark 整段跳判定)。
        if !mark_exempt_uid_ok(a.uid) {
            return false;
        }
        let Some(mark) = a.mark else { return false };
        if mark & SELF_MARK == SELF_MARK {
            return true;
        }
        // r154 三认门控：Box 核心不在跑，proxy mark 不豁免（与
        // 链内 mark RETURN 的装卸口径一致）。
        if !self.bp_present.load(Ordering::Relaxed) {
            return false;
        }
        // r171: captive bypass mark 不算判定豁免 (链面同口径,
        // 见 rules::CAPTIVE_BYPASS_MARK)。打标包进 SNI/QUIC
        // 队列后在这里被豁免就白进了; 探测域名由 judge_single/
        // dns_decide 放行, 共 IP 其它域名照常判定。带 proxy 位
        // 的 0x3000000 仍豁免 (真 Box 已接管的包)。
        // r200: 原地迭代不克隆 Vec (每包热路径)。
        let hit = |marks: &[u32]| {
            marks.iter().any(|m| {
                *m != 0
                    && !(cfg.wifi_captive_fix && *m == crate::rules::CAPTIVE_BYPASS_MARK)
                    && mark & m == *m
            })
        };
        let eff = self.eff_marks.read().unwrap_or_else(|e| e.into_inner());
        if eff.is_empty() {
            hit(&cfg.proxy_marks)
        } else {
            hit(&eff)
        }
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

    /// r219: AI 自学习钩子。名单已拦 -> 正样本训练; 明确放行
    /// -> 负样本; 未知 -> 打分判定 (业务名/保护裸域/共享 CDN
    /// 永不 AI 拦, 防误杀)。返回是否 AI 拦截。
    pub fn learn_ai_judge(&self, name: &str, blocked: bool, explicit: bool, cfg: &Config) -> bool {
        if !cfg.learn_ai || name.is_empty() {
            return false;
        }
        let mut ai = self.learn_ai.lock().unwrap_or_else(|e| e.into_inner());
        if blocked {
            ai.train(name, 1.0, 1.0);
            return false;
        }
        if explicit {
            ai.train(name, 0.0, 1.0);
            return false;
        }
        if nora_adblock_engine::domain::is_business_name(name)
            || nora_adblock_engine::domain::is_protected_bare_domain(name)
            || nora_adblock_engine::domain::is_shared_cdn_name(name)
        {
            return false;
        }
        let (block, score) = ai.decide_unknown(name, crate::sys::now_unix());
        if block {
            crate::logf!("learnai block: {} score={:.3}", name, score);
        }
        block
    }

    /// r219: 自学习落盘 (原子写 + 面板统计文件), slow_tick
    /// 节流调用; 清空触发文件 learnai.clear 由面板命令落。
    pub fn learn_ai_persist(&self, force: bool) {
        let now = crate::sys::now_unix();
        {
            let mut saved = self.learn_ai_saved_at.lock().unwrap_or_else(|e| e.into_inner());
            if !force && now - *saved < 120 {
                return;
            }
            *saved = now;
        }
        let (body, stats) = {
            let mut ai = self.learn_ai.lock().unwrap_or_else(|e| e.into_inner());
            ai.prune(now);
            if !ai.dirty && !force {
                return;
            }
            ai.dirty = false;
            let mut stats = format!(
                "learnai_samples={}\nlearnai_blocks={}\nlearnai_entries={}\n",
                ai.samples,
                ai.ai_blocks,
                ai.entries.len()
            );
            for (i, (d, score, hits, blocks)) in ai.top_entries(5).into_iter().enumerate() {
                stats.push_str(&format!(
                    "learnai_top{}={} score={} hits={} blocks={}\n",
                    i + 1,
                    d,
                    score,
                    hits,
                    blocks
                ));
            }
            (ai.serialize(), stats)
        };
        let _ = crate::util::write_file_atomic(&self.dir.join("learnai.tsv"), body.as_bytes());
        let _ = crate::util::write_file_atomic(&self.dir.join("run/learnai.stats"), stats.as_bytes());
    }

    pub fn dns_decide(&self, name: &str, cfg: &Config) -> (bool, bool, bool) {
        // r171: captive 探测域名 DNS 绝不拦 (拦了探测解析不到
        // IP, WiFi 直接报无互联网), 与 SNI 侧 judge_single 同口径。
        if cfg.wifi_captive_fix && crate::rules::is_captive_domain(name) {
            return (false, false, false);
        }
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
        let (mut blocked, doh_only, doh_match) =
            engine.decide_dns(name, cfg.doh_filter, cfg.doh_watch, crate::sys::now_unix());
        // r219: AI 自学习 (缓存未命中才走, 热路径零额外开销)。
        let explicit = !blocked && engine.explicit_allow(name, crate::sys::now_unix());
        if self.learn_ai_judge(name, blocked, explicit, cfg) {
            blocked = true;
        }
        let mut g = self.dns_cache.write().unwrap_or_else(|e| e.into_inner());
        // r220: 容量 8192->16384; 满时先清过期再任意淘汰 1/8,
        // 不再 clear 全表 (旧版满表瞬间热名全冷、判定雪崩)。
        if g.len() >= 16384 && !g.contains_key(name) {
            g.retain(|_, v| now_ms < v.5);
            if g.len() >= 16384 {
                let keys: Vec<String> = g.keys().take(16384 / 8).cloned().collect();
                for k in keys { g.remove(&k); }
            }
        }
        g.insert(
            name.to_string(),
            (blocked, doh_only, doh_match, cfg.doh_filter, cfg.doh_watch, now_ms + 120_000),
        );
        (blocked, doh_only, doh_match)
    }

    /// r166: SNI/QUIC 单候选名判定, 60s 缓存。诊断 1347 SNI 判定
    /// 10420 次/日而域名高度重复, 每次走 ~10 张后缀表+通配桶。
    /// 返回 (blocked, doh_only, first_explicit, doh_match);
    /// app 放行同步集救回在缓存外现查 (学习更新即时生效)。
    pub fn judge_single(
        &self,
        name: &str,
        dst_port: u16,
        cfg: &Config,
        want_watch: bool,
        app_allow: &nora_adblock_engine::app::AppAllowSync,
    ) -> (bool, bool, bool, bool) {
        // r171: captive 探测域名 SNI/QUIC 绝不拦 (见 dns_decide)。
        if cfg.wifi_captive_fix && crate::rules::is_captive_domain(name) {
            return (false, false, true, false);
        }
        let class: u8 = (crate::rules::is_dot_port(dst_port) as u8)
            | (cfg.sni_filter as u8) << 1
            | (cfg.doh_filter as u8) << 2
            | (cfg.dot_filter as u8) << 3
            | (want_watch as u8) << 4;
        let now_ms = crate::sys::mono_ms() as i64;
        let cached = {
            let g = self.cand_cache.read().unwrap_or_else(|e| e.into_inner());
            g.get(name)
                .and_then(|slots| slots[(class & 31) as usize])
                .filter(|v| now_ms < v.4)
                .map(|v| (v.0, v.1, v.2, v.3))
        };
        let (mut blocked, mut doh_only, explicit, doh_match) = match cached {
            Some(v) => v,
            None => {
                let engine = self.lists.engine();
                let sw = nora_adblock_engine::Switches {
                    sni_filter: cfg.sni_filter,
                    doh_filter: cfg.doh_filter,
                    dot_filter: cfg.dot_filter,
                };
                let v = engine.candidate_judge(
                    name,
                    dst_port,
                    sw,
                    true,
                    want_watch,
                    crate::sys::now_unix(),
                );
                // r219: AI 自学习同 DNS 口径 (DoH-only 不训练)。
                let ai_block = !v.doh_only
                    && self.learn_ai_judge(name, v.blocked, v.explicit_allow, cfg);
                let out = (v.blocked || ai_block, v.doh_only, v.explicit_allow, v.doh_match);
                let mut g = self.cand_cache.write().unwrap_or_else(|e| e.into_inner());
                // r220: 同 dns_cache 扩容+分批淘汰, 不清全表。
                if !g.contains_key(name) && g.len() >= 16384 {
                    g.retain(|_, slots| {
                        slots.iter().any(|s| s.is_some_and(|v| now_ms < v.4))
                    });
                    if g.len() >= 16384 {
                        let keys: Vec<String> = g.keys().take(16384 / 8).cloned().collect();
                        for k in keys { g.remove(&k); }
                    }
                }
                g.entry(name.to_string()).or_insert([None; 32])[(class & 31) as usize] =
                    Some((out.0, out.1, out.2, out.3, now_ms + 120_000));
                out
            }
        };
        if blocked && app_allow.covers(name) {
            blocked = false;
            doh_only = false;
        }
        (blocked, doh_only, explicit, doh_match)
    }

    pub fn dns_count_once(&self, name: &str, uid: u32) -> bool {
        // r154: (name,uid) 哈希成 u64 作键，热路径零分配；
        // 碰撞只影响 1s 统计去重，不影响判定。
        let mut key: u64 = 0xcbf29ce484222325 ^ (uid as u64).wrapping_mul(0x100000001b3);
        for b in name.bytes() {
            key ^= b as u64;
            key = key.wrapping_mul(0x100000001b3);
        }
        let now = crate::sys::mono_ms() as i64;
        let mut g = self.dns_seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = g.get(&key) {
            if now - last < 1000 {
                return false;
            }
        }
        if g.len() >= 16384 {
            g.retain(|_, v| now - *v >= 1000);
            if g.len() >= 16384 {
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
        let t0 = std::time::Instant::now();
        // r200: 兜底端口扩 80/3128/853/784, 门控见
        // rules::ech_fallback_port_ok (sni/dot/doh)。
        if !crate::rules::ech_fallback_port_ok(pi.dst_port, cfg) {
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
        self.blog.record_judged_layer(crate::stats::Layer::Ech, hit, t0.elapsed().as_micros() as i64);
        if hit {
            domain
        } else {
            None
        }
    }

    pub fn learn_ip_verdict_judged(&self, pi: &PktInfo, name: &str, blocked: bool, explicit_allow: bool) {
        // r200: 只从 https alt 口学习; 80/853 (及 3128 代理/
        // 784 解析器共 IP) 不学习, 防共 IP 污染兜底表。
        if !crate::rules::is_https_port(pi.dst_port) {
            return;
        }
        // r207: 与 DNS 响应侧 (handlers r201) 同口径: 被拦名在
        // 共享 CDN (含字节系) 下时其 IP 整片共用, block 学习
        // 降级 seen (blocked=false, explicit=false), 不记 block
        // 关联防 ECH 兜底误杀同 IP 正常流量。放行侧不降级,
        // explicit allow 否决价值保留。
        let shared_block =
            blocked && nora_adblock_engine::domain::is_shared_cdn_name(name);
        self.ip_verdict.learn(
            pi.dst,
            name,
            blocked && !shared_block,
            explicit_allow && !shared_block,
            crate::sys::now_unix(),
        );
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
            || nc.proxy_marks != old.proxy_marks
            || nc.wifi_captive_fix != old.wifi_captive_fix;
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
        next.wifi_captive_fix = nc.wifi_captive_fix;
        next.learn_ai = nc.learn_ai;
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

    /// r220 apply 避高峰纯判定: 判定速率超阈值且待办未超上限
    /// 才推迟非紧急 apply (doh/captive); 紧急路径不走这里。
    pub(crate) fn peak_defer(rate_per_sec: i64, pending_since: i64, now: i64, max_defer_s: i64) -> bool {
        rate_per_sec > 150 && pending_since > 0 && now - pending_since < max_defer_s
    }

    pub fn fast_tick(&self) {
        let dir = self.dir.clone();
        // r220: 判定速率采样 (2s 一轮), 供 doh/captive 避高峰。
        {
            let now = crate::sys::now_unix();
            let judged = self.blog.judged_total();
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            if maint.judged_sample_at > 0 && now > maint.judged_sample_at {
                let delta = (judged - maint.judged_sample_count).max(0);
                maint.peak_judged_per_sec = delta / (now - maint.judged_sample_at);
            }
            maint.judged_sample_at = now;
            maint.judged_sample_count = judged;
        }
        let nc = {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            self.load_config_hot(&mut maint)
        };
        if self.note_enabled(&nc) {
            return;
        }
        // r219: 面板一键清自学习 (learnai.clear 触发文件)。
        if dir.join("run/learnai.clear").exists() {
            let _ = std::fs::remove_file(dir.join("run/learnai.clear"));
            self.learn_ai.lock().unwrap_or_else(|e| e.into_inner()).clear();
            self.clear_name_caches();
            self.learn_ai_persist(true);
            crate::logf!("learnai cleared by panel");
        }
        let trig = dir.join(crate::lists::RELOAD_TRIGGER_FILE).exists();
        if self.app.reload_app_rules(&dir, trig) {
            self.apply_rules_now(&self.config(), &self.current_exempt_uids());
            self.clear_decision_caches();
        }
        self.app.flush_app_domains(&dir);
        let trig_consumed = self.lists.consume_reload_trigger();
        // r116: reload.trigger 到达即热重载大名单（旧版只重读小名单，
        // 大名单等 15s slowTick，云下载 1s 完成却 56s 才生效）。
        if trig_consumed && self.lists.reload_if_changed() {
            self.clear_name_caches();
            let (bc, wc, _, _, sc) = self.lists.counts();
            crate::logf!(
                "lists reloaded: rules={} whitelist={} safety={} safety_wild={} wild_block={} wild_allow={}",
                bc, wc, sc, self.lists.safety_wild_count(),
                self.lists.wild_counts().0, self.lists.wild_counts().1
            );
            self.lists.write_counts(&dir);
            self.maybe_ipblk_converge();
        }
        if trig_consumed {
            // r194: 热重载 ack 落盘 (重载后计数, 不变也写),
            // cloud 等 ack 不再只扫日志 20s 误判重启 (2311)。
            let (bc0, wc0, _, _, _) = self.lists.counts();
            let _ = std::fs::write(
                dir.join("run/reload.ack"),
                format!("{} rules={} whitelist={}\n", crate::sys::now_unix(), bc0, wc0),
            );
        }
        if self.lists.reload_small_if_changed(trig_consumed) {
            self.clear_name_caches();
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
            self.apply_rules_now(&cfg, &self.refresh_exempt());
            self.clear_decision_caches();
            self.log_filter_change(&cfg);
        }
        // doh_nets signature watch
        let sig = stat_sig(&dir.join("lists/doh_nets.txt"));
        let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
        if !sig.exists && maint.doh_seen {
            if !maint.doh_warned {
                maint.doh_warned = true;
                crate::logf!("warning: doh_nets.txt disappeared — keeping previous DoH CIDR rules");
            }
        } else if sig.exists && !sig.equal(&maint.doh_sig) {
            maint.doh_seen = true;
            maint.doh_warned = false;
            // r220: 高峰期 (判定>150/s) 非紧急 doh apply 推迟,
            // 最多拖 300s 必落 (DoH CIDR 晚跟无害, 整链 churn
            // 打断在途连接才是卡顿源); 紧急 apply 不受影响。
            if maint.doh_pending_since == 0 {
                maint.doh_pending_since = crate::sys::now_unix();
            }
            if self.config().doh_filter
                && ((maint.last_apply_at != 0 && crate::sys::now_unix() - maint.last_apply_at < 30)
                    || crate::sys::now_unix() - maint.boot_at < 300
                    || Self::peak_defer(
                        maint.peak_judged_per_sec,
                        maint.doh_pending_since,
                        crate::sys::now_unix(),
                        300,
                    ))
            {
                // r211/r213/r214: 不更新 doh_sig, 下轮 fast_tick
                // 重试合并; 只记一行防刷屏。开机云更新必改
                // doh_nets, 首开应用窗口不止 120s (诊断1536
                // 15:35:39 deferred, 120s 到点正撞用户刷抖音),
                // 延到开机 300s 后, DoH CIDR 晚跟上无害。
                if !maint.doh_defer_logged {
                    maint.doh_defer_logged = true;
                    crate::logf!(
                        "doh_nets.txt changed, re-apply deferred (boot/debounce/peak {} judged/s, r220)",
                        maint.peak_judged_per_sec
                    );
                }
            } else if self.config().doh_filter {
                drop(maint);
                self.apply_rules_now(&self.config(), &self.current_exempt_uids());
                self.clear_decision_caches();
                crate::logf!("doh_nets.txt changed, rules re-applied");
                let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                maint.doh_pending_since = 0;
                if stat_sig(&dir.join("lists/doh_nets.txt")).equal(&sig) {
                    maint.doh_sig = sig;
                }
            } else {
                maint.doh_sig = sig;
            }
        } else if sig.exists {
            maint.doh_seen = true;
        }
    }

    fn spawn_ipblk_sync(&self) {
        let moddir = self
            .dir
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("/data/adb/modules/nora_adblock"));
        let exe = crate::util::self_exe_string(&(moddir.join("nora-adblockd")));
        let _ = std::process::Command::new(&exe)
            .args(["--detach", "--"])
            .arg(&exe)
            .arg("ipblk-sync")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }

    /// r116: 档位2+名单到货但 IP 层 applied=0 时后台收敛灌装，
    /// 不靠面板打开/手动重选（diag 0250 开机+热重载后仍 0 条）。
    /// 60s 节流；apply 失败原因由 ipblk 本体落 ipblk.apply 如实报。
    fn maybe_ipblk_converge(&self) {
        if self.config().ipblk_mode != 2 {
            return;
        }
        let (bc, _, _, _, _) = self.lists.counts();
        if bc < 1000 {
            return;
        }
        let applied: i64 = std::fs::read_to_string(self.dir.join("run/ipblk.apply"))
            .ok()
            .and_then(|t| {
                t.lines().find_map(|l| {
                    l.strip_prefix("applied_total=")
                        .and_then(|v| v.trim().parse().ok())
                })
            })
            .unwrap_or(0);
        if applied > 0 {
            return;
        }
        let now = crate::sys::now_unix();
        {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            // r213: 开机首 45s 不灌 IP 层。诊断1520 灌装与
            // Box 自启/daemon apply 抢 xtables 锁, v6 跳转
            // 没挂上回退分桶截断, 首开应用正撞此窗。DNS/
            // SNI/QUIC 判定开机即在, IP 层晚 45s 无害;
            // slow_tick 每 15s 重试, 到点自动灌。
            if now - maint.boot_at < 180 {
                if !maint.ipblk_boot_defer_logged {
                    maint.ipblk_boot_defer_logged = true;
                    crate::logf!("ipblk converge deferred to boot+180s (r215 first-open window)");
                }
                return;
            }
            // r177: 规则未就绪时 converge 退避300s, 先让 daemon
            // apply 抢锁建链, 不再每60s spawn 灌装与 apply 对抢
            let rules_ok = std::fs::read_to_string(self.dir.join("run/rules.env"))
                .map(|s| s.lines().any(|l| l.trim() == "ok=1"))
                .unwrap_or(false);
            let gap = if rules_ok { 60 } else { 300 };
            if now - maint.ipblk_converge_at < gap {
                return;
            }
            maint.ipblk_converge_at = now;
        }
        let moddir = self
            .dir
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("/data/adb/modules/nora_adblock"));
        let exe = crate::util::self_exe_string(&(moddir.join("nora-adblockd")));
        crate::logf!("ipblk converge: mode=2 rules={bc} applied=0, background mode-converge");
        let _ = std::process::Command::new(&exe)
            .args(["--detach", "--"])
            .arg(&exe)
            .args(["mode-converge", "2"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }


    /// r168: captive 探测域 IP 同步。后台解析探测域落
    /// captive_ips.txt (只留公网 IP, 假 IP/私网剔除), 文件变了
    /// 重挂链让 bypass mark 规则跟上。解析失败保留旧文件。
    /// r171 诊断 1600: bypass 命中存在但探测 IP 与名单不完全
    /// 对齐 (conn1 v4 零命中、实际走别的 IP), 且 600s 一轮
    /// 跟不上 DNS 轮转。改 180s 一轮, 守护上游解析 + 系统
    /// 解析 (探测走的那条路, 答案最对齐) 并集, 再与旧文件
    /// 并集合并 (merge_captive_ips) 不删仍可能在用的旧 IP。
    fn captive_sync_tick(&self, now: i64) {
        if !self.config().wifi_captive_fix {
            return;
        }
        let sig = stat_sig(&self.dir.join("lists/captive_ips.txt"));
        let changed = {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            if sig.exists && !sig.equal(&maint.captive_sig) {
                maint.captive_sig = sig;
                true
            } else {
                false
            }
        };
        // r210: captive 变化只记 pending, 重挂最多 900s 一轮
        // 合并。bypass 名单旧 IP 多留无害, 新 IP 晚几分钟
        // 跟上只影响 WiFi 探测 bypass, 换整链不 churn。
        // Box 刚出现时 presence_changed 本就整链重挂带最新
        // 名单, 不受此节流影响。
        let mut do_apply = false;
        let mut deferred = false;
        {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            if changed {
                maint.captive_pending = true;
            }
            // r220: captive 同避高峰, 最多再拖 300s。
            if maint.captive_pending && maint.captive_peak_since == 0 {
                maint.captive_peak_since = now;
            }
            if maint.captive_pending
                && self.bp_present.load(Ordering::Relaxed)
                && (maint.captive_apply_at == 0 || now - maint.captive_apply_at >= 900)
                && !(maint.last_apply_at != 0 && now - maint.last_apply_at < 30)
                && !Self::peak_defer(maint.peak_judged_per_sec, maint.captive_peak_since, now, 300)
            {
                maint.captive_pending = false;
                maint.captive_peak_since = 0;
                maint.captive_apply_at = now;
                do_apply = true;
            } else if changed && maint.captive_pending {
                deferred = true;
            }
        }
        if do_apply {
            self.apply_rules_now(&self.config(), &self.current_exempt_uids());
            crate::logf!("captive_ips.txt changed, rules re-applied (probe bypass Box, r210 throttle 900s)");
        } else if deferred && self.bp_present.load(Ordering::Relaxed) {
            crate::logf!("captive_ips.txt changed, re-apply deferred (r210 throttle 900s)");
        } else if changed {
            // r195: bypass MARK 规则只在 Box 在场时装, Box 不在
            // 场重挂整链纯浪费: 抢 xtables 锁、清链计数 (旁路/
            // 探测自检恒样本不足)、apply 窗口拖卡网络。Box 出现
            // 时 presence_changed 会带最新 captive_ips 重挂。
            crate::logf!("captive_ips.txt changed, Box absent skip re-apply");
        }
        // r200: Box 不在场不解析 6 域 (bypass 规则只在 Box
        // 在场装, 解析纯耗电/耗网); 不更新 captive_at,
        // presence 变 present 时 slow_tick 清零立即补一轮。
        if !self.bp_present.load(Ordering::Relaxed) {
            return;
        }
        let due = {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            if now - maint.captive_at >= 180 {
                maint.captive_at = now;
                true
            } else {
                false
            }
        };
        if !due {
            return;
        }
        let dir = self.dir.clone();
        let _ = std::thread::Builder::new()
            .name("captive-resolve".into())
            .spawn(move || {
                let mut ips: Vec<std::net::IpAddr> = Vec::new();
                for host in crate::rules::CAPTIVE_DOMAINS {
                    // r171: 两路答案并集——守护上游 (223.5.5.5 等
                    // 直查) 与系统解析 (netd/AGH, 探测实际拿到
                    // 的答案)。系统解析失败不阻塞上游路。
                    let mut addrs: Vec<std::net::IpAddr> = Vec::new();
                    if let Ok(v) = crate::fetch::resolve_host(host) {
                        addrs.extend(v);
                    }
                    {
                        use std::net::ToSocketAddrs;
                        if let Ok(iter) = (*host, 443).to_socket_addrs() {
                            addrs.extend(iter.map(|a| a.ip()));
                        }
                    }
                    {
                        for ip in addrs {
                            let public = match ip {
                                std::net::IpAddr::V4(v4) => {
                                    !v4.is_private()
                                        && !v4.is_loopback()
                                        && !v4.is_link_local()
                                        && !v4.is_unspecified()
                                        && !(v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
                                }
                                std::net::IpAddr::V6(v6) => {
                                    !v6.is_loopback()
                                        && !v6.is_unspecified()
                                        && !v6.is_unicast_link_local()
                                }
                            };
                            if public && !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        }
                    }
                }
                if ips.is_empty() {
                    return;
                }
                // r171: 与旧文件并集合并, 新答案优先 (见
                // merge_captive_ips), 不因一轮轮转删掉在用 IP。
                let old = crate::rules::load_captive_ips(&dir);
                let ips = crate::rules::merge_captive_ips(&old, &ips, 32);
                let body = ips
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n";
                let path = dir.join("lists/captive_ips.txt");
                if std::fs::read_to_string(&path).unwrap_or_default() != body {
                    let _ = crate::util::write_file_atomic(&path, body.as_bytes());
                }
            });
    }

    pub fn slow_tick(&self) {
        // r219: AI 自学习节流落盘 (120s) + 过期清理。
        self.learn_ai_persist(false);
        let dir = self.dir.clone();
        let nc = {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            self.load_config_hot(&mut maint)
        };
        if self.note_enabled(&nc) {
            return;
        }
        let filters_changed = self.sync_switches(&nc);
        if self.lists.reload_if_changed() {
            self.clear_name_caches();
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
        // r154 三认跟随：进程（present 迟滞）+ uid（packages.list
        // 实时解析）+ mark（配置 + 探测 TPROXY mark）。任一变化
        // 重挂链、写 state v2，档位2 时后台 ipblk-sync 让 IP 层
        // 豁免头同步跟随（Box 重启换 uid 不等 refresh）。
        let mut presence_changed = false;
        let (now_present, why) = crate::boxproxy::detect_box_proxy_detail();
        {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            maint.bp_reason = why.to_string();
            if now_present {
                maint.bp_absent = 0;
                maint.bp_boot_grace_until = 0;
                if BOOT_GRACE_ACTIVE.load(Ordering::Relaxed) {
                    // r216: 核心刚出现立即探模式, 不等 unknown
                    // 20s 间隔, 尽快 heal 链序 + 关 grace 打标。
                    maint.bp_mode_at = 0;
                }
                if !self.bp_present.load(Ordering::Relaxed) {
                    self.bp_present.store(true, Ordering::Relaxed);
                    crate::logf!("boxproxy detection changed: present (exemptions on, reason={})", why);
                    presence_changed = true;
                }
            } else if crate::sys::now_unix() < maint.bp_boot_grace_until {
                // r213: 开机宽限内核心未起不计 absent 样本,
                // 豁免保持装好状态等核心自启 (见启动处)。
                maint.bp_absent = 0;
            } else if self.bp_present.load(Ordering::Relaxed) {
                maint.bp_absent += 1;
                if maint.bp_absent >= BP_ABSENT_SAMPLES {
                    maint.bp_absent = 0;
                    self.bp_present.store(false, Ordering::Relaxed);
                    crate::logf!(
                        "boxproxy detection changed: absent (exemptions off, reason={}, confirmed over {} samples)",
                        why,
                        BP_ABSENT_SAMPLES
                    );
                    presence_changed = true;
                    // r217: 此路 presence_changed 触发下方整链
                    // apply (boot_grace 已关, 尾生成 ALLOW),
                    // 不需 grace_just_off 原地替换。
                    BOOT_GRACE_ACTIVE.store(false, Ordering::Relaxed);
                    maint.bp_grace_off_at = 0;
                }
            }
        }
        let present = self.bp_present.load(Ordering::Relaxed);
        if presence_changed && present {
            // r200: Box 刚出现, captive 解析立即补一轮
            // (本 tick 末尾 captive_sync_tick 即到期)。
            self.maint.lock().unwrap_or_else(|e| e.into_inner()).captive_at = 0;
        }
        let mut marks_changed = false;
        let mut mode_changed = false;
        // r217: 本 tick 刚关 grace 打标, 链尾 grace 尾规则
        // 待原地换回 ALLOW (见下方 uids 刷新后处理)。
        let mut grace_just_off = false;
        {
            let now_s = crate::sys::now_unix();
            let due = {
                let maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                // r195 Box 网速: 模式探测一轮 8+ 条 iptables -S
                // + ip rule/route, 60s 一轮在 vivo legacy 上抢锁
                // 拖卡。已知模式/absent 拉到 300s; unknown 短
                // 重试 20s 尽快认出 TPROXY (永久 root 诊断
                // 2347 unknown 误报 + 豁免迟到)。presence 变化
                // 恒立即探。
                let interval = if maint.bp_mode == crate::boxproxy::ProxyMode::Unknown {
                    20
                } else {
                    300
                };
                presence_changed || now_s - maint.bp_mode_at >= interval
            };
            if due {
                let cfg = self.config();
                let info = crate::boxproxy::detect_proxy_mode(present, &cfg.proxy_marks);
                let eff = crate::boxproxy::effective_marks(&cfg.proxy_marks, &info.tproxy_marks);
                for m in &info.tproxy_marks {
                    if let Some(reason) = crate::boxproxy::mark_collision_reason(*m) {
                        if !cfg.proxy_marks.contains(m) {
                            crate::logf!(
                                "boxproxy tproxy mark 0x{:x} collides ({}) — NOT auto-exempted, relying on uid/order",
                                m, reason
                            );
                        }
                    }
                }
                if eff != self.effective_marks() {
                    *self.eff_marks.write().unwrap_or_else(|e| e.into_inner()) = eff.clone();
                    marks_changed = true;
                }
                let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                if info.mode != maint.bp_mode {
                    crate::logf!(
                        "boxproxy mode: {} -> {} (evidence: {})",
                        maint.bp_mode.word(),
                        info.mode.word(),
                        info.evidence
                    );
                    mode_changed = true;
                }
                maint.bp_mode = info.mode;
                maint.bp_evidence = info.evidence;
                maint.bp_mode_at = now_s;
                if BOOT_GRACE_ACTIVE.load(Ordering::Relaxed)
                    && info.mode != crate::boxproxy::ProxyMode::Unknown
                    && maint.bp_grace_off_at == 0
                {
                    // r218 诊断1733: 模式认出不立即关 grace
                    // 打标。诊断1733 时序: 守护 17:32:52 起、
                    // Box 17:33:12 认出 tproxy 并立即关标换
                    // 尾, 刚开机打开抖音搜索仍无网络——新连
                    // 接在核心刚插入劫持、mihomo 未稳的窗口
                    // 被改道 tproxy 失败。延 60s settle: 窗口
                    // 内新连接继续 grace 直连, 到点下方统一
                    // 关标+换尾 (r217 原地替换逻辑不变)。
                    maint.bp_grace_off_at = now_s + 60;
                    crate::logf!(
                        "boot grace settle: box mode={} recognized, grace marking stays 60s more (r218)",
                        info.mode.word()
                    );
                }
            }
        }
        // r218: settle 到点关 grace 打标 (slow_tick 15s 粒度,
        // 实际延 60-75s)。关标后下方 grace_just_off 原地换
        // 尾; 存量 grace 连接 guard 保直连到自然关闭。
        if BOOT_GRACE_ACTIVE.load(Ordering::Relaxed) {
            let due = {
                let maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                maint.bp_grace_off_at > 0
                    && crate::sys::now_unix() >= maint.bp_grace_off_at
            };
            if due {
                BOOT_GRACE_ACTIVE.store(false, Ordering::Relaxed);
                self.maint.lock().unwrap_or_else(|e| e.into_inner()).bp_grace_off_at = 0;
                grace_just_off = true;
                crate::logf!("boot grace marking off: settle done (r218 grace connmark guard stays)");
            }
        }
        let before = self.current_exempt_uids();
        let uids = self.refresh_exempt();
        let uids_changed = uids != before;
        let will_apply = filters_changed || presence_changed || uids_changed || marks_changed;
        // r217 诊断1725: grace 刚关就把 v4+v6 链尾 grace 尾
        // 规则 -R 原地换回 ALLOW, 新 SNI 放行连接不再被打
        // grace 绕 Box; 存量 grace 连接 guard 保直连到自然
        // 关闭。先 swap 再走下方分支: 本 tick 本就要整链
        // apply 时 swap 幂等无害 (apply 按已关的
        // BOOT_GRACE_ACTIVE 生成 ALLOW 尾, 且 apply 撞锁
        // 失败时尾也已换好); swap 失败且本 tick 无 apply
        // 才 fallback 整链 apply (不清判定缓存, 名单没变)。
        let mut grace_fallback_applied = false;
        if grace_just_off && !crate::ipt::swap_grace_tail_to_allow() && !will_apply {
            crate::logf!("boot grace tail swap failed — fallback full apply to restore ALLOW tail (r217)");
            let cfg = self.config();
            self.apply_rules_now(&cfg, &uids);
            grace_fallback_applied = true;
        }
        if will_apply {
            let cfg = self.config();
            self.apply_rules_now(&cfg, &uids);
            self.clear_decision_caches();
            if filters_changed {
                self.log_filter_change(&cfg);
            } else if uids_changed && !presence_changed {
                crate::logf!("proxy uid exemptions refreshed: {}", go_list_int(&uids));
            }
        } else if mode_changed && present && !grace_fallback_applied {
            // r213: 宽限装链后 Box 核心起来只剩链序问题
            // (Box 把自己插 OUTPUT 第 1 位)。只搬本模块
            // 跳转, 不整链重挂、不清判定缓存, 首开应用
            // 长连接不被 churn 打断 (诊断1520)。
            // fallback apply 内已 ensure_hook_order, 不重复。
            crate::ipt::heal_hook_order(&self.cfg_for_chain_check());
        }
        if presence_changed || mode_changed || uids_changed || marks_changed {
            let (mode, evidence, reason) = {
                let maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                (maint.bp_mode, maint.bp_evidence.clone(), maint.bp_reason.clone())
            };
            crate::boxproxy::write_box_proxy_state_full(
                &dir,
                &crate::boxproxy::BoxState {
                    present,
                    mode,
                    proxy_uids: uids.clone(),
                    marks: self.effective_marks(),
                    evidence,
                    reason,
                },
            );
            // IP 层豁免跟随（档位2）：后台 sync，60s 节流防抖；
            // r213 开机首 45s 只记 pending, 到点由下方补发,
            // 不与 Box 自启/首开应用抢 xtables 锁。
            if self.config().ipblk_mode == 2 {
                let now_s = crate::sys::now_unix();
                let spawn = {
                    let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                    if now_s - maint.boot_at < 180 {
                        maint.ipblk_sync_pending = true;
                        false
                    } else if now_s - maint.bp_ipblk_at >= 60 {
                        maint.bp_ipblk_at = now_s;
                        true
                    } else {
                        false
                    }
                };
                if spawn {
                    self.spawn_ipblk_sync();
                }
            }
        }
        // r213: 开机推迟的 ipblk-sync 到点补发 (只补一次)。
        {
            let now_s = crate::sys::now_unix();
            let spawn = {
                let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                if maint.ipblk_sync_pending && now_s - maint.boot_at >= 180 {
                    maint.ipblk_sync_pending = false;
                    maint.bp_ipblk_at = now_s;
                    self.config().ipblk_mode == 2
                } else {
                    false
                }
            };
            if spawn {
                crate::logf!("ipblk-sync deferred from boot window, spawning now (r213)");
                self.spawn_ipblk_sync();
            }
        }
        self.app.prune_app_sync(&dir);
        self.flows.cleanup_expired();
        let now_mono = crate::sys::mono_secs();
        self.probes.lock().unwrap_or_else(|e| e.into_inner()).sweep(now_mono);
        self.quic_probes.lock().unwrap_or_else(|e| e.into_inner()).sweep(now_mono);
        self.dns_probes.lock().unwrap_or_else(|e| e.into_inner()).sweep(now_mono);
        self.dns_resp_probes.lock().unwrap_or_else(|e| e.into_inner()).sweep(now_mono);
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
        // r200: 清理 15s->60s 一轮 (apply/clear 路径仍即时
        // reap, 风暴时不靠这里); /proc 全扫描少 3/4。
        let reap_due = {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            if now - maint.reap_at >= 60 {
                maint.reap_at = now;
                true
            } else {
                false
            }
        };
        if reap_due {
            crate::ipt::reap_orphan_iptables();
        }
        // r220: 无用文件清理 1h 一轮, 开机 10min 后首轮 (避开
        // 首开窗口; 只清自家数据目录白名单类别, 见 panel.rs)。
        let file_cleanup_due = {
            let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
            let due = now - maint.boot_at >= 600
                && (maint.file_cleanup_at == 0 || now - maint.file_cleanup_at >= 3600);
            if due {
                maint.file_cleanup_at = now;
            }
            due
        };
        if file_cleanup_due {
            crate::panel::cleanup_stale_temps(&dir);
        }
        if do_check && !crate::ipt::chain_hooked(&self.cfg_for_chain_check()) {
            // r175 撞锁退避防自激; r201 300->90s (自检/预热已
            // 降抢锁, REJ 半建漏窗 5min 太长, 0113 实拍)。
            let interval = if crate::ipt::apply_lock_hit() || crate::ipt::apply_abort_hit() { 90 } else { 60 };
            let due = {
                let maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                now - maint.chain_heal_at >= interval
            };
            if due {
                crate::logf!("chain missing (early boot?), re-applying rules");
                self.apply_rules_now(&self.config(), &self.current_exempt_uids());
                // r177: 退避从 apply 结束计时 (旧版开始落盘,
                // apply 烧掉大半间隔, 静默期只剩几十秒)
                let mut maint = self.maint.lock().unwrap_or_else(|e| e.into_inner());
                maint.chain_heal_at = crate::sys::now_unix();
            }
        }
        self.maybe_ipblk_converge();
        self.captive_sync_tick(now);
        let (bc, wc, _, _, _) = self.lists.counts();
        self.blog.flush_if_dirty(bc, wc);
        self.blog.flush_observe_if_due();
        self.conn_log.persist(&dir);
    }
}

// ---- queue opening with worker shards ----

type HandlerFn = fn(&Daemon, &Queue, Attribute);

/// Queue-open errors worth retrying for up to 15s: EPERM = queue
/// still held by the old daemon's portid (hot takeover), EBUSY =
/// held by this portid, ENODEV = nfnetlink_queue subsystem not
/// registered yet (modular kernel, queues now open before any
/// NFQUEUE iptables rule autoloads it — vivo soft-reboot exit).
/// Anything else (EINVAL, ENOMEM, ETIMEDOUT...) is a real failure.
pub fn queue_open_retryable(code: Option<i32>) -> bool {
    matches!(
        code,
        Some(crate::sys::EPERM) | Some(crate::sys::EBUSY) | Some(crate::sys::ENODEV)
    )
}

fn open_queue(
    daemon: &Arc<Daemon>,
    num: u16,
    handler: HandlerFn,
    on_fatal: Arc<dyn Fn() + Send + Sync>,
) -> std::io::Result<(Arc<Queue>, std::thread::JoinHandle<()>)> {
    let max_pkt: u32 = match num {
        QUEUE_DNS => 4096,
        QUEUE_DNS_RESP => 16384, // r190 TCP 大应答防截断毁 seq 记账
        QUEUE_QUIC => 8192,
        _ => 16384,
    };
    let q = Queue::open(num, max_pkt)?;
    // r173 中低端: DNS/响应判定量小且纯计算 (avg 数十 µs, 不等
    // 网络), 4 worker/队列纯属线程争抢; 全队列 2 worker, 总
    // worker 12->8, 小核设备少上下文切换。分片保同流顺序不变。
    let workers = 2;
    let mut senders = Vec::new();
    for _ in 0..workers {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Attribute>(1024); // r202 全端口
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
            // r154: move 不 clone（旧版每包多拷一份 payload）
            match senders[shard].try_send(attr) {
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
    // r111: 旧 config 缺新版默认键时启动先补齐（只 append 缺键）。
    let added = crate::panel::ensure_config_keys(&dir.join("config"));
    if added > 0 {
        crate::logf!("config: appended {} missing default key(s)", added);
    }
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
    // r181: exe 已被新版替换的旧守护还占着锁时先接管杀掉,
    // 否则新守护永远拒绝启动、旧代码继续无门控 spawn。
    crate::ipt::kill_stale_generations(true);
    let _lock = match acquire_lock(&dir.join("run/daemon.lock")) {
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
    let _ = std::fs::remove_file(dir.join("run/counts.env"));
    let _ = std::fs::remove_file(dir.join("run/verdict_fail"));
    let _ = std::fs::remove_file(dir.join("run/queue_overflow"));
    let pid = crate::sys::getpid_safe();
    let Some(start) = proc_starttime(pid) else {
        crate::logf!("cannot read own starttime from /proc — refusing to start with an unverifiable pidfile");
        return 5;
    };
    if start == 0 {
        crate::logf!("cannot read own starttime from /proc — refusing to start with an unverifiable pidfile");
        return 5;
    }
    let pid_path = dir.join("run/daemon.pid");
    let pid_body = format!("{pid} {start} {DAEMON_VERSION}\n");
    if let Err(e) = crate::util::write_file_atomic(&pid_path, pid_body.as_bytes()) {
        crate::logf!("write pidfile failed: {} — refusing to start", crate::sys::err_str(&e));
        return 5;
    }

    let boot_t = std::time::Instant::now();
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
        dns_resp_probes: Mutex::new(DnsTcpBuffer::new()),
        exempt: RwLock::new(HashSet::new()),
        bp_present: AtomicBool::new(false),
        eff_marks: RwLock::new(cfg.proxy_marks.clone()),
        app: app.clone(),
        ip_verdict: IpVerdictStore::new(),
        dns_seen: Mutex::new(nora_adblock_engine::hash::fx_map()),
        dns_cache: RwLock::new(nora_adblock_engine::hash::fx_map()),
        cand_cache: RwLock::new(nora_adblock_engine::hash::fx_map()),
        learn_ai: Mutex::new(nora_adblock_engine::LearnAi::new()),
        learn_ai_saved_at: Mutex::new(0),
        tcp_dns_blocked: AtomicU64::new(0),
        tcp_dns_log_at: Mutex::new(0),
        maint: Mutex::new(MaintState {
            cfg_sig: stat_sig(&dir.join("config")),
            cfg_sig_init: true,
            cfg_warned: false,
            doh_sig: stat_sig(&dir.join("lists/doh_nets.txt")),
            doh_seen: stat_sig(&dir.join("lists/doh_nets.txt")).exists,
            doh_warned: false,
            bp_absent: 0,
            bp_mode: crate::boxproxy::ProxyMode::Absent,
            bp_mode_at: 0,
            bp_evidence: String::new(),
            bp_reason: String::new(),
            bp_ipblk_at: 0,
            chain_heal_at: 0,
            chain_check_at: 0,
            ipblk_converge_at: 0,
            captive_at: 0,
            captive_sig: stat_sig(&dir.join("lists/captive_ips.txt")),
            captive_apply_at: 0,
            captive_pending: false,
            last_apply_at: 0,
            doh_defer_logged: false,
            boot_at: crate::sys::now_unix(),
            bp_boot_grace_until: 0,
            bp_grace_off_at: 0,
            ipblk_sync_pending: false,
            ipblk_boot_defer_logged: false,
            reap_at: 0,
            judged_sample_at: 0,
            judged_sample_count: 0,
            peak_judged_per_sec: 0,
            doh_pending_since: 0,
            captive_peak_since: 0,
            file_cleanup_at: 0,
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
    // r219: AI 自学习跨重启恢复 (文件 cap 4096 条, 加载快,
    // 临时 root 软重启同样恢复; 损坏容忍走先验权重)。
    if let Ok(text) = std::fs::read_to_string(dir.join("learnai.tsv")) {
        let ai = nora_adblock_engine::LearnAi::deserialize(&text, now);
        crate::logf!(
            "learnai restored: samples={} ai_blocks={} entries={}",
            ai.samples,
            ai.ai_blocks,
            ai.entries.len()
        );
        *daemon.learn_ai.lock().unwrap_or_else(|e| e.into_inner()) = ai;
    }
    daemon.ip_verdict.load_learned(&dir, now);
    daemon.ip_verdict.reload_if_changed(&dir, now);
    daemon.lists.write_counts(&dir);
    daemon.blog.set_observe(cfg.block_observe, cfg.block_observe_keep, cfg.block_observe_uid);
    crate::logf!("boot: lists loaded ms={}", boot_t.elapsed().as_millis());
    let (mut present, mut why) = crate::boxproxy::detect_box_proxy_detail();
    // r116: 启动只重试 2 次（旧 5 次白等 2.5s+全 /proc 扫描，
    // Box 迟到由 slow_tick 15s 内检出并开豁免）。
    for _ in 0..2 {
        if present {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(400));
        let (p, w) = crate::boxproxy::detect_box_proxy_detail();
        present = p;
        why = w;
    }
    let (prev, prev_ok) = crate::boxproxy::read_box_proxy_state(&dir);
    // r213: 上次 Box 在场、这次开机核心还没起 (自启慢于守护
    // 约 20s, 诊断1520) 时, 先按 present 装链并给 120s 宽限:
    // proxy uid 由 packages.list 解析不依赖核心进程, mark 为
    // 配置集, captive bypass 一并装好。核心起来时 presence
    // 不翻转, 不再整链重挂+清缓存打断首开应用 (抖音第一次
    // 搜索无网络)。Box 真被卸/关时宽限后连续样本确认再关,
    // 代价只是多装 2 分钟豁免规则 (无核心打 mark 不命中)。
    // r214 诊断1536: r213 宽限没触发——升级首启 install
    // 在守护启动前无条件 detect 并覆写 boxproxy.state,
    // 此刻 Box 核心还没自启, prev 被写成 absent。改认
    // Box 应用是否装着 (proxy_pkgs uid 能解析): 装着就
    // 先按 present 装链给宽限, 核心自启后 presence 不
    // 翻转。没装 Box 的机器 (vivo 临时 root) uid 解析
    // 为空, 不触发, 口径不变。Box 装着但真关掉时宽限
    // 120s 后连续样本确认再关, 只多装约 3 分钟豁免。
    let box_pkg_installed = !crate::config::resolve_package_uids(&cfg.proxy_pkgs).is_empty();
    if !present && ((prev_ok && prev) || box_pkg_installed) {
        present = true;
        let until = crate::sys::now_unix() + 120;
        daemon
            .maint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bp_boot_grace_until = until;
        BOOT_GRACE_ACTIVE.store(true, Ordering::Relaxed);
        crate::logf!(
            "boxproxy core not up yet at startup (reason={}) — keeping present exemptions for 120s boot grace (r214 prev={} prev_ok={} pkg_installed={})",
            why,
            prev,
            prev_ok,
            box_pkg_installed
        );
    }
    daemon.bp_present.store(present, Ordering::Relaxed);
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
            "boxproxy not detected at startup (reason={}) — proxy uid/mark exemptions are OFF until the core shows up",
            why
        );
    }
    // r154: 启动即识别 Box 模式（TPROXY mark 并入有效豁免集）
    let mode_info = crate::boxproxy::detect_proxy_mode(present, &cfg.proxy_marks);
    let eff = crate::boxproxy::effective_marks(&cfg.proxy_marks, &mode_info.tproxy_marks);
    *daemon.eff_marks.write().unwrap_or_else(|e| e.into_inner()) = eff;
    {
        let mut maint = daemon.maint.lock().unwrap_or_else(|e| e.into_inner());
        maint.bp_mode = mode_info.mode;
        maint.bp_evidence = mode_info.evidence.clone();
        maint.bp_reason = why.to_string();
        maint.bp_mode_at = crate::sys::now_unix();
    }
    crate::logf!(
        "boxproxy mode at startup: {} (evidence: {})",
        mode_info.mode.word(),
        mode_info.evidence
    );
    let bins = crate::ipt::iptables_bins();
    if bins.len() < 2 {
        crate::logf!(
            "warning: only {} iptables binary found — the missing address family is NOT filtered",
            go_list_str(&bins)
        );
    }
    // Trigger nfnetlink_queue registration before first bind: since
    // r87 queues open before apply_rules, nothing has inserted an
    // NFQUEUE iptables rule yet to autoload xt_NFQUEUE/nfnetlink_queue
    // on modular kernels (vivo 5.10 after soft reboot: bind failed
    // ENODEV and the daemon exited instead of retrying).
    // nfqueue_available() is a proc-file check when already loaded,
    // else a modprobe attempt; failure here is not fatal — the
    // ENODEV retry below re-triggers and gives it time to register.
    if !crate::ipt::nfqueue_available() {
        crate::logf!("nfnetlink_queue not registered yet — will retry queue open");
    }
    // open 4 queues, retry 30x500ms on EPERM/EBUSY/ENODEV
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
                    if !queue_open_retryable(e.raw_os_error()) || attempt >= 30 {
                        break Err(e);
                    }
                    if attempt == 0 {
                        crate::logf!(
                            "open {} queue: {} (errno {}) — retrying",
                            name,
                            crate::sys::err_str(&e),
                            e.raw_os_error().unwrap_or(0)
                        );
                    }
                    if e.raw_os_error() == Some(crate::sys::ENODEV) {
                        // subsystem may still be registering / module
                        // not loaded yet: re-trigger, then wait
                        let _ = crate::ipt::nfqueue_available();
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
                    "open {} queue failed: {} — exiting (existing chains left in place, queue-bypass)",
                    name,
                    crate::sys::err_str(&e)
                );
                for q in &queues {
                    q.close();
                }
                remove_pidfile_if_own(&pid_path, pid);
                return 1;
            }
        }
    }
    // r87: queues open BEFORE apply_rules (moved above): the chain
    // hook now lands early in apply, and queue-bypass would silently
    // pass everything until a listener exists. Lists are already
    // loaded, so handlers judging via the previous chains during
    // the rebuild is correct.
    crate::logf!("boot: queues open ms={}", boot_t.elapsed().as_millis());
    let uids = daemon.refresh_exempt();
    daemon.apply_rules_now(&cfg, &uids);
    // r218 诊断1733: grace 启动给存量直连流补打 grace 标
    // (见 nfqueue::stamp_existing_grace_flows)。链已装好
    // guard 在位, 打标即受保护; Box 核心未起时全是直连。
    if BOOT_GRACE_ACTIVE.load(Ordering::Relaxed) {
        let n = crate::nfqueue::stamp_existing_grace_flows(crate::rules::CONN_MARK_GRACE);
        crate::logf!("boot grace: stamped {} existing flows (r218)", n);
    }
    crate::boxproxy::write_box_proxy_state_full(
        &dir,
        &crate::boxproxy::BoxState {
            present,
            mode: mode_info.mode,
            proxy_uids: uids.clone(),
            marks: daemon.effective_marks(),
            evidence: mode_info.evidence.clone(),
            reason: why.to_string(),
        },
    );
    crate::logf!("boot: rules applied ms={}", boot_t.elapsed().as_millis());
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

    // maintenance thread
    let maint_done = Arc::new(AtomicBool::new(false));
    let maint_handle = {
        let daemon = daemon.clone();
        let quit = quit.clone();
        let maint_done = maint_done.clone();
        std::thread::spawn(move || {
            let mut last_fast = std::time::Instant::now();
            // r116: 首轮 slow 提前到约 5s（Box 检出/IP 收敛/名单复查）
            let mut last_slow = std::time::Instant::now() - std::time::Duration::from_secs(10);
            loop {
                if quit.load(Ordering::Relaxed) || SIGNAL_STOP.load(Ordering::Relaxed) {
                    break;
                }
                if last_fast.elapsed() >= std::time::Duration::from_secs(2) {
                    last_fast = std::time::Instant::now();
                    daemon.fast_tick();
                }
                if last_slow.elapsed() >= std::time::Duration::from_secs(15) {
                    last_slow = std::time::Instant::now();
                    daemon.slow_tick();
                }
                // r200: 按 fast/slow 到期精确睡 (旧版 200ms
                // 轮询唤醒); 停机延迟至多一个 fast 周期 2s,
                // 主线程等 maint 上限 30s 内。
                let fast_in = std::time::Duration::from_secs(2)
                    .saturating_sub(last_fast.elapsed());
                let slow_in = std::time::Duration::from_secs(15)
                    .saturating_sub(last_slow.elapsed());
                let nap = fast_in.min(slow_in);
                if !nap.is_zero() {
                    std::thread::sleep(nap);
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
        // r200: 主线程 100ms->500ms 轮询 (停机延迟 +<=400ms)。
        std::thread::sleep(std::time::Duration::from_millis(500));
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
    let Ok(b) = std::fs::read(data_dir().join("run/daemon.pid")) else { return 0 };
    let text = String::from_utf8_lossy(&b);
    match text.split_whitespace().next().and_then(|s| s.parse::<i32>().ok()) {
        Some(pid) if pid > 0 => pid,
        _ => 0,
    }
}

fn argv0_is_daemon(pid: i32) -> bool {
    // r85: fetch/probe/parse-rules etc. share the same exe; only
    // --start (or no arg) is the daemon. A fetch subprocess must
    // never be mistaken for the daemon (pidfile/status/stop).
    match proc_cmdline(pid) {
        Some(parts) if !parts.is_empty() => {
            crate::util::basename(parts[0].trim()) == "nora-adblockd"
                && parts.get(1).map(|a| a == "--start").unwrap_or(true)
        }
        _ => false,
    }
}

fn owned_daemon(pid: i32) -> bool {
    if pid <= 0 || !argv0_is_daemon(pid) {
        return false;
    }
    let Ok(b) = std::fs::read(data_dir().join("run/daemon.pid")) else { return false };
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
        if !wait_process_gone(pid, 15) { // r194: 守护等 maint≤30s, 5s 强杀必 rc137 空窗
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
        let _ = std::fs::remove_file(data_dir().join("run/daemon.pid"));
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
