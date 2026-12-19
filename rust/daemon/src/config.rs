//! Config port of Go config.go: strict parsers (bad values keep current
//! + warn), IPBLK_MODE single source for QUIC tier, packages.list cache.
use crate::util::{go_list_int, go_list_str, go_quote, stat_sig, FileSig};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub enabled: bool,
    pub dns_filter: bool,
    pub dns_capture_root: bool,
    pub sni_filter: bool,
    pub logging: bool,
    pub quic_filter: bool,
    pub dot_filter: bool,
    pub doh_filter: bool,
    pub doh_watch: bool,
    pub sni_reasm: bool,
    pub quic_mode: i32,
    pub quic_exempt_pkgs: Vec<String>,
    pub cloud_rules: bool,
    pub cloud_auto: bool,
    pub cloud_interval_hours: i32,
    pub proxy_uids: Vec<i32>,
    pub proxy_pkgs: Vec<String>,
    pub proxy_marks: Vec<u32>,
    pub block_observe: bool,
    pub block_observe_keep: i32,
    pub block_observe_uid: bool,
    pub temp_allow_min: i32,
    pub appeal_enable: bool,
    pub conn_log: bool,
    pub conn_log_keep: i32,
    pub conn_log_max: i32,
    pub ipblk_mode: i32,
    pub wifi_captive_fix: bool,
    /// r219: AI 自学习打分拦截开关 (默认开)。
    pub learn_ai: bool,
    /// r216: 运行时字段 (不从 config 文件解析), grace 期为 true,
    /// SNI 放行 connmark 改打 CONN_MARK_GRACE。
    pub boot_grace: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            enabled: true,
            dns_filter: true,
            dns_capture_root: true,
            sni_filter: true,
            logging: true,
            quic_filter: true,
            dot_filter: false,
            doh_filter: false,
            doh_watch: true,
            sni_reasm: true,
            quic_mode: 1,
            quic_exempt_pkgs: Vec::new(),
            cloud_rules: true,
            cloud_auto: true,
            cloud_interval_hours: 12,
            proxy_uids: vec![0],
            proxy_pkgs: vec!["com.boxproxy.box".to_string()],
            proxy_marks: vec![16777216, 33554432, 50331648],
            block_observe: true,
            block_observe_keep: 7,
            block_observe_uid: true,
            temp_allow_min: 10,
            appeal_enable: false,
            conn_log: false,
            conn_log_keep: 3600,
            conn_log_max: 200,
            ipblk_mode: 1,
            wifi_captive_fix: true,
            learn_ai: true,
            boot_grace: false,
        }
    }
}

fn parse_bool_value(key: &str, v: &str, cur: bool) -> bool {
    match v {
        "1" => true,
        "0" => false,
        _ => {
            crate::logf!(
                "config: {}={} is not 1/0 — keeping current value {}",
                key,
                go_quote(v),
                cur
            );
            cur
        }
    }
}

fn parse_int_value(key: &str, v: &str, cur: i32, min: i32, max: i32) -> (i32, bool) {
    match v.parse::<i32>() {
        Ok(n) if n >= min && n <= max => (n, true),
        _ => {
            crate::logf!(
                "config: {}={} is not an integer in [{},{}] — keeping current value {}",
                key,
                go_quote(v),
                min,
                max,
                cur
            );
            (cur, false)
        }
    }
}

fn parse_string_list(v: &str) -> Vec<String> {
    v.split(',')
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| p.to_string())
        .collect()
}

fn parse_string_list_value(key: &str, v: &str, cur: Vec<String>) -> Vec<String> {
    let out = parse_string_list(v);
    if out.is_empty() {
        crate::logf!(
            "config: {}={} is an empty list — keeping current value {}",
            key,
            go_quote(v),
            go_list_str(&cur)
        );
        return cur;
    }
    out
}

fn parse_int_list_value(key: &str, v: &str, cur: Vec<i32>) -> Vec<i32> {
    let mut out = Vec::new();
    let mut bad: Vec<String> = Vec::new();
    for p in v.split(',') {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        match p.parse::<i32>() {
            Ok(n) => out.push(n),
            Err(_) => bad.push(p.to_string()),
        }
    }
    if !bad.is_empty() {
        crate::logf!("config: {}: ignoring non-integer entries {}", key, go_list_str(&bad));
    }
    if out.is_empty() {
        crate::logf!(
            "config: {}={} has no valid entries — keeping current value {}",
            key,
            go_quote(v),
            go_list_int(&cur)
        );
        return cur;
    }
    out
}

fn parse_mark_list_value(key: &str, v: &str, cur: Vec<u32>) -> Vec<u32> {
    let mut out = Vec::new();
    let mut bad: Vec<String> = Vec::new();
    for p in v.split(',') {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        match p.parse::<i64>() {
            Ok(n) if n > 0 => out.push(n as u32),
            _ => bad.push(p.to_string()),
        }
    }
    if !bad.is_empty() {
        crate::logf!("config: {}: ignoring invalid mark entries {}", key, go_list_str(&bad));
    }
    if out.is_empty() {
        crate::logf!(
            "config: {}={} has no valid entries — keeping current value {}",
            key,
            go_quote(v),
            go_list_int(&cur)
        );
        return cur;
    }
    out
}

pub fn load_config(path: &Path) -> Config {
    let mut cfg = Config::default();
    let Ok(body) = std::fs::read(path) else {
        return cfg;
    };
    let text = String::from_utf8_lossy(&body);
    let mut seen_quic_mode = false;
    let mut seen_ipblk_mode = false;
    for raw in text.lines() {
        // Go scanner caps lines at 1MB and stops; mirror by ignoring
        // an over-long line and everything after it, with the warning.
        if raw.len() > 1024 * 1024 {
            crate::logf!(
                "config: reading {} failed partway (bufio.Scanner: token too long) — keys after the error were NOT applied, defaults kept for them",
                path.display()
            );
            break;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            crate::logf!("config: ignoring malformed line {} (want KEY=VALUE)", go_quote(line));
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "ENABLED" => cfg.enabled = parse_bool_value(k, v, cfg.enabled),
            "DNS_FILTER" => cfg.dns_filter = parse_bool_value(k, v, cfg.dns_filter),
            "DNS_CAPTURE_ROOT" => cfg.dns_capture_root = parse_bool_value(k, v, cfg.dns_capture_root),
            "SNI_FILTER" => cfg.sni_filter = parse_bool_value(k, v, cfg.sni_filter),
            "LOGGING" => cfg.logging = parse_bool_value(k, v, cfg.logging),
            "QUIC_FILTER" => cfg.quic_filter = parse_bool_value(k, v, cfg.quic_filter),
            "DOT_FILTER" => cfg.dot_filter = parse_bool_value(k, v, cfg.dot_filter),
            "DOH_FILTER" => cfg.doh_filter = parse_bool_value(k, v, cfg.doh_filter),
            "DOH_WATCH" => cfg.doh_watch = parse_bool_value(k, v, cfg.doh_watch),
            "SNI_REASM" => cfg.sni_reasm = parse_bool_value(k, v, cfg.sni_reasm),
            "QUIC_MODE" => {
                let (n, ok) = parse_int_value(k, v, cfg.quic_mode, 0, 2);
                if ok {
                    cfg.quic_mode = n;
                    seen_quic_mode = true;
                }
            }
            // r109: empty exempt list is the generated default, valid.
            "QUIC_EXEMPT_PACKAGES" => cfg.quic_exempt_pkgs = parse_string_list(v),
            "CLOUD_RULES" => cfg.cloud_rules = parse_bool_value(k, v, cfg.cloud_rules),
            "CLOUD_AUTO" => cfg.cloud_auto = parse_bool_value(k, v, cfg.cloud_auto),
            "CLOUD_INTERVAL_HOURS" => {
                cfg.cloud_interval_hours = parse_int_value(k, v, cfg.cloud_interval_hours, 1, 720).0
            }
            "PROXY_UIDS" => cfg.proxy_uids = parse_int_list_value(k, v, std::mem::take(&mut cfg.proxy_uids)),
            "PROXY_PACKAGES" => {
                cfg.proxy_pkgs = parse_string_list_value(k, v, std::mem::take(&mut cfg.proxy_pkgs))
            }
            "PROXY_MARKS" => cfg.proxy_marks = parse_mark_list_value(k, v, std::mem::take(&mut cfg.proxy_marks)),
            "BLOCK_OBSERVE" => cfg.block_observe = parse_bool_value(k, v, cfg.block_observe),
            "BLOCK_OBSERVE_KEEP" => {
                cfg.block_observe_keep = parse_int_value(k, v, cfg.block_observe_keep, 1, 90).0
            }
            "BLOCK_OBSERVE_UID" => cfg.block_observe_uid = parse_bool_value(k, v, cfg.block_observe_uid),
            "TEMP_ALLOW_MIN" => cfg.temp_allow_min = parse_int_value(k, v, cfg.temp_allow_min, 0, 1440).0,
            "APPEAL_ENABLE" => cfg.appeal_enable = parse_bool_value(k, v, cfg.appeal_enable),
            "CONN_LOG" => cfg.conn_log = parse_bool_value(k, v, cfg.conn_log),
            "CONN_LOG_KEEP" => cfg.conn_log_keep = parse_int_value(k, v, cfg.conn_log_keep, 60, 86400).0,
            "CONN_LOG_MAX" => cfg.conn_log_max = parse_int_value(k, v, cfg.conn_log_max, 10, 2000).0,
            "WIFI_CAPTIVE_FIX" => cfg.wifi_captive_fix = parse_bool_value(k, v, cfg.wifi_captive_fix),
            "LEARN_AI" => cfg.learn_ai = parse_bool_value(k, v, cfg.learn_ai),
            "IPBLK_MODE" => {
                let (n, ok) = parse_int_value(k, v, cfg.ipblk_mode, 0, 2);
                if ok {
                    cfg.ipblk_mode = n;
                    seen_ipblk_mode = true;
                }
            }
            _ => {}
        }
    }
    if !seen_quic_mode && !cfg.quic_filter {
        cfg.quic_mode = 0;
    }
    if seen_ipblk_mode && cfg.quic_mode != cfg.ipblk_mode {
        crate::logf!(
            "config: IPBLK_MODE={} overrides stale QUIC_MODE={} (tier is the single source)",
            cfg.ipblk_mode,
            cfg.quic_mode
        );
        cfg.quic_mode = cfg.ipblk_mode;
    }
    cfg
}

// ---- packages.list cache ----
struct PkgCache {
    path: PathBuf,
    sig: FileSig,
    uids: Option<HashMap<String, i32>>,
}
static PKG_CACHE: Mutex<Option<PkgCache>> = Mutex::new(None);
pub const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";

pub fn load_packages_list() -> HashMap<String, i32> {
    let path = PathBuf::from(PACKAGES_LIST_PATH);
    let sig = stat_sig(&path);
    let mut guard = PKG_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = guard.as_ref() {
        if c.path == path && c.sig.equal(&sig) {
            if let Some(u) = &c.uids {
                return u.clone();
            }
        }
    }
    let mut uids = HashMap::new();
    if sig.exists {
        if let Ok(body) = std::fs::read(&path) {
            for line in String::from_utf8_lossy(&body).lines() {
                let mut f = line.split_whitespace();
                if let (Some(pkg), Some(uid)) = (f.next(), f.next()) {
                    if let Ok(uid) = uid.parse::<i32>() {
                        uids.insert(pkg.to_string(), uid);
                    }
                }
            }
        }
    }
    let after = stat_sig(&path);
    let cache_sig = if after.equal(&sig) { sig } else { FileSig::default() };
    *guard = Some(PkgCache { path, sig: cache_sig, uids: Some(uids.clone()) });
    uids
}

pub fn resolve_package_uids(pkgs: &[String]) -> Vec<i32> {
    if pkgs.is_empty() {
        return Vec::new();
    }
    let uids = load_packages_list();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for pkg in pkgs {
        // r154 三认 uid 跟随：packages.list 为主（uid 变文件必变，
        // 缓存按 sig 失效）；查不到时用数据目录 owner 兜底（重装
        // 换 uid 后 packages.list 尚未刷新/被截断时仍跟得上）。
        let uid = uids.get(pkg).copied().or_else(|| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(format!("/data/data/{pkg}"))
                .ok()
                .map(|m| m.uid() as i32)
                .filter(|u| *u >= 10000)
        });
        if let Some(uid) = uid {
            if seen.insert(uid) {
                out.push(uid);
            }
        }
    }
    out
}

pub fn exempt_uid_set(cfg: &Config) -> HashSet<i32> {
    let mut set: HashSet<i32> = HashSet::new();
    set.insert(0);
    for uid in &cfg.proxy_uids {
        if *uid >= 0 {
            set.insert(*uid);
        }
    }
    for uid in resolve_package_uids(&cfg.proxy_pkgs) {
        set.insert(uid);
    }
    set
}

pub fn sorted_uids(set: &HashSet<i32>) -> Vec<i32> {
    let mut out: Vec<i32> = set.iter().copied().collect();
    out.sort_unstable();
    out
}
