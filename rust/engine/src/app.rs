//! 按应用规则。移植 Go apprules.go 判定部分: app_rules.tsv 解析
//! (uid>=10000, 同 uid 冲突 block 优先, 包名全保留)、uid/fwmark 归属、
//! 放行域名同步集覆盖判定。学习/落盘属守护层, 不在此。
use crate::hash::{fx_map, fx_set, FxMap, FxSet};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AppRuleMode {
    #[default]
    None,
    Allow,
    Block,
}

pub const APP_ALLOW_MARK: u32 = 0x0080_0000; // bit 23
pub const APP_BLOCK_MARK: u32 = 0x0020_0000; // bit 21
pub const APP_MARK_MASK: u32 = APP_ALLOW_MARK | APP_BLOCK_MARK;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AppRuleEntry {
    pub pkgs: Vec<Box<str>>,
    pub uid: u32,
    pub mode: AppRuleMode,
}

/// 解析 app_rules.tsv: 每行 包名<TAB>uid<TAB>allow|block。坏行跳过。
pub fn parse_app_rule_entries(text: &str) -> Vec<AppRuleEntry> {
    let mut by_uid: FxMap<u32, usize> = fx_map();
    let mut out: Vec<AppRuleEntry> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 3 {
            continue;
        }
        let Ok(uid) = f[1].parse::<u32>() else { continue };
        if uid < 10000 {
            continue;
        }
        let mode = match f[2] {
            "allow" => AppRuleMode::Allow,
            "block" => AppRuleMode::Block,
            _ => continue,
        };
        let idx = *by_uid.entry(uid).or_insert_with(|| {
            out.push(AppRuleEntry {
                pkgs: Vec::new(),
                uid,
                mode,
            });
            out.len() - 1
        });
        let e = &mut out[idx];
        if mode == AppRuleMode::Block {
            e.mode = AppRuleMode::Block; // block 优先, allow 永不覆盖
        }
        if !e.pkgs.iter().any(|p| &**p == f[0]) {
            e.pkgs.push(Box::from(f[0]));
        }
    }
    out
}

#[derive(Default, Clone)]
pub struct AppRules {
    by_uid: FxMap<u32, AppRuleMode>,
}

impl AppRules {
    pub fn from_entries(entries: &[AppRuleEntry]) -> Self {
        Self {
            by_uid: entries.iter().map(|e| (e.uid, e.mode)).collect(),
        }
    }
    pub fn parse(text: &str) -> Self {
        Self::from_entries(&parse_app_rule_entries(text))
    }
    pub fn rule_for(&self, uid: u32) -> AppRuleMode {
        if uid < 10000 {
            return AppRuleMode::None;
        }
        self.by_uid.get(&uid).copied().unwrap_or_default()
    }
    /// r60 通用归属: 真实应用 uid 的规则优先; uid 缺失/系统 uid 时凭
    /// owner fwmark; 双 bit 同置 block 优先。真实 uid 无规则忽略 mark
    /// (防陈旧标记复活已撤销规则)。
    pub fn mode_for(&self, uid: Option<u32>, mark: Option<u32>) -> AppRuleMode {
        if let Some(uid) = uid {
            if uid >= 10000 {
                return self.rule_for(uid);
            }
        }
        let Some(mark) = mark else {
            return AppRuleMode::None;
        };
        let mark = mark & APP_MARK_MASK;
        if mark & APP_BLOCK_MARK != 0 {
            AppRuleMode::Block
        } else if mark & APP_ALLOW_MARK != 0 {
            AppRuleMode::Allow
        } else {
            AppRuleMode::None
        }
    }
}

/// name 及其 >=3 标签父域 (2 标签注册域永不作父域同步)。
pub fn app_allow_parents(name: &str) -> Vec<&str> {
    let mut out = vec![name];
    let mut n = name;
    while let Some(i) = n.find('.') {
        n = &n[i + 1..];
        if n.matches('.').count() < 2 {
            break;
        }
        out.push(n);
    }
    out
}

/// 放行应用域名同步集: 覆盖 = 自身或父域在集内 (父域至少 2 标签)。
#[derive(Default, Clone)]
pub struct AppAllowSync {
    set: FxSet<Box<str>>,
}

impl AppAllowSync {
    pub fn new() -> Self {
        Self {
            set: fx_set(),
        }
    }
    pub fn add_name(&mut self, name: &str) {
        for n in app_allow_parents(name) {
            self.set.insert(Box::from(n));
        }
    }
    pub fn add_exact(&mut self, name: &str) {
        self.set.insert(Box::from(name));
    }
    pub fn len(&self) -> usize {
        self.set.len()
    }
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
    pub fn covers(&self, name: &str) -> bool {
        if self.set.is_empty() {
            return false;
        }
        if self.covers_raw(name) {
            return true;
        }
        // parser 名已规范; 兜底小写去尾点 (Go appAllowDomain 同理)
        let lower = name.trim_end_matches('.').to_ascii_lowercase();
        lower != name && self.covers_raw(&lower)
    }
    fn covers_raw(&self, name: &str) -> bool {
        let mut n = name;
        loop {
            if self.set.contains(n) {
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
}

/// 学习域名校验 (apprules validLearnDomain): 拒 .local/.lan/.home/
/// .internal 与纯 IP (末标签全数字), 允许下划线。
pub fn valid_learn_domain(name: &str) -> bool {
    if name.len() < 4 || name.len() > 253 || !name.contains('.') {
        return false;
    }
    if [".local", ".lan", ".home", ".internal"]
        .iter()
        .any(|s| name.ends_with(s))
    {
        return false;
    }
    let mut last = "";
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_'
            })
        {
            return false;
        }
        last = label;
    }
    !last.bytes().all(|c| c.is_ascii_digit())
}

/// 同步集毒域名识别: 广告/统计标签不学 (appAllowBadDomain)。
pub fn app_allow_bad_domain(domain: &str) -> bool {
    const BAD_LABELS: &[&str] = &["ad", "ads", "adx", "stat", "stats", "push", "log", "logs"];
    const BAD_SUBS: &[&str] = &[
        "dreport", "catdot", "analytics", "beacon", "tracking", "adservice",
        "adsdk", "monitor", "report", "trace",
    ];
    domain.split('.').any(|label| {
        BAD_LABELS.contains(&label) || BAD_SUBS.iter().any(|b| label.contains(b))
    })
}

pub fn app_allow_business_domain(domain: &str) -> bool {
    !app_allow_bad_domain(domain)
        && [
            "catfront", "api", "gateway", "mapi", "passport", "login", "order",
            "pay", "upload", "img", "cdn", "static", "cube", "httpdns",
        ]
        .iter()
        .any(|ok| domain.contains(ok))
}
