//! 名单文本解析。移植 Go list.go loadListFile/loadWildcardFile/loadSafetyFile:
//! "!domain"/"!*wild*" = $important 集; 云名单丢 protected 裸域 (仅 block)
//! 与 shared-suffix 裸条目; safety 文件 '*' 行入通配集; AdGuard/hosts 行容忍。
//! 输入为 &str (调用方读文件), 解析零拷贝切行。
use crate::domain::{
    is_protected_bare_domain, is_shared_suffix_bare, is_valid_domain, normalize_domain,
    parse_adguard_domain, DomainSet,
};
use crate::wildcard::{normalize_wildcard, wildcard_equivalent_protected, WildcardSet};

#[derive(Default, Clone)]
pub struct ParsedList {
    pub set: DomainSet,
    pub important: DomainSet,
    pub wild: WildcardSet,
}

#[derive(Clone, Copy, Default)]
pub struct ListOptions {
    /// 云 blocklist: 丢 protected 裸域。
    pub drop_protected_bare: bool,
    /// 云名单 (block/white): 丢 shared-suffix 裸条目。
    pub drop_shared_bare: bool,
    /// safety_whitelist: '*' 行入通配集 (其余文件 '*' 行被校验丢弃)。
    pub collect_wild: bool,
}

pub fn parse_list_text(text: &str, opt: ListOptions) -> ParsedList {
    let mut out = ParsedList {
        set: DomainSet::new(),
        important: DomainSet::new(),
        wild: WildcardSet::new(),
    };
    let add_to = |dst: &mut DomainSet, d: &str, opt: ListOptions| {
        if opt.drop_protected_bare && is_protected_bare_domain(d) {
            return;
        }
        if opt.drop_shared_bare && is_shared_suffix_bare(d) {
            return;
        }
        dst.add(d);
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('!') {
            // "!domain" $important 标记; "! comment" 仍是注释。
            let d = normalize_domain(rest);
            if is_valid_domain(&d) && !line.contains([' ', '\t']) {
                add_to(&mut out.important, &d, opt);
            }
            continue;
        }
        if opt.collect_wild && line.contains('*') {
            out.wild.add(line);
            continue;
        }
        if line.starts_with('|') || line.starts_with('@') {
            if let Some(d) = parse_adguard_domain(line) {
                add_to(&mut out.set, &d, opt);
            }
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let line = if fields.len() >= 2 && matches!(fields[0], "0.0.0.0" | "127.0.0.1" | "::") {
            fields[1]
        } else if fields.len() == 1 {
            fields[0]
        } else {
            continue;
        };
        add_to(&mut out.set, line, opt);
    }
    out
}

/// 通配文件 (block_wildcard/allow_wildcard)。guard=true (云 block):
/// 丢等效整域封保护域的通配。返回 (普通, $important)。
pub fn parse_wildcard_text(text: &str, guard: bool) -> (WildcardSet, WildcardSet) {
    let (mut ws, mut imp) = (WildcardSet::new(), WildcardSet::new());
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (line, dst) = if let Some(rest) = line.strip_prefix('!') {
            if !rest.contains('*') || rest.contains([' ', '\t']) {
                continue;
            }
            (rest, &mut imp)
        } else {
            (line, &mut ws)
        };
        if guard {
            if let Some(p) = normalize_wildcard(line) {
                if wildcard_equivalent_protected(&p) {
                    continue;
                }
            }
        }
        dst.add(line);
    }
    (ws, imp)
}

/// temp_allow.tsv: "domain expiry_unix" 每行; 过期/坏行丢, 上限 10000。
pub fn parse_temp_allow(text: &str, now_unix: i64) -> crate::hash::FxMap<Box<str>, i64> {
    let mut out = crate::hash::fx_map();
    for raw in text.lines() {
        let mut f = raw.split_whitespace();
        let (Some(d), Some(e), None) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let Ok(exp) = e.parse::<i64>() else { continue };
        if exp <= now_unix {
            continue;
        }
        let d = normalize_domain(d);
        if !d.is_empty() && out.len() < 10000 {
            out.insert(d.into_owned().into_boxed_str(), exp);
        }
    }
    out
}

/// 云名单塌缩护栏 (r47): 旧 >=100 且新 < 旧/2 视为撕裂写。
pub fn cloud_list_collapsed(name: &str, old_n: usize, new_n: usize) -> bool {
    matches!(
        name,
        "blocklist.txt" | "whitelist.txt" | "block_wildcard.txt" | "allow_wildcard.txt"
    ) && old_n >= 100
        && new_n * 2 < old_n
}
