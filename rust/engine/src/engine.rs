//! 判定阶梯。移植 Go list.go judgeLocked + main.go candidateJudge/
//! judgeCandidates/echOuterBlocked + dnsresp.go judgeDNSResponse +
//! ipverdict.go echFallbackBlocked。优先级 (高->低):
//!   user白 > safety(域+通配) > user黑 > temp_allow > 云allow $important
//!   > 云block $important > 云白(域/通配) > 云黑(域/通配)
//! DoH 表判定: user/safety 白救回; user 黑时由 DoH 表定; temp/云 allow
//! (含 $important) 救回; 否则 DoH 表定。云黑不影响 DoH 判定。
//! Engine 为不可变快照: 判定无锁零分配, 热重载由调用方 Arc 交换整表。
use crate::app::AppAllowSync;
use crate::domain::{is_business_name, is_business_name_norm, is_protected_bare_domain, normalize_domain, DomainSet};
use crate::hash::FxMap;
use crate::ipverdict::IpVerdictCache;
use crate::wildcard::WildcardSet;
use std::net::IpAddr;

pub const WANT_BLOCKED: u8 = 1;
pub const WANT_DOH_BLOCKED: u8 = 2;
pub const WANT_EXPLICIT_ALLOW: u8 = 4;
pub const WANT_DOH_MATCH: u8 = 8;

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct NameVerdict {
    pub blocked: bool,
    pub doh_blocked: bool,
    pub explicit_allow: bool,
    pub doh_match: bool,
}

#[derive(Default, Clone)]
pub struct Engine {
    pub block: DomainSet,
    pub white: DomainSet,
    pub user_block: DomainSet,
    /// r174: 内置补充拦截 (r172 遥测域), 判定阶梯同 user_block,
    /// 但计数单独, 不冒充「我的名单」。
    pub supplement_block: DomainSet,
    pub user_white: DomainSet,
    pub safety_white: DomainSet,
    pub safety_wild: WildcardSet,
    pub doh_hosts: DomainSet,
    pub block_wild: WildcardSet,
    pub white_wild: WildcardSet,
    pub block_important: DomainSet,
    pub white_important: DomainSet,
    pub block_important_wild: WildcardSet,
    pub white_important_wild: WildcardSet,
    /// domain -> expiry unix。判定传 now, 过期即失效 (不依赖重载清扫)。
    pub temp_allow: FxMap<Box<str>, i64>,
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    fn temp_allowed(&self, name: &str, now: i64) -> bool {
        if self.temp_allow.is_empty() {
            return false;
        }
        let mut n = name;
        loop {
            if self.temp_allow.get(n).is_some_and(|e| *e > now) {
                return true;
            }
            match n.find('.') {
                Some(i) => n = &n[i + 1..],
                None => return false,
            }
        }
    }

    /// 一次归一 + 一遍阶梯, want 位决定算哪些字段 (未要的字段恒 false,
    /// 且不扫对应表, 保留 Go 短路语义)。
    pub fn judge(&self, name: &str, want: u8, now: i64) -> NameVerdict {
        // r191: 非 ASCII 名先转 punycode 再判 (名单是 punycode
        // 形态; packet 侧已转, 这里兜住其它入口的 Unicode 名)。
        // 转不了 (非法字符) 按原样走, 名单不会命中。
        if name.is_ascii() {
            self.judge_norm(&normalize_domain(name), want, now)
        } else {
            match to_punycode_name(name) {
                Some(puny) => self.judge_norm(&normalize_domain(&puny), want, now),
                None => self.judge_norm(&normalize_domain(name), want, now),
            }
        }
    }

    #[allow(unused_assignments)] // doh_known 由宏置位, 部分路径只写不读
    pub fn judge_norm(&self, name: &str, want: u8, now: i64) -> NameVerdict {
        let mut v = NameVerdict::default();
        let mut doh_known = false;
        macro_rules! doh {
            () => {{
                doh_known = true;
                v.doh_match = self.doh_hosts.match_norm(name);
                v.doh_match
            }};
        }
        macro_rules! finish {
            () => {{
                if want & WANT_DOH_MATCH != 0 && !doh_known {
                    doh!();
                }
                return v;
            }};
        }
        if want == WANT_DOH_MATCH {
            v.doh_match = doh!();
            return v;
        }
        if self.user_white.match_norm(name) {
            v.explicit_allow = true;
            finish!();
        }
        if self.safety_white.match_norm(name) || self.safety_wild.match_norm(name) {
            v.explicit_allow = true;
            finish!();
        }
        if self.user_block.match_norm(name) || self.supplement_block.match_norm(name) {
            v.blocked = true;
            if want & WANT_DOH_BLOCKED != 0 {
                v.doh_blocked = doh!();
            }
            if want & WANT_EXPLICIT_ALLOW != 0 {
                v.explicit_allow = self.temp_allowed(name, now)
                    || self.white_important.match_norm(name)
                    || self.white_important_wild.match_norm(name)
                    || self.white.match_norm(name)
                    || self.white_wild.match_norm(name);
            }
            finish!();
        }
        if self.temp_allowed(name, now) {
            v.explicit_allow = true;
            finish!();
        }
        if self.white_important.match_norm(name) || self.white_important_wild.match_norm(name) {
            v.explicit_allow = true;
            finish!();
        }
        // r212: 业务名不被通配连坐 (精确条目照拦)。
        let wild_ok = !is_business_name_norm(name);
        if want & WANT_BLOCKED != 0
            && (self.block_important.match_norm(name)
                || (wild_ok && self.block_important_wild.match_norm(name)))
        {
            v.blocked = true;
            if want & (WANT_EXPLICIT_ALLOW | WANT_DOH_BLOCKED) != 0 {
                let white = self.white.match_norm(name) || self.white_wild.match_norm(name);
                v.explicit_allow = white;
                if want & WANT_DOH_BLOCKED != 0 && !white {
                    v.doh_blocked = doh!();
                }
            }
            finish!();
        }
        let white = self.white.match_norm(name) || self.white_wild.match_norm(name);
        if white {
            v.explicit_allow = true;
            if want & WANT_BLOCKED != 0 {
                finish!();
            }
        } else if want & WANT_BLOCKED != 0 {
            v.blocked = self.block.match_norm(name) || (wild_ok && self.block_wild.match_norm(name));
        }
        if want & WANT_DOH_BLOCKED != 0 && !white {
            v.doh_blocked = doh!();
        }
        finish!();
    }

    pub fn blocked(&self, name: &str, now: i64) -> bool {
        self.judge(name, WANT_BLOCKED, now).blocked
    }
    pub fn blocked_doh(&self, name: &str, now: i64) -> bool {
        self.judge(name, WANT_DOH_BLOCKED, now).doh_blocked
    }
    pub fn explicit_allow(&self, name: &str, now: i64) -> bool {
        self.judge(name, WANT_EXPLICIT_ALLOW, now).explicit_allow
    }
    pub fn match_doh(&self, name: &str, now: i64) -> bool {
        self.judge(name, WANT_DOH_MATCH, now).doh_match
    }

    /// DNS 处理三元组: (blocked, doh_only, doh_match)。
    pub fn decide_dns(
        &self,
        name: &str,
        doh_filter: bool,
        doh_watch: bool,
        now: i64,
    ) -> (bool, bool, bool) {
        let mut want = WANT_BLOCKED;
        if doh_filter {
            want |= WANT_DOH_BLOCKED;
        }
        if doh_watch {
            want |= WANT_DOH_MATCH;
        }
        let v = self.judge(name, want, now);
        let doh_only = !v.blocked && doh_filter && v.doh_blocked;
        (v.blocked || doh_only, doh_only, doh_watch && v.doh_match)
    }

    /// SNI 处理对: (rule, doh), 任一开关关则该侧 false 且不扫表。
    pub fn blocked_and_doh(
        &self,
        name: &str,
        want_rule: bool,
        want_doh: bool,
        now: i64,
    ) -> (bool, bool) {
        let mut want = 0u8;
        if want_rule {
            want |= WANT_BLOCKED;
        }
        if want_doh {
            want |= WANT_DOH_BLOCKED;
        }
        if want == 0 {
            return (false, false);
        }
        let v = self.judge(name, want, now);
        (v.blocked, v.doh_blocked)
    }

    pub fn counts(&self) -> Counts {
        Counts {
            block: self.block.len() + self.block_important.len(),
            white: self.white.len() + self.white_important.len(),
            user_block: self.user_block.len(),
            supplement: self.supplement_block.len(),
            user_white: self.user_white.len(),
            safety: self.safety_white.len() + self.safety_wild.len(),
            wild_block: self.block_wild.len() + self.block_important_wild.len(),
            wild_allow: self.white_wild.len() + self.white_important_wild.len(),
            doh: self.doh_hosts.len(),
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Counts {
    pub block: usize,
    pub white: usize,
    pub user_block: usize,
    pub supplement: usize,
    pub user_white: usize,
    pub safety: usize,
    pub wild_block: usize,
    pub wild_allow: usize,
    pub doh: usize,
}

// ---- 端口/开关层 (main.go candidateJudge) ----

pub const DOT_PORT: u16 = 853;
pub const DOQ_ALT_PORT: u16 = 784;
pub fn is_dot_port(p: u16) -> bool {
    p == DOT_PORT || p == DOQ_ALT_PORT
}
pub fn is_https_port(p: u16) -> bool {
    matches!(p, 443 | 8443 | 2053 | 2083 | 2087 | 2096 | 9443 | 8080 | 8888 | 8000)
}

#[derive(Clone, Copy, Default)]
pub struct Switches {
    pub sni_filter: bool,
    pub doh_filter: bool,
    pub dot_filter: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct CandidateVerdict {
    pub blocked: bool,
    pub doh_only: bool,
    pub explicit_allow: bool,
    pub doh_match: bool,
}

impl Engine {
    /// 单候选名: 853/784 只判 DoH 表 (dot_filter); 其余按 sni/doh 开关。
    pub fn candidate_judge(
        &self,
        name: &str,
        dst_port: u16,
        sw: Switches,
        want_explicit: bool,
        want_watch: bool,
        now: i64,
    ) -> CandidateVerdict {
        let mut want = 0u8;
        if is_dot_port(dst_port) {
            if sw.dot_filter {
                want |= WANT_DOH_BLOCKED;
            }
        } else {
            if sw.sni_filter {
                want |= WANT_BLOCKED;
            }
            if sw.doh_filter {
                want |= WANT_DOH_BLOCKED;
            }
        }
        if want_explicit {
            want |= WANT_EXPLICIT_ALLOW;
        }
        if want_watch {
            want |= WANT_DOH_MATCH;
        }
        if want == 0 {
            return CandidateVerdict::default();
        }
        let v = self.judge(name, want, now);
        let mut out = CandidateVerdict {
            explicit_allow: v.explicit_allow,
            doh_match: v.doh_match,
            ..Default::default()
        };
        if is_dot_port(dst_port) {
            out.blocked = v.doh_blocked;
            out.doh_only = v.doh_blocked;
        } else {
            out.blocked = v.blocked || v.doh_blocked;
            out.doh_only = v.doh_blocked && !v.blocked;
        }
        out
    }

    /// 一次握手的全部候选名: 任一 blocked 即 blocked; doh_only 仅当
    /// 全部 blocked 候选都是 DoH 表命中; 全部 blocked 候选都在按应用
    /// 放行同步集才整体救回 (r60)。
    pub fn judge_candidates<'a>(
        &self,
        candidates: impl IntoIterator<Item = &'a str>,
        dst_port: u16,
        sw: Switches,
        want_watch: bool,
        app_allow: &AppAllowSync,
        now: i64,
    ) -> CandidatesVerdict<'a> {
        let mut out = CandidatesVerdict::default();
        let mut doh_only = true;
        let mut blocked_names: Vec<&'a str> = Vec::new();
        for (i, name) in candidates.into_iter().enumerate() {
            if name.is_empty() {
                continue;
            }
            let v = self.candidate_judge(name, dst_port, sw, i == 0, want_watch, now);
            if i == 0 {
                out.first_explicit = v.explicit_allow;
            }
            if want_watch && v.doh_match {
                out.doh_matches.push(name);
            }
            if !v.blocked {
                continue;
            }
            if !out.blocked {
                out.blocked_name = Some(name);
            }
            out.blocked = true;
            blocked_names.push(name);
            if !v.doh_only {
                doh_only = false;
            }
        }
        if out.blocked && blocked_names.iter().all(|n| app_allow.covers(n)) {
            out.blocked = false;
            out.blocked_name = None;
            return out;
        }
        out.doh_only = out.blocked && doh_only;
        out
    }

    /// ECH outer 名 block-only 判定: 已知公开名永不拦; 同步集救回。
    pub fn ech_outer_blocked(
        &self,
        name: &str,
        dst_port: u16,
        sw: Switches,
        app_allow: &AppAllowSync,
        now: i64,
    ) -> bool {
        if name.is_empty() || is_ech_public_name(name) || app_allow.covers(name) {
            return false;
        }
        self.candidate_judge(name, dst_port, sw, false, false, now)
            .blocked
    }

    /// ECH IP 兜底: 仅 sni_filter 开 + HTTPS 端口; 关联域须当前名单
    /// 仍 blocked、非保护裸域、非同步集。返回命中域名。
    pub fn ech_fallback_blocked<'c>(
        &self,
        cache: &'c IpVerdictCache,
        dst: IpAddr,
        dst_port: u16,
        sw: Switches,
        app_allow: &AppAllowSync,
        now: i64,
    ) -> Option<&'c str> {
        if !sw.sni_filter || !is_https_port(dst_port) {
            return None;
        }
        let domain = cache.lookup(dst, now)?;
        if domain.is_empty()
            || is_protected_bare_domain(domain)
            || app_allow.covers(domain)
            || !self.blocked(domain, now)
        {
            return None;
        }
        Some(domain)
    }
}

pub const ECH_PUBLIC_NAMES: &[&str] = &["cloudflare-ech.com"];

/// r191: 已知 ECH 公开名豁免含子域 (x.cloudflare-ech.com
/// 同样是外层公开名, 拦它误杀整片 ECH 站), 大小写/尾点
/// 不敏感; 后缀冒充 (cloudflare-ech.com.evil.com、
/// notcloudflare-ech.com) 不豁免。
pub fn is_ech_public_name(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    ECH_PUBLIC_NAMES.iter().any(|&public| {
        name.eq_ignore_ascii_case(public)
            || (name.len() > public.len()
                && name.as_bytes()[name.len() - public.len() - 1] == b'.'
                && name
                    .get(name.len() - public.len()..)
                    .is_some_and(|suffix| suffix.eq_ignore_ascii_case(public)))
    })
}

/// 非 ASCII 名转 punycode (与 packet::name 同口径; engine 不
/// 依赖 packet crate, 故此处一份。RFC 3492, UTS46 非过渡:
/// ß 不转 ss)。非法字符/超长返回 None。
fn to_punycode_name(s: &str) -> Option<String> {
    if s.is_empty() || s.len() > 768 {
        return None;
    }
    let mut mapped = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{3002}' | '\u{ff0e}' | '\u{ff61}' => mapped.push('.'),
            '\u{ff01}'..='\u{ff5e}' => mapped.push(char::from_u32(c as u32 - 0xfee0)?),
            c if c.is_whitespace() || c.is_control() => return None,
            c => mapped.push(c),
        }
    }
    let (wildcard, body) = match mapped.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, mapped.as_str()),
    };
    let body = body.trim_end_matches('.');
    if body.is_empty() || body.starts_with('.') || body.contains("..") {
        return None;
    }
    let mut out = String::new();
    if wildcard {
        out.push_str("*.");
    }
    for (i, label) in body.split('.').enumerate() {
        if label.is_empty() {
            return None;
        }
        if i > 0 {
            out.push('.');
        }
        if label.is_ascii() {
            if label.len() > 63
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
                return None;
            }
            out.push_str(&label.to_ascii_lowercase());
        } else {
            if !label
                .chars()
                .all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return None;
            }
            let lower: String = label.chars().flat_map(|c| c.to_lowercase()).collect();
            let enc = punycode_encode_label(&lower)?;
            if enc.len() + 4 > 63 {
                return None;
            }
            out.push_str("xn--");
            out.push_str(&enc);
        }
        if out.len() > 253 {
            return None;
        }
    }
    Some(out)
}

fn punycode_encode_label(label: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    fn adapt(mut delta: u32, num_points: u32, first: bool) -> u32 {
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += delta / num_points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
    }
    fn digit(d: u32) -> u8 {
        if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        }
    }
    let chars: Vec<char> = label.chars().collect();
    let mut out: Vec<u8> = chars.iter().filter(|c| c.is_ascii()).map(|&c| c as u8).collect();
    let basic = out.len();
    let mut handled = basic;
    if basic > 0 && handled < chars.len() {
        out.push(b'-');
    }
    let mut n: u32 = 128;
    let mut delta: u32 = 0;
    let mut bias: u32 = 72;
    while handled < chars.len() {
        let m = chars.iter().map(|&c| c as u32).filter(|&cp| cp >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(handled as u32 + 1)?)?;
        n = m;
        for &c in &chars {
            let cp = c as u32;
            if cp < n {
                delta = delta.checked_add(1)?;
            } else if cp == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, handled as u32 + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
        if out.len() > 59 {
            return None;
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Default, Debug)]
pub struct CandidatesVerdict<'a> {
    pub blocked: bool,
    pub doh_only: bool,
    pub blocked_name: Option<&'a str>,
    pub first_explicit: bool,
    pub doh_matches: Vec<&'a str>,
}

// ---- DNS 响应链判定 (dnsresp.go judgeDNSResponse) ----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChainKind {
    Cname,
    Svcb,
    /// r189: ech= public_name, block-only (已知公开名永不拦)。
    Ech,
}

#[derive(Clone, Copy, Debug)]
pub struct ChainTarget<'a> {
    pub name: &'a str,
    pub kind: ChainKind,
}

#[derive(Default, Debug)]
pub struct DnsRespVerdict<'a> {
    pub blocked: bool,
    /// 首个 QNAME (无则被拦目标)。
    pub qname: &'a str,
    pub target: Option<&'a str>,
    pub kind: Option<ChainKind>,
    /// 本响应被审查的层 (恒含 Cname; SVCB/HTTPS 问题或目标时含 Svcb)。
    pub judged_cname: bool,
    pub judged_svcb: bool,
    pub q_explicit: bool,
    pub q_blocked: bool,
    pub q_judged: bool,
}

pub const DNS_TYPE_SVCB: u16 = 64;
pub const DNS_TYPE_HTTPS: u16 = 65;

impl Engine {
    /// 救回优先: 任一 QNAME 明确放行或在同步集 -> 整响应放行。
    /// 否则首个 blocked 且非同步集的链目标拦截。QNAME 本身不在此重判。
    pub fn judge_dns_response<'a>(
        &self,
        qnames: &[&'a str],
        qtypes: &[u16],
        targets: &[ChainTarget<'a>],
        app_allow: &AppAllowSync,
        now: i64,
    ) -> DnsRespVerdict<'a> {
        let mut v = DnsRespVerdict {
            qname: qnames.first().copied().unwrap_or(""),
            judged_cname: true,
            ..Default::default()
        };
        v.judged_svcb = qtypes
            .iter()
            .any(|t| *t == DNS_TYPE_SVCB || *t == DNS_TYPE_HTTPS)
            || targets.iter().any(|t| matches!(t.kind, ChainKind::Svcb | ChainKind::Ech));
        if targets.is_empty() {
            return v;
        }
        for (i, q) in qnames.iter().enumerate() {
            if i == 0 {
                let nv = self.judge(q, WANT_EXPLICIT_ALLOW | WANT_BLOCKED, now);
                v.q_explicit = nv.explicit_allow;
                v.q_blocked = nv.blocked;
                v.q_judged = true;
                if nv.explicit_allow || app_allow.covers(q) {
                    return v;
                }
            } else if self.explicit_allow(q, now) || app_allow.covers(q) {
                return v;
            }
        }
        // r212: 业务 QNAME 本身未被拦时, CNAME/SVCB 目标在
        // 黑名单不连坐整响应 (bytelink -> gtm.byte008 实锤)。
        if !v.q_blocked && qnames.first().is_some_and(|q| is_business_name(q)) {
            return v;
        }
        for t in targets {
            // r189/r191: ECH 公开名与 SNI 外层同口径, 已知
            // 公开名及其子域永不拦, 免误杀整片 ECH 站。
            if t.kind == ChainKind::Ech && is_ech_public_name(t.name) {
                continue;
            }
            if app_allow.covers(t.name) {
                continue;
            }
            if self.blocked(t.name, now) {
                v.blocked = true;
                v.target = Some(t.name);
                v.kind = Some(t.kind);
                if v.qname.is_empty() {
                    v.qname = t.name;
                }
                return v;
            }
        }
        v
    }
}
