//! 域名归一/校验 + 后缀匹配集。移植 Go list.go DomainSet/normalizeDomain/
//! isValidDomain/parseAdGuardDomain 及 protected/shared 护栏表。
//! 内存: 键 Box<str> (16B, 无 cap 冗余); 匹配零分配, 只切 &str 后缀。
use crate::hash::FxSet;
use std::borrow::Cow;

/// 归一: trim + 小写 + 去尾点 + 去 "*." 前缀。已归一输入零分配借用
/// (Go r50 fast path 同理)。
pub fn normalize_domain(s: &str) -> Cow<'_, str> {
    if !s.is_empty()
        && !s.ends_with('.')
        && !s.starts_with("*.")
        && s.bytes().all(|c| !(c.is_ascii_uppercase() || c <= b' ' || c >= 0x7f))
    {
        return Cow::Borrowed(s);
    }
    let lower = s.trim().to_ascii_lowercase();
    let t = lower.trim_end_matches('.');
    Cow::Owned(t.strip_prefix("*.").unwrap_or(t).to_owned())
}

/// 标签 [a-z0-9-], 不以 '-' 起止, 至少一个点, 标签<=63, 总长<=253。
/// 入参须已小写 (normalize 后)。
pub fn is_valid_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    })
}

/// AdGuard 行提取单域名: ||d^ / @@||d^ / 纯域名 / hosts 行。注释/空 -> None。
pub fn parse_adguard_domain(line: &str) -> Option<String> {
    let mut s = line.trim();
    if s.is_empty() || s.starts_with('!') || s.starts_with('#') {
        return None;
    }
    for p in ["@@||", "||", "@@", "|"] {
        if let Some(r) = s.strip_prefix(p) {
            s = r;
            break;
        }
    }
    if let Some(i) = s.find(['^', '$']) {
        s = &s[..i];
    }
    let s = s.trim();
    let fields: Vec<&str> = s.split_whitespace().collect();
    let s = if fields.len() >= 2 && matches!(fields[0], "0.0.0.0" | "127.0.0.1" | "::") {
        fields[1]
    } else if fields.len() == 1 {
        fields[0]
    } else {
        return None;
    };
    let d = normalize_domain(s).into_owned();
    is_valid_domain(&d).then_some(d)
}

/// 后缀匹配集: 条目 example.com 命中自身与任意 *.example.com。
#[derive(Default, Clone)]
pub struct DomainSet {
    set: FxSet<Box<str>>,
}

impl DomainSet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_capacity(n: usize) -> Self {
        Self {
            set: FxSet::with_capacity_and_hasher(n, Default::default()),
        }
    }
    /// 归一+校验后加入; 无效 (单标签 "com" 等毒行) 丢弃。返回是否新增。
    pub fn add(&mut self, name: &str) -> bool {
        let name = normalize_domain(name);
        if !name.is_empty() && is_valid_domain(&name) {
            self.set.insert(name.into_owned().into_boxed_str())
        } else {
            false
        }
    }
    pub fn len(&self) -> usize {
        self.set.len()
    }
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
    pub fn contains_exact(&self, name: &str) -> bool {
        self.set.contains(name)
    }
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.set.iter().map(|s| &**s)
    }
    pub fn matches(&self, name: &str) -> bool {
        self.match_norm(&normalize_domain(name))
    }
    /// 已归一名字直查, 零分配后缀扫描。
    #[inline]
    pub fn match_norm(&self, name: &str) -> bool {
        if self.set.is_empty() {
            return false;
        }
        let mut n = name;
        loop {
            if self.set.contains(n) {
                return true;
            }
            match n.find('.') {
                Some(i) => n = &n[i + 1..],
                None => return false,
            }
        }
    }
    /// 预估堆占用 (键字节 + 哈希表槽), 供内存对比。
    pub fn approx_bytes(&self) -> usize {
        self.set.capacity() * (std::mem::size_of::<Box<str>>() + 1)
            + self.set.iter().map(|s| s.len()).sum::<usize>()
    }
}

/// fix54r7: 云名单不得整域封的关键应用注册域 (只护裸域, 子域照拦;
/// user_blocklist 不过滤)。
pub const PROTECTED_BARE_DOMAINS: &[&str] = &[
    "gifshow.com", "ksapisrv.com", "kwaizt.com", "kuaishouzt.com", "wsukwai.com",
    "yximgs.com", "kuaishou.com", "kwai.com", "kwaishop.com", "kuaixiaodian.com",
    "k-dyn.com", "kwaicdn.com", "douyin.com", "snssdk.com", "toutiao.com",
    "byteimg.com", "bytedance.com", "qq.com", "wechat.com", "alipay.com",
    "taobao.com", "tmall.com", "jd.com", "pinduoduo.com", "yangkeduo.com",
    "bilibili.com", "bilivideo.com", "weibo.com", "weibo.cn", "baidu.com",
];

pub fn is_protected_bare_domain(name: &str) -> bool {
    PROTECTED_BARE_DOMAINS.contains(&&*normalize_domain(name))
}

/// fix54r46: 公共后缀/共享托管后缀, 云名单裸条目丢弃 (封/放都会波及全体租户)。
pub const SHARED_SUFFIX_DENYLIST: &[&str] = &[
    "cloudfront.net", "github.io", "gitlab.io", "googleapis.com",
    "googleusercontent.com", "amazonaws.com", "amazonaws.com.cn", "akamai.net",
    "akamaiedge.net", "akamaized.net", "edgesuite.net", "edgekey.net",
    "fastly.net", "azureedge.net", "azurefd.net", "cloudflare.net",
    "githubusercontent.com", "appspot.com", "firebaseapp.com", "web.app",
    "netlify.app", "vercel.app", "herokuapp.com", "s3.amazonaws.com", "com.cn",
    "net.cn", "org.cn", "gov.cn", "co.uk", "com.tw", "com.hk", "co.jp",
    "co.kr", "com.au", "com.br",
];

pub fn is_shared_suffix_bare(name: &str) -> bool {
    SHARED_SUFFIX_DENYLIST.contains(&&*normalize_domain(name))
}

/// r201: 共享 CDN 后缀 (与 ipblock 建表侧同表)。被拦域 CNAME
/// 到共享 CDN 时应答 IP 是整片共用, 不记 block 关联防误杀。
/// r207: 字节系共享域 (抖音短暂无网: 广告/日志子域与正常
/// API/图片/视频共 IP, IP 层整片误杀) 同步进表。
pub const SHARED_CDN_SUFFIXES: &[&str] = &[
    "cloudfront.net", "akamai.net", "akamaiedge.net", "akamaized.net",
    "edgesuite.net", "edgekey.net", "fastly.net", "azureedge.net",
    "azurefd.net", "cloudflare.net", "cdn77.org", "keycdn.com",
    "b-cdn.net", "llnwd.net", "cdngc.net", "googleusercontent.com",
    "amazonaws.com", "githubusercontent.com",
    "amemv.com", "snssdk.com", "byteimg.com", "pstatp.com",
    "zijieapi.com", "douyincdn.com", "douyinstatic.com", "douyinvod.com",
    "douyinpic.com", "toutiaoapi.com", "bytedanceapi.com", "volces.com",
    // r210: 诊断1404 抖音搜索/评论加载失败, lf*-vccdn/vc-gate
    // .ndcpp.com 被拦且与抖音主流量共边缘 IP, IP 层整片误杀;
    // ndcimgs/iesdouyin/toutiaoimg/toutiaovod 同为字节内容 CDN。
    // 只免 IP 层/学习关联, 域名层照常按名单判定。
    "ndcpp.com", "ndcimgs.com", "iesdouyin.com",
    "toutiaoimg.com", "toutiaovod.com",
];

/// r212: 抖音/字节业务后缀 (与 daemon ECOM_BASES 同口径)。
/// 诊断1513: bytelink100-ws-hl.amemv.com 本身不在黑名单,
/// 却被 DNS 响应 CNAME 目标 *.gtm.byte008.com 在黑名单连坐
/// 整响应拦截; vc-brain/vc-mirror/vc-hole.ndcpp.com 视频云
/// 信令整片被拦。概率无网络 = DNS 轮转到被拦 CNAME/边缘才
/// 断。业务名 (非 KEEP 广告子域) 不被通配/CNAME 连坐;
/// 精确黑名单条目与自家补充拦截 (minigame 等) 照常生效。
pub const BUSINESS_SUFFIXES: &[&str] = &[
    "douyin.com", "douyinec.com", "ecombdapi.com", "ecombdimg.com",
    "ecombdstatic.com", "douyinstatic.com", "douyincdn.com",
    "jinritemai.com", "douyinpay.com", "bytedancepay.com",
    "bytedance.com", "snssdk.com", "amemv.com", "douyinvod.com",
    "douyinpic.com", "byteimg.com", "pstatp.com", "zijieapi.com",
    "ndcpp.com", "ndcimgs.com", "iesdouyin.com", "toutiaoimg.com",
    "toutiaovod.com", "toutiaoapi.com", "bytedanceapi.com",
    "volces.com", "byte008.com",
];
/// 业务域内的广告/日志子域, 通配/CNAME 保拦不误放。
pub const BUSINESS_KEEP_BLOCK_SUFFIXES: &[&str] = &[
    "ad.douyin.com", "ad.ecombdimg.com",
    "pangolin-sdk-toutiao.com", "pangolin-sdk-toutiao1.com",
    "pangolin-sdk-toutiao-b.com", "pglstatp-toutiao.com",
    "gromore.pangolin-sdk-toutiao.com", "log.zijieapi.com",
    "mssdk.volces.com", "mssdk-bu.bytedance.com", "apmplus.volces.com",
];
fn suffix_hit(n: &str, table: &[&str]) -> bool {
    table.iter().any(|suf| {
        n == *suf
            || (n.len() > suf.len()
                && n.ends_with(suf)
                && n.as_bytes()[n.len() - suf.len() - 1] == b'.')
    })
}
/// 已归一名是否抖音业务名且非广告保拦子域。
pub fn is_business_name_norm(n: &str) -> bool {
    suffix_hit(n, BUSINESS_SUFFIXES)
        && !suffix_hit(n, BUSINESS_KEEP_BLOCK_SUFFIXES)
}
pub fn is_business_name(name: &str) -> bool {
    is_business_name_norm(&normalize_domain(name))
}

pub fn is_shared_cdn_name(name: &str) -> bool {
    let n = normalize_domain(name);
    SHARED_CDN_SUFFIXES.iter().any(|suf| {
        &*n == *suf
            || (n.len() > suf.len()
                && n.ends_with(suf)
                && n.as_bytes()[n.len() - suf.len() - 1] == b'.')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_cdn_bytedance_suffixes_r207() {
        // r207 字节系共享域: 裸域与子域都命中。
        for d in [
            "amemv.com", "api.amemv.com", "aweme.snssdk.com",
            "p3.byteimg.com", "s3.pstatp.com", "log.zijieapi.com",
            "v.douyincdn.com", "lf.douyinstatic.com", "v.douyinvod.com",
            "p.douyinpic.com", "api.toutiaoapi.com", "x.bytedanceapi.com",
            "mssdk.volces.com", "lf3-vccdn.ndcpp.com",
            "vc-gate.ndcpp.com", "p3.ndcimgs.com", "www.iesdouyin.com",
            "p3.toutiaoimg.com", "v3.toutiaovod.com",
        ] {
            assert!(is_shared_cdn_name(d), "{d}");
        }
        // 后缀边界: 形似域不命中; 非共享域不命中。
        for d in ["notamemv.com", "amemv.com.evil.com", "ads.example.com", "douyin.com"] {
            assert!(!is_shared_cdn_name(d), "{d}");
        }
        // 旧表仍在。
        assert!(is_shared_cdn_name("x.cloudfront.net"));
        // r212 业务名: bytelink/vc 信令命中, 广告子域不命中。
        for d in ["bytelink100-ws-hl.amemv.com", "vc-brain.ndcpp.com",
                  "vc-mirror-v6.ndcpp.com", "vcs-hj.zijieapi.com",
                  "x.gtm.byte008.com"] {
            assert!(is_business_name(d), "{d}");
        }
        for d in ["log.zijieapi.com", "x.log.zijieapi.com",
                  "mssdk.volces.com", "x.ad.douyin.com",
                  "notamemv.com", "ads.example.com"] {
            assert!(!is_business_name(d), "{d}");
        }
    }
}
