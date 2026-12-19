//! r219: 轻量 AI 自学习 (在线逻辑回归打分, 非大模型)。
//! 特征: 广告/业务关键词、数字比、熵、标签长度/深度、连字符、
//! 元音比、随机串形态 + token 哈希桶 (80 维)。训练标签来自
//! 名单判定 (拦=1 / 明确放行=0), SGD 在线更新, 权重 L2 衰减
//! 遗忘旧经验。未知域名打分高且强信号>=2 才 AI 拦截; 业务名/
//! 明确放行永不 AI 拦 (守护层门控 + 本层业务词否决)。
//! 学到的域名条目 cap 4096、TTL 7 天、过期自动清 (忘得对);
//! 序列化 TSV 跨重启保留 (守护层落盘)。
use crate::hash::FxMap;
use std::collections::hash_map::Entry as MapEntry;

pub const DIM: usize = 96;
const TOKEN_BASE: usize = 16;
const TOKEN_BUCKETS: usize = DIM - TOKEN_BASE;
pub const ENTRY_CAP: usize = 4096;
pub const ENTRY_TTL_SECS: i64 = 7 * 24 * 3600;

const STRONG_KW: &[&str] = &[
    "ad", "ads", "adx", "adservice", "adserver", "advert", "advertising", "banner",
    "track", "tracker", "tracking", "analytics", "telemetry", "beacon", "pixel",
    "sponsor", "promo", "promotion", "marketing", "attribution", "fingerprint",
    "audience", "impression", "click", "cpc", "cpm", "popunder", "popup",
    "interstitial", "monetization", "adsdk", "admob", "gdt", "pangolin",
];
const WEAK_KW: &[&str] = &[
    "log", "logs", "stat", "stats", "metrics", "collect", "collector", "report",
    "crash", "monitor", "probe", "sdk", "push", "notice", "recommend", "rec",
    "event", "events", "profile", "device", "identify", "segment", "insight",
    "measure", "measurement", "experiment", "abtest", "growth", "retention",
];
const BUSINESS_KW: &[&str] = &[
    "api", "www", "mail", "login", "auth", "pay", "payment", "search", "video",
    "live", "shop", "store", "bank", "gov", "edu", "news", "music", "game",
    "cloud", "cdn", "img", "image", "static", "download", "upload", "account",
    "user", "order", "ticket", "map", "weather", "health", "school", "work",
];

#[derive(Clone, Copy)]
pub struct Features {
    pub x: [f32; DIM],
    pub strong: u32,
    pub weak: u32,
    pub business: u32,
    pub random_like: bool,
}

fn tokens(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for label in name.split('.') {
        let mut cur = String::new();
        for c in label.chars() {
            if c.is_ascii_alphabetic() {
                cur.push(c.to_ascii_lowercase());
            } else {
                if cur.len() >= 2 {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
            }
        }
        if cur.len() >= 2 {
            out.push(cur);
        }
    }
    out
}

pub fn features(name: &str) -> Features {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').filter(|s| !s.is_empty()).collect();
    let toks = tokens(&name);
    let mut f = Features { x: [0.0; DIM], strong: 0, weak: 0, business: 0, random_like: false };
    f.x[0] = 1.0;
    let bytes = name.as_bytes();
    let digits = bytes.iter().filter(|b| b.is_ascii_digit()).count() as f32;
    let letters = bytes.iter().filter(|b| b.is_ascii_alphabetic()).count() as f32;
    let vowels = bytes
        .iter()
        .filter(|b| matches!(b.to_ascii_lowercase(), b'a' | b'e' | b'i' | b'o' | b'u'))
        .count() as f32;
    // Shannon 熵 (字符分布)
    let mut freq = [0u32; 128];
    for b in bytes {
        if (*b as usize) < 128 {
            freq[*b as usize] += 1;
        }
    }
    let n = bytes.len().max(1) as f32;
    let entropy: f32 = freq
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f32 / n;
            -p * p.log2()
        })
        .sum();
    let longest = labels.iter().map(|l| l.len()).max().unwrap_or(0) as f32;
    let hyphens = bytes.iter().filter(|b| **b == b'-').count() as f32;
    for t in &toks {
        if STRONG_KW.contains(&t.as_str()) {
            f.strong += 1;
        } else if WEAK_KW.contains(&t.as_str()) {
            f.weak += 1;
        } else if BUSINESS_KW.contains(&t.as_str()) {
            f.business += 1;
        }
        // token 哈希桶: 学到的词形经验 (如某 SDK 专有词)
        let mut h: u32 = 2166136261;
        for b in t.bytes() {
            h ^= b as u32;
            h = h.wrapping_mul(16777619);
        }
        f.x[TOKEN_BASE + (h as usize % TOKEN_BUCKETS)] += 1.0;
    }
    // 随机串形态: 长标签 + 低元音比 / 高数字比 / 高熵
    let vowel_ratio = if letters > 0.0 { vowels / letters } else { 0.0 };
    f.random_like = longest >= 12.0 && (vowel_ratio < 0.22 || digits / n > 0.25 || entropy > 3.6);
    f.x[1] = (f.strong as f32).min(3.0);
    f.x[2] = (f.weak as f32).min(3.0);
    f.x[3] = (f.business as f32).min(3.0);
    f.x[4] = digits / n;
    f.x[5] = (entropy - 3.0).clamp(-1.5, 2.0);
    f.x[6] = (longest / 24.0).min(1.5);
    f.x[7] = (labels.len() as f32 - 2.0).clamp(0.0, 4.0) * 0.5;
    f.x[8] = hyphens.min(4.0) * 0.5;
    f.x[9] = (0.38 - vowel_ratio).clamp(-0.4, 0.4) * 2.0;
    f.x[10] = if f.random_like { 1.0 } else { 0.0 };
    f.x[11] = if name.starts_with("ad") || name.contains(".ad") || name.contains("-ad") {
        1.0
    } else {
        0.0
    };
    f
}

#[derive(Clone)]
pub struct LearnEntry {
    pub hits: u32,
    pub ai_blocks: u32,
    pub score_milli: i32,
    pub first_seen: i64,
    pub last_seen: i64,
}

pub struct LearnAi {
    w: [f32; DIM],
    pub samples: u64,
    pub ai_blocks: u64,
    pub entries: FxMap<Box<str>, LearnEntry>,
    pub dirty: bool,
}

impl Default for LearnAi {
    fn default() -> Self {
        Self::new()
    }
}

impl LearnAi {
    pub fn new() -> Self {
        let mut w = [0f32; DIM];
        // 先验: 强关键词明显偏广告, 业务词偏正常, 其余温和。
        w[0] = -2.2; // bias: 默认不拦
        w[1] = 2.4; // strong kw
        w[2] = 0.9; // weak kw
        w[3] = -1.6; // business kw
        w[4] = 1.2; // digit ratio
        w[5] = 0.5; // entropy
        w[6] = 0.4; // longest label
        w[7] = 0.25; // depth
        w[8] = 0.3; // hyphens
        w[9] = 0.8; // low vowel
        w[10] = 1.1; // random-like
        w[11] = 1.4; // ad prefix shape
        LearnAi { w, samples: 0, ai_blocks: 0, entries: crate::hash::fx_map(), dirty: false }
    }

    pub fn score(&self, f: &Features) -> f32 {
        let z: f32 = self.w.iter().zip(f.x.iter()).map(|(w, x)| w * x).sum();
        1.0 / (1.0 + (-z.clamp(-30.0, 30.0)).exp())
    }

    fn signals(f: &Features) -> u32 {
        let mut s = 0;
        if f.strong > 0 {
            s += 1;
        }
        if f.weak > 0 {
            s += 1;
        }
        if f.random_like {
            s += 1;
        }
        if f.x[11] > 0.0 {
            s += 1;
        }
        s
    }

    /// 名单标签训练 (拦=1/放行=0)。weight<1 为弱标签。
    pub fn train(&mut self, name: &str, label: f32, weight: f32) {
        let f = features(name);
        let p = self.score(&f);
        let lr = (0.06 / (1.0 + self.samples as f32 / 4000.0)).max(0.006) * weight;
        let err = label - p;
        for i in 0..DIM {
            if f.x[i] != 0.0 {
                self.w[i] = (self.w[i] + lr * err * f.x[i] - lr * 0.002 * self.w[i])
                    .clamp(-6.0, 6.0);
            }
        }
        self.samples += 1;
        self.dirty = true;
    }

    fn touch(&mut self, name: &str, score: f32, now: i64) -> (u32, u32) {
        if !self.entries.contains_key(name) && self.entries.len() >= ENTRY_CAP {
            self.prune(now);
            if self.entries.len() >= ENTRY_CAP {
                // 淘汰最旧 1/8
                let mut all: Vec<(Box<str>, i64)> =
                    self.entries.iter().map(|(k, e)| (k.clone(), e.last_seen)).collect();
                all.sort_by_key(|(_, t)| *t);
                for (k, _) in all.into_iter().take(ENTRY_CAP / 8) {
                    self.entries.remove(&k);
                }
            }
        }
        match self.entries.entry(name.into()) {
            MapEntry::Occupied(mut e) => {
                let e = e.get_mut();
                e.hits += 1;
                e.last_seen = now;
                e.score_milli = (score * 1000.0) as i32;
                (e.hits, e.ai_blocks)
            }
            MapEntry::Vacant(v) => {
                v.insert(LearnEntry {
                    hits: 1,
                    ai_blocks: 0,
                    score_milli: (score * 1000.0) as i32,
                    first_seen: now,
                    last_seen: now,
                });
                (1, 0)
            }
        }
    }

    /// 未知名判定: 返回 (是否 AI 拦, 分数)。业务词且无强词否决;
    /// 强信号>=2 且分数>=0.93 立拦 (学得快), 或重复出现>=3 次
    /// 且分数>=0.88 (确认后拦, 准)。已 AI 拦过的条目未过期
    /// 直接拦 (记忆)。
    pub fn decide_unknown(&mut self, name: &str, now: i64) -> (bool, f32) {
        let f = features(name);
        let score = self.score(&f);
        let (hits, prev_blocks) = self.touch(name, score, now);
        self.dirty = true;
        if f.business > 0 && f.strong == 0 {
            return (false, score);
        }
        let sig = Self::signals(&f);
        let block = prev_blocks > 0
            || (sig >= 2 && score >= 0.93)
            || (sig >= 2 && hits >= 3 && score >= 0.88);
        if block {
            self.ai_blocks += 1;
            if let Some(e) = self.entries.get_mut(name) {
                e.ai_blocks += 1;
            }
            // 自强化: AI 拦下的当正样本弱训练, 越学越准
            self.train(name, 1.0, 0.5);
        } else if score < 0.5 {
            // 明显正常: 弱负样本, 不把 borderline 教成正常
            self.train(name, 0.0, 0.15);
        }
        (block, score)
    }

    /// 过期清理 + 权重衰减遗忘 (守护 slow_tick 周期调用)。
    pub fn prune(&mut self, now: i64) {
        let before = self.entries.len();
        self.entries.retain(|_, e| now - e.last_seen < ENTRY_TTL_SECS);
        if self.entries.len() != before {
            self.dirty = true;
        }
        for w in self.w.iter_mut().skip(TOKEN_BASE) {
            *w *= 0.999;
        }
    }

    pub fn clear(&mut self) {
        *self = LearnAi::new();
        self.dirty = true;
    }

    pub fn top_entries(&self, n: usize) -> Vec<(String, i32, u32, u32)> {
        let mut v: Vec<(String, i32, u32, u32)> = self
            .entries
            .iter()
            .filter(|(_, e)| e.ai_blocks > 0 || e.score_milli >= 700)
            .map(|(k, e)| (k.to_string(), e.score_milli, e.hits, e.ai_blocks))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(b.3.cmp(&a.3)));
        v.truncate(n);
        v
    }

    pub fn serialize(&self) -> String {
        let mut s = String::with_capacity(4096 + self.entries.len() * 48);
        s.push_str(&format!("S\t{}\t{}\n", self.samples, self.ai_blocks));
        s.push_str("W");
        for w in &self.w {
            s.push_str(&format!("\t{}", (w * 1000.0).round() as i32));
        }
        s.push('\n');
        for (k, e) in &self.entries {
            s.push_str(&format!(
                "E\t{}\t{}\t{}\t{}\t{}\t{}\n",
                k, e.hits, e.ai_blocks, e.score_milli, e.first_seen, e.last_seen
            ));
        }
        s
    }

    pub fn deserialize(text: &str, now: i64) -> LearnAi {
        let mut ai = LearnAi::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            match f.first().copied() {
                Some("S") if f.len() >= 3 => {
                    ai.samples = f[1].parse().unwrap_or(0);
                    ai.ai_blocks = f[2].parse().unwrap_or(0);
                }
                Some("W") if f.len() == DIM + 1 => {
                    for i in 0..DIM {
                        if let Ok(v) = f[i + 1].parse::<i32>() {
                            ai.w[i] = (v as f32 / 1000.0).clamp(-6.0, 6.0);
                        }
                    }
                }
                Some("E") if f.len() >= 7 && ai.entries.len() < ENTRY_CAP => {
                    let last: i64 = f[6].parse().unwrap_or(0);
                    if now - last < ENTRY_TTL_SECS && !f[1].is_empty() {
                        ai.entries.insert(
                            f[1].into(),
                            LearnEntry {
                                hits: f[2].parse().unwrap_or(1),
                                ai_blocks: f[3].parse().unwrap_or(0),
                                score_milli: f[4].parse().unwrap_or(0),
                                first_seen: f[5].parse().unwrap_or(last),
                                last_seen: last,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        ai.dirty = false;
        ai
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ad_like_scores_high_business_low() {
        let ai = LearnAi::new();
        let ad = ai.score(&features("ads.tracker-x9f3k2.example-ads.com"));
        let biz = ai.score(&features("api.video.example.com"));
        assert!(ad > 0.85, "ad={ad}");
        assert!(biz < 0.3, "biz={biz}");
    }

    #[test]
    fn decide_blocks_strong_unknown_not_business() {
        let mut ai = LearnAi::new();
        let (b, _) = ai.decide_unknown("adservice.tracking9x8k7z.example.com", 1000);
        assert!(b);
        let (b2, _) = ai.decide_unknown("api.search.example.com", 1000);
        assert!(!b2);
        // 记忆: 第二次直接拦
        let (b3, _) = ai.decide_unknown("adservice.tracking9x8k7z.example.com", 1001);
        assert!(b3);
    }

    #[test]
    fn training_shifts_weights_and_roundtrip() {
        let mut ai = LearnAi::new();
        for _ in 0..60 {
            ai.train("promo.click-abc123.example.net", 1.0, 1.0);
            ai.train("mail.account.example.net", 0.0, 1.0);
        }
        let s = ai.serialize();
        let ai2 = LearnAi::deserialize(&s, 2000);
        assert_eq!(ai2.samples, ai.samples);
        assert!(ai2.score(&features("promo.click-xyz789.example.net")) > 0.8);
        assert!(ai2.score(&features("mail.account.example.net")) < 0.3);
    }

    #[test]
    fn prune_expires_entries() {
        let mut ai = LearnAi::new();
        ai.decide_unknown("ads.tracker.example.com", 1000);
        assert_eq!(ai.entries.len(), 1);
        ai.prune(1000 + ENTRY_TTL_SECS + 1);
        assert_eq!(ai.entries.len(), 0);
    }
}
