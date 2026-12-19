//! blockLog port: blocked_stats / hour_stats.tsv / block_observe.tsv /
//! blocked.log, layer counters, 10s write-through throttle, async flush.
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};

pub const MAX_COUNT_DOMAINS: usize = 500;
const STATS_FLUSH_INTERVAL_SECS: i64 = 20;
const OBSERVE_MAX_KEYS: usize = 20000;
const PENDING_MAX_KEYS: usize = 5000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layer {
    Dns = 0,
    Sni = 1,
    Quic = 2,
    Doh = 3,
    Cname = 4,
    Svcb = 5,
    Ech = 6,
    /// parseLayer unknown name: judged total only, no layer row.
    UnknownName = 7,
    /// record() domain-only: no judged counting at all.
    Unknown = -1,
}
impl Layer {
    fn sub(&self) -> bool {
        matches!(self, Layer::Doh | Layer::Cname | Layer::Svcb | Layer::Ech)
    }
    fn idx(&self) -> Option<usize> {
        match self {
            Layer::Dns => Some(0),
            Layer::Sni => Some(1),
            Layer::Quic => Some(2),
            Layer::Doh => Some(3),
            Layer::Cname => Some(4),
            Layer::Svcb => Some(5),
            Layer::Ech => Some(6),
            _ => None,
        }
    }
}
pub const LAYER_NAMES: [&str; 7] = ["dns", "sni", "quic", "doh", "cname", "svcb", "ech"];

#[derive(Clone, PartialEq, Eq, Hash)]
struct ObserveKey {
    epoch: i64,
    hour_code: i32,
    domain: String,
    uid: u32,
}
impl ObserveKey {
    fn hour_string(&self) -> String {
        let c = self.hour_code;
        format!("{:04}-{:02}-{:02} {:02}", c / 1000000, c / 10000 % 100, c / 100 % 100, c % 100)
    }
}

fn make_observe_key(epoch_secs: i64, domain: &str, uid: u32) -> ObserveKey {
    let (y, m, d, h, ..) = crate::tz::local_parts(epoch_secs);
    ObserveKey {
        epoch: epoch_secs.div_euclid(3600),
        hour_code: (((y * 100 + m) * 100 + d) * 100 + h) as i32,
        domain: domain.to_string(),
        uid,
    }
}

fn parse_hour_code(s: &str) -> Option<i32> {
    let b = s.as_bytes();
    if b.len() != 13 || b[4] != b'-' || b[7] != b'-' || b[10] != b' ' {
        return None;
    }
    let mut code: i32 = 0;
    for (i, c) in b.iter().enumerate() {
        if i == 4 || i == 7 || i == 10 {
            continue;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        code = code * 10 + (*c - b'0') as i32;
    }
    Some(code)
}

struct Inner {
    day: String,
    day_start: i64,
    day_end: i64,
    counts: HashMap<String, i64>,
    last_seen: HashMap<String, i64>,
    last_uid: HashMap<String, u32>,
    total: i64,
    judged: i64,
    layer_judged: [i64; 7],
    layer_blocked: [i64; 7],
    layer_us: [i64; 7],
    pending: HashMap<String, i64>,
    last_flush_unix: i64, // 0 = never
    last_rules: usize,
    last_white: usize,
    observe_on: bool,
    observe_keep_days: i64,
    observe_uid: bool,
    observe: HashMap<ObserveKey, i64>,
    last_observe_flush_unix: i64,
    hour_stats: HashMap<i64, [i64; 2]>,
    dirty: bool,
}

pub struct BlockLog {
    dir: PathBuf,
    mu: Mutex<Inner>,
    flush_mu: Mutex<()>,
    flush_wg: Arc<(Mutex<usize>, Condvar)>,
}

impl BlockLog {
    pub fn new(dir: &std::path::Path) -> Arc<Self> {
        let now = crate::sys::now_unix();
        let mut inner = Inner {
            day: crate::tz::format_local_date(now),
            day_start: 0,
            day_end: 0,
            counts: HashMap::new(),
            last_seen: HashMap::new(),
            last_uid: HashMap::new(),
            total: 0,
            judged: 0,
            layer_judged: [0; 7],
            layer_blocked: [0; 7],
            layer_us: [0; 7],
            pending: HashMap::new(),
            last_flush_unix: 0,
            last_rules: 0,
            last_white: 0,
            observe_on: false,
            observe_keep_days: 7,
            observe_uid: false,
            observe: HashMap::new(),
            last_observe_flush_unix: 0,
            hour_stats: HashMap::new(),
            dirty: false,
        };
        set_day_bounds(&mut inner, now);
        let b = BlockLog {
            dir: dir.to_path_buf(),
            mu: Mutex::new(inner),
            flush_mu: Mutex::new(()),
            flush_wg: Arc::new((Mutex::new(0), Condvar::new())),
        };
        b.load_stats();
        b.load_hour_stats();
        Arc::new(b)
    }

    pub fn set_observe(&self, on: bool, keep_days: i32, record_uid: bool) {
        let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        g.observe_on = on;
        if (1..=90).contains(&keep_days) {
            g.observe_keep_days = keep_days as i64;
        }
        g.observe_uid = record_uid;
    }

    fn load_stats(&self) {
        let Ok(body) = std::fs::read(self.dir.join("run/blocked_stats")) else {
            return;
        };
        let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        let mut sum_domains: i64 = 0;
        for raw in String::from_utf8_lossy(&body).lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if k == "date" && v != g.day {
                    g.counts.clear();
                    g.last_seen.clear();
                    g.last_uid.clear();
                    g.total = 0;
                    g.judged = 0;
                    g.layer_judged = [0; 7];
                    g.layer_blocked = [0; 7];
                    g.layer_us = [0; 7];
                    return;
                }
                if k.starts_with("layer_") {
                    if let Ok(n) = v.parse::<i64>() {
                        if n > 0 {
                            let parts: Vec<&str> = k.split('_').collect();
                            if parts.len() >= 3 {
                                if let Some(l) = LAYER_NAMES.iter().position(|x| *x == parts[1]) {
                                    if parts.len() == 4 && parts[2] == "us" && parts[3] == "total" {
                                        g.layer_us[l] = n;
                                    } else if parts.len() == 3 && parts[2] == "judged" {
                                        g.layer_judged[l] = n;
                                    } else if parts.len() == 3 && parts[2] == "blocked" {
                                        g.layer_blocked[l] = n;
                                    }
                                }
                            }
                        }
                    }
                }
                if k == "judged" {
                    if let Ok(n) = v.parse::<i64>() {
                        if n > 0 {
                            g.judged = n;
                        }
                    }
                }
                if k == "total" {
                    if let Ok(n) = v.parse::<i64>() {
                        if n > g.total {
                            g.total = n;
                        }
                    }
                }
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 2 && fields.len() <= 4 {
                if let Ok(n) = fields[1].parse::<i64>() {
                    if n > 0 {
                        g.counts.insert(fields[0].to_string(), n);
                        sum_domains += n;
                        if fields.len() >= 3 {
                            if let Ok(ts) = fields[2].parse::<i64>() {
                                if ts > 0 {
                                    g.last_seen.insert(fields[0].to_string(), ts);
                                }
                            }
                        }
                        if fields.len() == 4 {
                            if let Ok(u) = fields[3].parse::<u32>() {
                                if u > 0 {
                                    g.last_uid.insert(fields[0].to_string(), u);
                                }
                            }
                        }
                    }
                }
            }
        }
        if sum_domains > g.total {
            g.total = sum_domains;
        }
    }

    fn load_hour_stats(&self) {
        let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(body) = std::fs::read(self.dir.join("run/hour_stats.tsv")) {
            let cutoff = (crate::sys::now_unix() - 8 * 86400).div_euclid(3600);
            for raw in String::from_utf8_lossy(&body).lines() {
                let parts: Vec<&str> = raw.trim().split('\t').collect();
                if parts.len() != 3 {
                    continue;
                }
                if let (Ok(ep), Ok(j), Ok(bl)) = (
                    parts[0].parse::<i64>(),
                    parts[1].parse::<i64>(),
                    parts[2].parse::<i64>(),
                ) {
                    if ep >= cutoff && j >= 0 && bl >= 0 {
                        g.hour_stats.insert(ep, [j, bl]);
                    }
                }
            }
        }
        if g.hour_stats.is_empty() && (g.judged > 0 || g.total > 0) {
            let mut blocked = g.layer_blocked[0] + g.layer_blocked[1] + g.layer_blocked[2];
            if blocked == 0 {
                blocked = g.total;
            }
            let ep = crate::sys::now_unix().div_euclid(3600);
            let judged = g.judged;
            g.hour_stats.insert(ep, [judged, blocked]);
        }
    }

    pub fn record_judged_layer(self: &Arc<Self>, layer: Layer, blocked: bool, us: i64) {
        self.record_decision(layer, blocked, us, "", 0, false);
    }
    pub fn record_domain(self: &Arc<Self>, domain: &str, uid: u32) {
        self.record_decision(Layer::Unknown, true, 0, domain, uid, true);
    }
    pub fn record_judged_blocked(self: &Arc<Self>, layer: Layer, blocked: bool, us: i64, domain: &str, uid: u32) {
        self.record_decision(layer, blocked, us, domain, uid, !domain.is_empty());
    }

    fn record_decision(self: &Arc<Self>, layer: Layer, blocked: bool, us: i64, domain: &str, uid: u32, count_domain: bool) {
        let now = crate::sys::now_unix();
        let (due, rules, white) = {
            let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            roll_day_locked(&mut g, now);
            g.dirty = true;
            if layer != Layer::Unknown {
                if !layer.sub() {
                    g.judged += 1;
                    let ep = now.div_euclid(3600);
                    let hs = g.hour_stats.entry(ep).or_insert([0, 0]);
                    hs[0] += 1;
                    if blocked {
                        hs[1] += 1;
                    }
                }
                if let Some(l) = layer.idx() {
                    g.layer_us[l] += us;
                    g.layer_judged[l] += 1;
                    if blocked {
                        g.layer_blocked[l] += 1;
                    }
                }
            }
            if count_domain {
                if !g.counts.contains_key(domain) && g.counts.len() >= MAX_COUNT_DOMAINS {
                    evict_min_locked(&mut g);
                }
                // r154: 已有键走 get_mut 免 String 分配（热路径）
                match g.counts.get_mut(domain) {
                    Some(n) => *n += 1,
                    None => {
                        g.counts.insert(domain.to_string(), 1);
                    }
                }
                match g.last_seen.get_mut(domain) {
                    Some(ts) => *ts = now,
                    None => {
                        g.last_seen.insert(domain.to_string(), now);
                    }
                }
                if uid != 0 {
                    match g.last_uid.get_mut(domain) {
                        Some(u) => *u = uid,
                        None => {
                            g.last_uid.insert(domain.to_string(), uid);
                        }
                    }
                }
                if g.pending.contains_key(domain) || g.pending.len() < PENDING_MAX_KEYS {
                    match g.pending.get_mut(domain) {
                        Some(n) => *n += 1,
                        None => {
                            g.pending.insert(domain.to_string(), 1);
                        }
                    }
                }
                g.total += 1;
                if g.observe_on {
                    let u = if g.observe_uid { uid } else { 0 };
                    let k = make_observe_key(now, domain, u);
                    if g.observe.contains_key(&k) || g.observe.len() < OBSERVE_MAX_KEYS {
                        *g.observe.entry(k).or_insert(0) += 1;
                    }
                }
            }
            let due = g.last_flush_unix == 0 || now - g.last_flush_unix >= STATS_FLUSH_INTERVAL_SECS;
            if due {
                g.last_flush_unix = now;
            }
            (due, g.last_rules, g.last_white)
        };
        if due {
            self.flush_async(rules, white);
        }
    }

    fn flush_async(self: &Arc<Self>, rules: usize, white: usize) {
        {
            let mut n = self.flush_wg.0.lock().unwrap_or_else(|e| e.into_inner());
            *n += 1;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            me.flush_now(rules, white);
            let mut n = me.flush_wg.0.lock().unwrap_or_else(|e| e.into_inner());
            *n -= 1;
            me.flush_wg.1.notify_all();
        });
    }

    fn wait_flush_async(&self) {
        let mut n = self.flush_wg.0.lock().unwrap_or_else(|e| e.into_inner());
        while *n > 0 {
            n = self.flush_wg.1.wait(n).unwrap_or_else(|e| e.into_inner());
        }
    }

    pub fn flush_if_dirty(self: &Arc<Self>, rules: usize, white: usize) {
        let dirty = {
            let g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            g.dirty || rules != g.last_rules || white != g.last_white
        };
        if dirty {
            self.flush(rules, white);
        }
    }

    pub fn flush(self: &Arc<Self>, rules: usize, white: usize) {
        self.wait_flush_async();
        self.flush_now(rules, white);
    }

    fn flush_now(&self, rules: usize, white: usize) {
        let _fg = self.flush_mu.lock().unwrap_or_else(|e| e.into_inner());
        let (pending, day, total, judged, lj, lb, lu, counts, last_seen, last_uid, hour_stats) = {
            let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            g.last_rules = rules;
            g.last_white = white;
            g.last_flush_unix = crate::sys::now_unix();
            g.dirty = false;
            let pending = std::mem::take(&mut g.pending);
            let cutoff = (crate::sys::now_unix() - 8 * 86400).div_euclid(3600);
            g.hour_stats.retain(|ep, _| *ep >= cutoff);
            (
                pending,
                g.day.clone(),
                g.total,
                g.judged,
                g.layer_judged,
                g.layer_blocked,
                g.layer_us,
                g.counts.clone(),
                g.last_seen.clone(),
                g.last_uid.clone(),
                g.hour_stats.clone(),
            )
        };
        self.write_hour_stats(&hour_stats);
        self.write_stats(&day, total, judged, &counts, &last_seen, &last_uid, rules, white, &lj, &lb, &lu);
        if pending.is_empty() || !crate::log::logging_on() {
            return;
        }
        let path = self.dir.join("log/blocked.log");
        crate::log::rotate_if_large(&path, crate::log::MAX_LOG_BYTES);
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(&path) {
            let mut domains: Vec<&String> = pending.keys().collect();
            domains.sort();
            let ts = crate::tz::format_local(crate::sys::now_unix());
            for d in domains {
                let _ = writeln!(f, "{} {} {}", ts, d, pending[d]);
            }
        }
    }

    fn write_stats(
        &self,
        day: &str,
        total: i64,
        judged: i64,
        counts: &HashMap<String, i64>,
        last_seen: &HashMap<String, i64>,
        last_uid: &HashMap<String, u32>,
        rules: usize,
        white: usize,
        lj: &[i64; 7],
        lb: &[i64; 7],
        lu: &[i64; 7],
    ) {
        let mut sb = format!(
            "date={day}\ntotal={total}\njudged={judged}\nunique={}\nrules={rules}\nwhitelist={white}\n",
            counts.len()
        );
        for (l, name) in LAYER_NAMES.iter().enumerate() {
            sb.push_str(&format!(
                "layer_{name}_judged={}\nlayer_{name}_blocked={}\nlayer_{name}_us_total={}\n",
                lj[l], lb[l], lu[l]
            ));
        }
        let mut entries: Vec<(&String, i64, i64)> = counts
            .iter()
            .map(|(d, n)| (d, *n, last_seen.get(d).copied().unwrap_or(0)))
            .collect();
        entries.sort_by(|a, b| b.2.cmp(&a.2).then(b.1.cmp(&a.1)).then(a.0.cmp(b.0)));
        for (d, n, last) in entries {
            sb.push_str(&format!("{d} {n} {last} {}\n", last_uid.get(d).copied().unwrap_or(0)));
        }
        let _ = crate::util::write_file_atomic(&self.dir.join("run/blocked_stats"), sb.as_bytes());
    }

    fn write_hour_stats(&self, hour_stats: &HashMap<i64, [i64; 2]>) {
        let mut eps: Vec<i64> = hour_stats.keys().copied().collect();
        eps.sort_unstable();
        let mut sb = String::new();
        for ep in eps {
            sb.push_str(&format!("{ep}\t{}\t{}\n", hour_stats[&ep][0], hour_stats[&ep][1]));
        }
        let _ = crate::util::write_file_atomic(&self.dir.join("run/hour_stats.tsv"), sb.as_bytes());
    }

    pub fn flush_observe_if_due(self: &Arc<Self>) {
        let due = {
            let g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            // r116: 有增量 60s 即落盘（旧 300s，开机首轮 delta 空
            // 后要等满 5 分钟，observe_rows 长时间假 0）
            g.observe_on && !g.observe.is_empty()
                && crate::sys::now_unix() - g.last_observe_flush_unix >= 15
        };
        if due {
            self.flush_observe();
        }
    }

    pub fn flush_observe(self: &Arc<Self>) {
        self.wait_flush_async();
        let _fg = self.flush_mu.lock().unwrap_or_else(|e| e.into_inner());
        let (delta, keep_days) = {
            let g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            if !g.observe_on {
                return;
            }
            (g.observe.clone(), g.observe_keep_days)
        };
        if delta.is_empty() {
            return;
        }
        let path = self.dir.join("run/block_observe.tsv");
        let mut merged: HashMap<ObserveKey, i64> = HashMap::new();
        if let Ok(body) = std::fs::read(&path) {
            for raw in String::from_utf8_lossy(&body).lines() {
                let fields: Vec<&str> = raw.split('\t').collect();
                let (key, cnt) = match fields.len() {
                    5 => {
                        let (Ok(ep), Some(hc), Ok(uid)) = (
                            fields[0].parse::<i64>(),
                            parse_hour_code(fields[1]),
                            fields[3].parse::<u32>(),
                        ) else {
                            continue;
                        };
                        (
                            ObserveKey { epoch: ep, hour_code: hc, domain: fields[2].to_string(), uid },
                            fields[4],
                        )
                    }
                    4 => {
                        let (Some(hc), Ok(uid)) =
                            (parse_hour_code(fields[0]), fields[2].parse::<u32>())
                        else {
                            continue;
                        };
                        // Legacy: local hour -> epoch hour.
                        let (y, mo, d, h) = (
                            (hc / 1000000) as i64,
                            (hc / 10000 % 100) as u32,
                            (hc / 100 % 100) as u32,
                            (hc % 100) as i64,
                        );
                        let local = crate::tz::days_from_civil(y, mo, d) * 86400 + h * 3600;
                        let ep = (local - crate::tz::cached_offset_at(local)).div_euclid(3600);
                        (
                            ObserveKey { epoch: ep, hour_code: hc, domain: fields[1].to_string(), uid },
                            fields[3],
                        )
                    }
                    _ => continue,
                };
                if let Ok(n) = cnt.parse::<i64>() {
                    if n > 0 {
                        *merged.entry(key).or_insert(0) += n;
                    }
                }
            }
        }
        for (k, n) in &delta {
            *merged.entry(k.clone()).or_insert(0) += n;
        }
        let now = crate::sys::now_unix();
        let cutoff_epoch = (now - keep_days * 86400).div_euclid(3600);
        let cutoff_key = make_observe_key(now - keep_days * 86400, "", 0);
        let mut keys: Vec<ObserveKey> = merged
            .keys()
            .filter(|k| {
                if k.epoch > 0 {
                    k.epoch >= cutoff_epoch
                } else {
                    k.hour_code >= cutoff_key.hour_code
                }
            })
            .cloned()
            .collect();
        keys.sort_by(|a, b| {
            a.epoch
                .cmp(&b.epoch)
                .then(a.hour_code.cmp(&b.hour_code))
                .then(a.domain.cmp(&b.domain))
                .then(a.uid.cmp(&b.uid))
        });
        let mut sb = String::new();
        for k in &keys {
            sb.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                k.epoch,
                k.hour_string(),
                k.domain,
                k.uid,
                merged[k]
            ));
        }
        if crate::util::write_file_atomic(&path, sb.as_bytes()).is_err() {
            return; // delta kept for next attempt
        }
        let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        for (k, n) in &delta {
            match g.observe.get(k).copied() {
                Some(cur) if cur > *n => {
                    g.observe.insert(k.clone(), cur - n);
                }
                _ => {
                    g.observe.remove(k);
                }
            }
        }
        g.last_observe_flush_unix = crate::sys::now_unix();
    }

    /// (day, total, unique) snapshot for diagnostics.
    /// r220: 累计判定数 (apply 避高峰速率采样用, 只在 tick 读)。
    pub fn judged_total(&self) -> i64 {
        self.mu.lock().unwrap_or_else(|e| e.into_inner()).judged
    }
    pub fn snapshot(&self) -> (String, i64, usize) {
        let g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        (g.day.clone(), g.total, g.counts.len())
    }
}

fn set_day_bounds(g: &mut Inner, now: i64) {
    g.day_start = crate::tz::local_midnight(now);
    // Next local midnight: probe +36h then take its midnight; on DST
    // days the day is 23/25h, still the next date's midnight.
    let probe = g.day_start + 36 * 3600;
    g.day_end = crate::tz::local_midnight(probe);
    if g.day_end <= g.day_start {
        g.day_end = g.day_start + 86400;
    }
}

fn roll_day_locked(g: &mut Inner, now: i64) {
    if now >= g.day_start && now < g.day_end && g.day_end != 0 {
        return;
    }
    let d = crate::tz::format_local_date(now);
    if d != g.day {
        g.day = d;
        set_day_bounds(g, now);
        g.counts.clear();
        g.last_seen.clear();
        g.last_uid.clear();
        g.pending.clear();
        g.total = 0;
        g.judged = 0;
        g.layer_judged = [0; 7];
        g.layer_blocked = [0; 7];
        g.layer_us = [0; 7];
    } else {
        set_day_bounds(g, now);
    }
}

fn evict_min_locked(g: &mut Inner) {
    let mut min_dom: Option<String> = None;
    let mut min_n = i64::MAX;
    for (d, n) in &g.counts {
        if *n < min_n {
            min_n = *n;
            min_dom = Some(d.clone());
        }
    }
    if let Some(d) = min_dom {
        g.counts.remove(&d);
        g.last_seen.remove(&d);
        g.last_uid.remove(&d);
    }
}
