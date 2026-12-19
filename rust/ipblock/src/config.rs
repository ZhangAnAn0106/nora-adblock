// Config loading: data/config KEY=VALUE plus environment overrides.
// Faithful port of the Go config.go (fix54r16 env override semantics).
//
// Quirk preserved: if data/config cannot be read at all, pure
// defaults are returned and the environment is NOT consulted.

use std::collections::HashMap;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Config {
    /// IPBLOCK_UPSTREAM [+ IPBLOCK_UPSTREAM2], kept verbatim for state.
    pub upstreams: Vec<String>,
    pub ttl_min: i64,
    pub ttl_max: i64,
    pub budget_s: i64,
    pub concurrency: i64,
    pub allow_max: i64,
    pub interval_h: i64,
    /// r171: 批量大面积失败后的换通道重试轮数 (0=不重试)。
    pub retry_rounds: i64,
    /// r171: 每轮重试前短间隔秒数 (恢复窗口, 非等 2h 周期)。
    pub retry_sleep_s: i64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            upstreams: vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()],
            ttl_min: 7200, // r154: 覆盖 2h 刷新间隔
            ttl_max: 86400,
            budget_s: 240,  // fix54r37
            concurrency: 96, // fix54r37
            allow_max: 6000, // fix55-taskB
            interval_h: 2,  // fix55-taskB
            retry_rounds: 2,   // r171
            retry_sleep_s: 10, // r171
        }
    }
}

pub fn load_config(data_dir: &Path) -> Config {
    let mut cfg = Config::default();
    let raw = match std::fs::read(data_dir.join("config")) {
        Ok(r) => r,
        Err(_) => return cfg, // config missing: defaults, env ignored (Go parity)
    };
    let kv = parse_config_text(&String::from_utf8_lossy(&raw));

    if let Some(up1) = kv.get("IPBLOCK_UPSTREAM") {
        if !up1.trim().is_empty() {
            cfg.upstreams[0] = up1.trim().to_string();
        }
    }
    // IPBLOCK_UPSTREAM2 explicitly empty = no second upstream.
    // IPBLOCK_UPSTREAM empty falls back to the default.
    if let Some(up2) = kv.get("IPBLOCK_UPSTREAM2") {
        if up2.trim().is_empty() {
            cfg.upstreams.truncate(1);
        } else if cfg.upstreams.len() >= 2 {
            cfg.upstreams[1] = up2.trim().to_string();
        } else {
            cfg.upstreams.push(up2.trim().to_string());
        }
    }

    if let Some(v) = config_int(&kv, "IPBLOCK_TTL_MIN") {
        cfg.ttl_min = v;
    }
    if let Some(v) = config_int(&kv, "IPBLOCK_TTL_MAX") {
        cfg.ttl_max = v;
    }
    // r154: ttl_min 下限 7200（=刷新间隔）。旧下限 300/默认 900，
    // 正条目 15 分钟过期，2 小时一轮 refresh 时缓存命中≈0，
    // 每轮从零扫 15 万域名必然耗尽预算。拉长后覆盖多轮累积；
    // stale 条目本就保留 24h 进清单，拦截口径不变。
    if cfg.ttl_min < 7200 {
        cfg.ttl_min = 7200;
    }
    if cfg.ttl_max < 86400 {
        cfg.ttl_max = 86400;
    }
    if cfg.ttl_max < cfg.ttl_min {
        cfg.ttl_max = cfg.ttl_min;
    }

    if let Some(v) = config_int(&kv, "IPBLOCK_BUDGET_S") {
        if v > 0 {
            cfg.budget_s = v;
        }
    }
    if let Some(v) = config_int(&kv, "IPBLOCK_CONCURRENCY") {
        if v > 0 {
            cfg.concurrency = v;
        }
    }
    if cfg.concurrency > 256 {
        cfg.concurrency = 256; // r50
    }
    if let Some(v) = config_int(&kv, "IPBLOCK_ALLOW_MAX") {
        if v >= 0 {
            cfg.allow_max = v;
        }
    }
    if let Some(v) = config_int(&kv, "IPBLOCK_INTERVAL_H") {
        if v >= 0 {
            cfg.interval_h = v;
        }
    }
    if let Some(v) = config_int(&kv, "IPBLOCK_RETRY_ROUNDS") {
        cfg.retry_rounds = v.clamp(0, 4);
    }
    if let Some(v) = config_int(&kv, "IPBLOCK_RETRY_SLEEP_S") {
        cfg.retry_sleep_s = v.clamp(0, 120);
    }

    // fix54r16: env overrides (script egress check / budget / concurrency).
    if let Ok(v) = std::env::var("IPBLOCK_UPSTREAM") {
        let v = v.trim();
        if !v.is_empty() {
            cfg.upstreams[0] = v.to_string();
        }
    }
    if let Ok(v) = std::env::var("IPBLOCK_UPSTREAM2") {
        if v.trim().is_empty() {
            cfg.upstreams.truncate(1);
        } else if cfg.upstreams.len() >= 2 {
            cfg.upstreams[1] = v.trim().to_string();
        } else {
            cfg.upstreams.push(v.trim().to_string());
        }
    }
    if let Ok(v) = std::env::var("IPBLOCK_BUDGET_S") {
        if let Ok(n) = atoi(v.trim()) {
            if n > 0 {
                cfg.budget_s = n;
            }
        }
    }
    if cfg.budget_s > 3600 {
        cfg.budget_s = 3600;
    }
    if let Ok(v) = std::env::var("IPBLOCK_CONCURRENCY") {
        if let Ok(n) = atoi(v.trim()) {
            if n > 0 {
                cfg.concurrency = n;
                if cfg.concurrency > 256 {
                    cfg.concurrency = 256;
                }
            }
        }
    }
    cfg
}

/// Go strconv.Atoi: optional sign, digits only, no spaces/underscores.
pub fn atoi(s: &str) -> Result<i64, ()> {
    if s.is_empty() {
        return Err(());
    }
    let bytes = s.as_bytes();
    let start = if bytes[0] == b'+' || bytes[0] == b'-' { 1 } else { 0 };
    if start == s.len() || !bytes[start..].iter().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    s.parse::<i64>().map_err(|_| ())
}

/// KEY=VALUE lines: tolerates leading spaces, spaces around '=',
/// blank lines, '#' full-line comments, trailing " #..." comments,
/// and surrounding quotes. Duplicate keys: last wins.
pub fn parse_config_text(text: &str) -> HashMap<String, String> {
    let mut kv = HashMap::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let eq = match line.find('=') {
            Some(i) => i,
            None => continue,
        };
        let key = line[..eq].trim();
        let mut val = line[eq + 1..].trim();
        if let Some(i) = val.find(" #") {
            val = val[..i].trim();
        }
        let vb = val.as_bytes();
        if vb.len() >= 2
            && ((vb[0] == b'"' && vb[vb.len() - 1] == b'"')
                || (vb[0] == b'\'' && vb[vb.len() - 1] == b'\''))
        {
            val = &val[1..val.len() - 1];
        }
        if !key.is_empty() {
            kv.insert(key.to_string(), val.to_string());
        }
    }
    kv
}

fn config_int(kv: &HashMap<String, String>, key: &str) -> Option<i64> {
    atoi(kv.get(key)?.trim()).ok()
}

impl Config {
    pub fn clamp_ttl(&self, ttl: u32) -> i64 {
        let v = ttl as i64;
        v.max(self.ttl_min).min(self.ttl_max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nora-ipblock-cfg-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn defaults_and_clamps() {
        let d = temp_dir("clamp");
        std::fs::write(
            d.join("config"),
            "IPBLOCK_UPSTREAM=127.0.0.1:5353\nIPBLOCK_UPSTREAM2=\nIPBLOCK_TTL_MIN=10\nIPBLOCK_TTL_MAX=20\n",
        )
        .unwrap();
        let cfg = load_config(&d);
        assert_eq!(cfg.upstreams, vec!["127.0.0.1:5353".to_string()]);
        assert_eq!(cfg.ttl_min, 7200);
        assert_eq!(cfg.ttl_max, 86400);

        std::fs::write(
            d.join("config"),
            "IPBLOCK_TTL_MIN=7200\nIPBLOCK_TTL_MAX=90000\n",
        )
        .unwrap();
        let cfg = load_config(&d);
        assert_eq!((cfg.ttl_min, cfg.ttl_max), (7200, 90000));
        assert_eq!(cfg.clamp_ttl(60), 7200);
        assert_eq!(cfg.clamp_ttl(999999), 90000);
        assert_eq!(cfg.clamp_ttl(10000), 10000);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_config_ignores_env() {
        // Go parity quirk: unreadable config => defaults, no env.
        std::env::set_var("IPBLOCK_BUDGET_S", "7");
        let d = temp_dir("missing");
        let cfg = load_config(&d);
        std::env::remove_var("IPBLOCK_BUDGET_S");
        assert_eq!(cfg.budget_s, 240);
        assert_eq!(cfg.ttl_min, 7200);
        assert_eq!(cfg.allow_max, 6000);
        assert_eq!(cfg.interval_h, 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn retry_config_defaults_and_clamps() {
        let d = temp_dir("retry");
        std::fs::write(d.join("config"), "IPBLOCK_BUDGET_S=60\n").unwrap();
        let cfg = load_config(&d);
        assert_eq!((cfg.retry_rounds, cfg.retry_sleep_s), (2, 10));
        std::fs::write(
            d.join("config"),
            "IPBLOCK_RETRY_ROUNDS=99\nIPBLOCK_RETRY_SLEEP_S=0\n",
        )
        .unwrap();
        let cfg = load_config(&d);
        assert_eq!((cfg.retry_rounds, cfg.retry_sleep_s), (4, 0));
        std::fs::write(
            d.join("config"),
            "IPBLOCK_RETRY_ROUNDS=0\nIPBLOCK_RETRY_SLEEP_S=9999\n",
        )
        .unwrap();
        let cfg = load_config(&d);
        assert_eq!((cfg.retry_rounds, cfg.retry_sleep_s), (0, 120));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn parse_text_quirks() {
        let kv = parse_config_text(
            "# comment\n  A = 1 # trailing\nB=\"two\"\nC='three'\nnoequals\nA=last\n",
        );
        assert_eq!(kv["A"], "last");
        assert_eq!(kv["B"], "two");
        assert_eq!(kv["C"], "three");
        assert!(!kv.contains_key("noequals"));
    }
}
