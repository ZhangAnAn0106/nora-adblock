//! r122 第一批热路径 Rust 化：面板每次点击/轮询走的命令不再解析
//! 9291 行 adblock.sh。覆盖：set（配置写）、allow/temp-allow（放行）、
//! list-begin/chunk/commit（我的名单保存）、update-rules-bg/state、
//! probe-sources-bg/poll（名单更新触发与状态）、iprev-refresh（IP 刷新
//! 触发）。下载编排（update-rules 本体）与 IP 建表 worker 仍是 shell，
//! 由这里 detached 拉起，第二批再换。输出与 shell 版逐字兼容。
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var(k).ok().filter(|s| !s.is_empty()).map(PathBuf::from)
}
fn moddir() -> PathBuf {
    if let Some(p) = env_path("NORA_MODDIR") {
        return p;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if parent.file_name().map(|n| n == "bin").unwrap_or(false) {
                if let Some(gp) = parent.parent() {
                    return gp.to_path_buf();
                }
            }
            return parent.to_path_buf();
        }
    }
    PathBuf::from("/data/adb/modules/nora_adblock")
}
fn data_dir(m: &Path) -> PathBuf {
    env_path("NORA_DATA_DIR")
        .or_else(|| env_path("NORA_ADBLOCK_DIR"))
        .unwrap_or_else(|| m.join("data"))
}
fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}
fn read_lossy(p: &Path) -> String {
    std::fs::read(p).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}
fn cfg_map(data: &Path) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for line in read_lossy(&data.join("config")).lines() {
        if let Some(eq) = line.find('=') {
            let k = line[..eq].trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
            if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                m.insert(k.to_string(), line[eq + 1..].trim_matches(|c| c == ' ' || c == '\t' || c == '\r').to_string());
            }
        }
    }
    m
}
fn cfg_get(data: &Path, k: &str, d: &str) -> String {
    match cfg_map(data).get(k) {
        Some(v) if !v.is_empty() => v.clone(),
        _ => d.to_string(),
    }
}
/// 原子写 config：保留其余行原样，目标键只留一行（原位或追加）。
fn cfg_write(data: &Path, updates: &[(&str, &str)]) -> bool {
    let path = data.join("config");
    let body = read_lossy(&path);
    let mut seen: Vec<&str> = Vec::new();
    let mut out = String::new();
    for line in body.lines() {
        let k = line.split('=').next().unwrap_or("").trim();
        if let Some((uk, v)) = updates.iter().find(|(uk, _)| *uk == k) {
            if !seen.contains(uk) {
                seen.push(uk);
                out.push_str(&format!("{}={}\n", uk, v));
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    for (k, v) in updates {
        if !seen.contains(k) {
            out.push_str(&format!("{}={}\n", k, v));
        }
    }
    crate::util::write_file_atomic(&path, out.as_bytes()).is_ok()
}
fn reload_trigger(data: &Path) {
    let _ = std::fs::write(data.join("run/reload.trigger"), format!("{}\n", now()));
}
fn spawn_detached(m: &Path, argv: &[&str], envs: &[(&str, &str)]) {
    let exe = crate::util::self_exe_string(&(m.join("nora-adblockd")));
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--detach").arg("--");
    for a in argv {
        cmd.arg(a);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let _ = cmd.spawn();
}
fn adblock(m: &Path) -> String {
    m.join("nora-adblockd").to_string_lossy().into_owned()
}
/// 同步跑 shell 子命令并透传 stdout，返回退出码（低频路径：总开关、
/// DOT/DOH 预检，语义必须与 shell 版一致）。
fn run_shell(m: &Path, args: &[&str]) -> (i32, String) {
    let out = std::process::Command::new(adblock(m))
        .args(args)
        .stdin(std::process::Stdio::null())
        .output();
    match out {
        Ok(o) => (
            o.status.code().unwrap_or(1),
            String::from_utf8_lossy(&o.stdout).into_owned()
                + &String::from_utf8_lossy(&o.stderr),
        ),
        Err(e) => (1, format!("error: {e}")),
    }
}
fn pid_alive(pid: i64) -> bool {
    pid > 0 && Path::new(&format!("/proc/{pid}")).exists()
}
fn token() -> String {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{}-{}", std::process::id(), n)
}

/// 短临界区目录锁（与 shell nora_file_lock 同格式 holder="pid ts token"，
/// stale 只认 holder 已死，最多等约 5 秒）。
struct FileLock {
    dir: PathBuf,
    tok: String,
}
impl FileLock {
    fn acquire(data: &Path, name: &str) -> Option<FileLock> {
        let dir = data.join(format!("run/.{name}.lock"));
        let tok = token();
        for i in 0..50 {
            if std::fs::create_dir(&dir).is_ok() {
                let _ = std::fs::write(
                    dir.join("holder"),
                    format!("{} {} {}\n", std::process::id(), now(), tok),
                );
                return Some(FileLock { dir, tok });
            }
            let holder = read_lossy(&dir.join("holder"));
            let pid: i64 = holder.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            if pid > 0 && !pid_alive(pid) {
                // holder 已死：复核未变才回收，不删别人的锁
                if read_lossy(&dir.join("holder")) == holder {
                    let stale = data.join(format!("run/.{name}.lock.stale.{}", std::process::id()));
                    if std::fs::rename(&dir, &stale).is_ok() {
                        let _ = std::fs::remove_dir_all(&stale);
                    }
                }
            } else if pid == 0 && i >= 5 {
                if read_lossy(&dir.join("holder")) == holder {
                    let stale = data.join(format!("run/.{name}.lock.stale.{}", std::process::id()));
                    if std::fs::rename(&dir, &stale).is_ok() {
                        let _ = std::fs::remove_dir_all(&stale);
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        None
    }
}
impl Drop for FileLock {
    fn drop(&mut self) {
        let holder = read_lossy(&self.dir.join("holder"));
        if holder.trim_end().ends_with(&self.tok) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// 后台单飞锁（shell nora_bg_lock_try 同口径）：owner="pid ts token"，
/// stale 上限秒 / owner 死>10s / 无 owner 且目录龄>15s 回收。
fn bg_lock_try(dir: &Path, max_age: i64) -> Option<String> {
    let tok = token();
    let try_make = |tok: &str| -> bool {
        if std::fs::create_dir(dir).is_ok() {
            let _ = std::fs::write(dir.join("owner"), format!("{} {} {}\n", std::process::id(), now(), tok));
            true
        } else {
            false
        }
    };
    if try_make(&tok) {
        return Some(tok);
    }
    let owner = read_lossy(&dir.join("owner"));
    let mut f = owner.split_whitespace();
    let pid: i64 = f.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let at: i64 = f.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let age = now() - at;
    let dead = if pid <= 0 || at <= 0 || age < 0 {
        let mt = std::fs::metadata(dir)
            .and_then(|md| md.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        mt > 0 && now() - mt > 15
    } else if age > max_age {
        true
    } else {
        age > 10 && !pid_alive(pid)
    };
    if !dead {
        return None;
    }
    let _ = std::fs::remove_dir_all(dir);
    if try_make(&tok) {
        Some(tok)
    } else {
        None
    }
}

// ---------- set ----------
fn valid_set(key: &str, val: &str) -> bool {
    let num = |lo: i64, hi: i64| -> bool {
        !val.is_empty()
            && val.chars().all(|c| c.is_ascii_digit())
            && val.parse::<i64>().map(|v| v >= lo && v <= hi).unwrap_or(false)
    };
    match key {
        "ENABLED" | "DNS_FILTER" | "DNS_CAPTURE_ROOT" | "SNI_FILTER" | "QUIC_FILTER"
        | "LOGGING" | "CLOUD_RULES" | "CLOUD_AUTO" | "LIQUID_GLASS" | "BLUR"
        | "DOT_FILTER" | "DOH_FILTER" | "DOH_WATCH" | "SNI_REASM" | "BLOCK_OBSERVE"
        | "BLOCK_OBSERVE_UID" | "CONN_LOG" | "NIGHT_IP_OFF" | "PRIVATE_DNS_AUTO"
        | "WIFI_CAPTIVE_FIX" | "LEARN_AI" => matches!(val, "0" | "1"),
        "BLOCK_OBSERVE_KEEP" => num(1, 90),
        "IPBLK_MODE" | "QUIC_MODE" => matches!(val, "0" | "1" | "2"),
        "IPBLK_MAX" => val == "0" || num(32, 65535),
        "TEMP_ALLOW_MIN" => num(0, 1440),
        "CONN_LOG_KEEP" => num(60, 86400),
        "CONN_LOG_MAX" => num(10, 2000),
        "QUIC_EXEMPT_PACKAGES" => {
            !val.contains(",,")
                && val.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ','))
        }
        "THEME_MODE" => matches!(val, "auto" | "light" | "dark" | "oled" | "warm"),
        "PANEL_BG" => matches!(val, "aurora" | "sunset" | "ocean" | "forest" | "graphite" | "none" | "custom"),
        "PANEL_BG_OPACITY" | "PANEL_BG_BLUR" => num(0, 100),
        "CLOUD_SOURCE" => {
            val == "auto"
                || (!val.is_empty()
                    && val.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        }
        "CLOUD_INTERVAL_HOURS" => num(1, 720),
        "NIGHT_START" | "NIGHT_END" => {
            let mut it = val.split(':');
            let h = it.next().unwrap_or("");
            let mi = it.next().unwrap_or("");
            it.next().is_none()
                && h.len() == 2
                && mi.len() == 2
                && h.parse::<i64>().map(|v| (0..24).contains(&v)).unwrap_or(false)
                && mi.parse::<i64>().map(|v| (0..60).contains(&v)).unwrap_or(false)
        }
        _ => false,
    }
}

pub fn set_cmd(args: &[String]) -> i32 {
    let (key, val) = match (args.get(0), args.get(1)) {
        (Some(k), Some(v)) => (k.as_str(), v.as_str()),
        _ => {
            println!("error: bad key");
            return 1;
        }
    };
    if !valid_set(key, val) {
        // 与 shell 同口径区分 bad key / bad value
        let known = valid_set(key, match key {
            "THEME_MODE" => "auto",
            "PANEL_BG" => "none",
            "CLOUD_SOURCE" => "auto",
            "NIGHT_START" | "NIGHT_END" => "00:00",
            "QUIC_EXEMPT_PACKAGES" => "",
            _ => "1",
        });
        println!("error: {}", if known { "bad value" } else { "bad key" });
        return 1;
    }
    let m = moddir();
    let data = data_dir(&m);
    // 总开关：r147 起 adblock.sh 只是 exec 本二进制的薄壳，再回调
    // `adblock.sh set ENABLED` 会无限递归自 spawn（r156 真机实锤：
    // 面板 8 秒超时 errno=124、进程爆炸易掉 root）。本进程同步写
    // config 后 detached 拉起 apply-enabled 收敛（r163：启停共用
    // 电源锁串行、按 config 最新值收敛，防关→开竞态里慢 stop
    // 杀掉守护又把 ENABLED 写回 0），面板点击立即返回。
    if key == "ENABLED" {
        if !cfg_write(&data, &[(key, val)]) {
            println!("error: save config failed");
            return 1;
        }
        reload_trigger(&data);
        let exe = crate::util::self_exe_string(&(m.join("nora-adblockd")));
        spawn_detached(&m, &[&exe, "apply-enabled"], &[]);
        println!("ok");
        return 0;
    }
    // 档位三键走 config-set 同一路径（四键原子+夜间手动+后台收敛）。
    if matches!(key, "IPBLK_MODE" | "QUIC_MODE" | "QUIC_FILTER") {
        return crate::panel::config_set_cmd(&[key.to_string(), val.to_string()]);
    }
    // DOT/DOH 开启前强制预检（防断网），失败不写 config。
    if val == "1" && matches!(key, "DOT_FILTER" | "DOH_FILTER") {
        let pre = if key == "DOT_FILTER" { "dot-precheck" } else { "doh-check" };
        let (rc, out) = run_shell(&m, &[pre]);
        if rc != 0 {
            println!("error: {pre} failed, {key} not saved: {}", out.trim());
            return 1;
        }
    }
    if !cfg_write(&data, &[(key, val)]) {
        println!("error: save config failed");
        return 1;
    }
    // 副作用 tick 后台跑，不占面板这次点击（shell 版同步跑，语义不变、
    // 只是不再等它解析大脚本；tick 本身幂等，service 每分钟也会跑）。
    let tick: Option<&str> = match key {
        "NIGHT_IP_OFF" | "NIGHT_START" | "NIGHT_END" => Some("night-tick"),
        "PRIVATE_DNS_AUTO" => Some("private-dns-auto-tick"),
        "WIFI_CAPTIVE_FIX" => Some("wifi-captive-tick"),
        _ => None,
    };
    if let Some(t) = tick {
        spawn_detached(&m, &[&adblock(&m), t], &[]);
    }
    println!("ok");
    0
}

// ---------- allow / temp-allow ----------
fn norm_domain(raw: &str) -> Option<String> {
    let mut d = raw.to_ascii_lowercase();
    for p in ["https://", "http://"] {
        if let Some(r) = d.strip_prefix(p) {
            d = r.to_string();
        }
    }
    if let Some(i) = d.find('/') {
        d.truncate(i);
    }
    if let Some(i) = d.find(':') {
        d.truncate(i);
    }
    if d.ends_with('.') {
        d.pop();
    }
    if d.is_empty()
        || !d.contains('.')
        || d.starts_with('.')
        || d.ends_with('.')
        || d.contains("..")
        || !d.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
    {
        return None;
    }
    Some(d)
}

pub fn allow_cmd(args: &[String]) -> i32 {
    let Some(d) = args.get(0).and_then(|s| norm_domain(s)) else {
        println!("error: bad domain");
        return 1;
    };
    let m = moddir();
    let data = data_dir(&m);
    let Some(_lock) = FileLock::acquire(&data, "userwhite") else {
        println!("error: list busy");
        return 1;
    };
    let path = data.join("lists/user_whitelist.txt");
    let body = read_lossy(&path);
    if body.lines().any(|l| l == d) {
        reload_trigger(&data);
        println!("ok: already reload=trigger eta_s=2");
        return 0;
    }
    let mut out = body.clone();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&d);
    out.push('\n');
    if crate::util::write_file_atomic(&path, out.as_bytes()).is_err()
        || !read_lossy(&path).lines().any(|l| l == d)
    {
        println!("error: allow write failed (check {} permission/space)", path.display());
        return 1;
    }
    let _ = std::fs::remove_file(data.join("run/counts.env"));
    reload_trigger(&data);
    println!("ok reload=trigger eta_s=2");
    0
}

pub fn temp_allow_cmd(args: &[String]) -> i32 {
    let Some(d) = args.get(0).and_then(|s| norm_domain(s)) else {
        println!("error: bad domain");
        return 1;
    };
    let m = moddir();
    let data = data_dir(&m);
    let min: i64 = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| cfg_get(&data, "TEMP_ALLOW_MIN", "10").parse().unwrap_or(10));
    if min <= 0 {
        println!("error: temp allow disabled (TEMP_ALLOW_MIN=0)");
        return 1;
    }
    let now = now();
    let exp = now + min * 60;
    let Some(_lock) = FileLock::acquire(&data, "tempallow") else {
        println!("error: list busy");
        return 1;
    };
    let path = data.join("temp_allow.tsv");
    let mut out = String::new();
    for line in read_lossy(&path).lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() == 2 && f[1].parse::<i64>().map(|e| e > now).unwrap_or(false) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("{d}\t{exp}\n"));
    if crate::util::write_file_atomic(&path, out.as_bytes()).is_err() {
        println!("error: temp-allow write failed");
        return 1;
    }
    reload_trigger(&data);
    println!("ok expire={exp} reload=trigger eta_s=2");
    0
}

// ---------- list-begin/chunk/commit ----------
fn valid_domain_line(d: &str) -> bool {
    // 与 shell validate_list 的 awk 正则同口径
    let labels: Vec<&str> = d.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}
/// 归一化名单（validate_list 同语义）：剥 @@||/||/| 前缀、^/$ 后缀、
/// hosts 形态取第二列、小写、去尾点；block 名单含 @@ 例外行整表拒绝。
fn validate_list(kind: &str, text: &str) -> Option<String> {
    let mut out = String::new();
    for raw in text.lines() {
        let mut line = raw.trim_matches(|c| c == ' ' || c == '\t' || c == '\r').to_string();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let mut exc = false;
        if let Some(r) = line.strip_prefix("@@||") {
            exc = true;
            line = r.to_string();
        } else if let Some(r) = line.strip_prefix("||") {
            line = r.to_string();
        } else if let Some(r) = line.strip_prefix('|') {
            line = r.to_string();
        }
        if let Some(i) = line.find('^') {
            line.truncate(i);
        }
        if let Some(i) = line.find('$') {
            line.truncate(i);
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let d = if fields.len() >= 2 && matches!(fields[0], "0.0.0.0" | "127.0.0.1" | "::") {
            fields[1]
        } else if fields.len() == 1 {
            fields[0]
        } else {
            return None;
        };
        let mut d = d.to_ascii_lowercase();
        if d.ends_with('.') {
            d.pop();
        }
        if !valid_domain_line(&d) {
            return None;
        }
        if exc && kind == "block" {
            return None;
        }
        out.push_str(&d);
        out.push('\n');
    }
    Some(out)
}
fn doh_deny_hit(text: &str) -> Option<String> {
    const DENY: [&str; 10] = [
        "alipay", "tenpay", "unionpay", "wechat", "weixin", "xiaomi", "oppo", "oneplus", "mi",
        "heytap",
    ];
    for line in text.lines() {
        let l = line.trim().to_ascii_lowercase();
        for d in DENY {
            if l == format!("{d}.com") || l.ends_with(&format!(".{d}.com")) {
                return Some(l);
            }
        }
    }
    None
}
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !matches!(b, b'\n' | b'\r' | b' ' | b'\t')).collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for ch in bytes.chunks(4) {
        let pad = ch.iter().filter(|&&c| c == b'=').count();
        if pad > 2 {
            return None;
        }
        let mut acc: u32 = 0;
        for (i, &c) in ch.iter().enumerate() {
            let v = if c == b'=' {
                if i < 2 {
                    return None;
                }
                0
            } else {
                val(c)?
            };
            acc = (acc << 6) | v;
        }
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

pub fn list_cmd(cmd: &str, args: &[String]) -> i32 {
    let kind = args.get(0).map(|s| s.as_str()).unwrap_or("");
    if !matches!(kind, "white" | "block" | "doh") {
        println!("error: bad kind");
        return 1;
    }
    let m = moddir();
    let data = data_dir(&m);
    let up = data.join("run/.upl");
    if std::fs::create_dir_all(&up).is_err() {
        println!("error: no tmpdir");
        return 1;
    }
    let lock = up.join(format!("{kind}.lock"));
    let b64f = up.join(format!("{kind}.b64"));
    match cmd {
        "list-begin" => {
            // 目录锁 + token + 心跳，stale 600s 接管（shell 同口径）
            let acquire = |lock: &Path| -> bool {
                if std::fs::create_dir(lock).is_ok() {
                    let _ = std::fs::write(lock.join("ts"), format!("{}\n", now()));
                    let _ = std::fs::write(lock.join("token"), format!("{}\n", token()));
                    true
                } else {
                    false
                }
            };
            if !acquire(&lock) {
                let ts: i64 = read_lossy(&lock.join("ts")).trim().parse().unwrap_or(0);
                let tok = read_lossy(&lock.join("token"));
                let stale = ts == 0 || now() - ts > 600;
                let taken = stale
                    && read_lossy(&lock.join("ts")).trim().parse::<i64>().unwrap_or(0) == ts
                    && read_lossy(&lock.join("token")) == tok
                    && {
                        let s = up.join(format!("{kind}.lock.stale.{}", std::process::id()));
                        std::fs::rename(&lock, &s).is_ok() && {
                            let _ = std::fs::remove_dir_all(&s);
                            true
                        }
                    };
                if !taken || !acquire(&lock) {
                    println!("error: list busy");
                    return 1;
                }
            }
            if std::fs::write(&b64f, b"").is_err() {
                let _ = std::fs::remove_dir_all(&lock);
                println!("error: no tmpdir");
                return 1;
            }
            println!("ok");
            0
        }
        "list-chunk" => {
            if !lock.is_dir() {
                println!("error: no upload session");
                return 1;
            }
            let _ = std::fs::write(lock.join("ts"), format!("{}\n", now()));
            let chunk = args.get(1).map(|s| s.as_str()).unwrap_or("");
            if chunk.is_empty()
                || !chunk.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                println!("error: bad chunk");
                return 1;
            }
            let sz = std::fs::metadata(&b64f).map(|md| md.len()).unwrap_or(0);
            if sz >= 360000 {
                println!("error: list too big");
                return 1;
            }
            use std::io::Write;
            let ok = std::fs::OpenOptions::new()
                .append(true)
                .open(&b64f)
                .and_then(|mut f| f.write_all(chunk.as_bytes()))
                .is_ok();
            if !ok {
                println!("error: write failed");
                return 1;
            }
            println!("ok");
            0
        }
        _ => {
            // list-commit
            if !lock.is_dir() {
                println!("error: no upload session");
                return 1;
            }
            let tok = read_lossy(&lock.join("token"));
            let release = |lock: &Path, tok: &str| {
                if !tok.trim().is_empty() && read_lossy(&lock.join("token")) == tok {
                    let _ = std::fs::remove_dir_all(lock);
                }
            };
            let raw = read_lossy(&b64f);
            let decoded = b64_decode(raw.trim());
            let rc = (|| -> i32 {
                let Some(bytes) = decoded else {
                    println!("error: decode failed");
                    return 1;
                };
                if bytes.len() >= 262144 {
                    println!("error: decode failed");
                    return 1;
                }
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let vkind = if kind == "doh" { "block" } else { kind };
                let Some(norm) = validate_list(vkind, &text) else {
                    println!("error: bad list (block/doh 名单不能含 @@ 例外行)");
                    return 1;
                };
                if kind == "doh" && norm.is_empty() {
                    println!("error: empty doh list");
                    return 1;
                }
                if kind == "doh" {
                    if let Some(hit) = doh_deny_hit(&norm) {
                        println!("error: 端点表里出现支付/OTA 域（{hit}），会断支付与系统更新");
                        return 1;
                    }
                }
                let target = data.join(match kind {
                    "white" => "user_whitelist.txt",
                    "block" => "user_blocklist.txt",
                    _ => "doh_hosts.txt",
                });
                if crate::util::write_file_atomic(&target, norm.as_bytes()).is_err() {
                    println!("error: save failed");
                    return 1;
                }
                let _ = std::fs::remove_file(data.join("run/counts.env"));
                reload_trigger(&data);
                println!("ok reload=trigger eta_s=2");
                0
            })();
            release(&lock, &tok);
            rc
        }
    }
}

// ---------- 名单更新触发/状态、测速触发/轮询 ----------
pub fn update_rules_bg_cmd(args: &[String]) -> i32 {
    // 参数白名单校验与 shell 同口径，参数永远是数据不是代码。
    let mut expect_src = false;
    for a in args {
        if expect_src {
            if a.is_empty() || !a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
                println!("error: bad --source value");
                return 1;
            }
            expect_src = false;
            continue;
        }
        match a.as_str() {
            "--force" => {}
            "--source" => expect_src = true,
            _ => {
                if let Some(v) = a.strip_prefix("--source=") {
                    if v.is_empty()
                        || !v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    {
                        println!("error: bad --source value");
                        return 1;
                    }
                } else {
                    println!("error: bad argument: {a}");
                    return 1;
                }
            }
        }
    }
    if expect_src {
        println!("error: --source needs a value");
        return 1;
    }
    let m = moddir();
    let data = data_dir(&m);
    // 云端锁 holder 活着 = 已有更新在跑，不删 done/log、不起新轮。
    let holder = read_lossy(&data.join("run/.cloud_update.lock/holder"));
    let pid: i64 = holder.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
    if pid_alive(pid) {
        println!("ok update_started=0 busy=1");
        return 0;
    }
    let lock = data.join("run/.update_bg.lock");
    let Some(tok) = bg_lock_try(&lock, 900) else {
        println!("ok update_started=0 busy=1");
        return 0;
    };
    let _ = std::fs::remove_file(data.join("run/update-rules.done"));
    let _ = std::fs::remove_file(data.join("log/update-rules.log"));
    // 后台编排仍走 shell update-rules（第二批换），wrapper 负责
    // owner 回写、done 落盘、验 token 删锁，与 shell 版逐字同义。
    let script = "_m=$1; _log=$2; _done=$3; _lock=$4; _tok=$5; shift 5; printf \"%s %s %s\\n\" \"$$\" \"$(date +%s)\" \"$_tok\" > \"$_lock/owner\" 2>/dev/null; \"$_m\" update-rules \"$@\" > \"$_log\" 2>&1; date +%s > \"$_done\"; _o=$(cat \"$_lock/owner\" 2>/dev/null); case \"$_o\" in *\" $_tok\") rm -rf \"$_lock\" 2>/dev/null ;; esac";
    let mut argv: Vec<String> = vec![
        "sh".into(),
        "-c".into(),
        script.into(),
        "sh".into(),
        m.join("nora-adblockd").to_string_lossy().into_owned(),
        data.join("log/update-rules.log").to_string_lossy().into_owned(),
        data.join("run/update-rules.done").to_string_lossy().into_owned(),
        lock.to_string_lossy().into_owned(),
        tok,
    ];
    argv.extend(args.iter().cloned());
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    spawn_detached(&m, &refs, &[]);
    println!("ok update_started=1");
    0
}

pub fn update_rules_state_cmd() -> i32 {
    let m = moddir();
    let data = data_dir(&m);
    println!("done={}", if data.join("run/update-rules.done").exists() { 1 } else { 0 });
    let log = read_lossy(&data.join("log/update-rules.log"));
    let lines: Vec<&str> = log.lines().collect();
    for l in lines.iter().skip(lines.len().saturating_sub(6)) {
        println!("{l}");
    }
    0
}

pub fn probe_sources_bg_cmd(args: &[String]) -> i32 {
    let force = match args.get(0).map(|s| s.as_str()) {
        None => false,
        Some("force") => true,
        _ => {
            println!("error: bad argument");
            return 1;
        }
    };
    if args.len() > 1 {
        println!("error: probe-sources-bg takes at most one argument");
        return 1;
    }
    let m = moddir();
    let data = data_dir(&m);
    if !force {
        let cache = read_lossy(&data.join("run/src_probe_cache.txt"));
        if !cache.is_empty() {
            let mut lines = cache.lines();
            let hdr = lines.next().unwrap_or("");
            let epoch: i64 = hdr.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            let alive = cache
                .lines()
                .filter(|l| l.split('\t').nth(3).and_then(|s| s.parse::<i64>().ok()).map(|v| v >= 0).unwrap_or(false))
                .count();
            let age = now() - epoch;
            if alive > 0 && epoch > 0 && (0..600).contains(&age) {
                let body: String = lines.collect::<Vec<_>>().join("\n");
                let body = if body.is_empty() { body } else { body + "\n" };
                let cut = &body.as_bytes()[..body.len().min(65536)];
                let _ = crate::util::write_file_atomic(&data.join("run/src_probe.txt"), cut);
                let _ = std::fs::write(data.join("run/src_probe.done"), format!("{}\n", now()));
                println!("ok probe_cached=1 age_s={age}");
                return 0;
            }
        }
    }
    let lock = data.join("run/.src_probe.lock");
    let Some(tok) = bg_lock_try(&lock, 120) else {
        println!("ok probe_started=0 busy=1");
        return 0;
    };
    let _ = std::fs::remove_file(data.join("run/src_probe.done"));
    let _ = std::fs::remove_file(data.join("run/src_probe.txt"));
    let script = "_m=$1; _out=$2; _done=$3; _lock=$4; _tok=$5; printf \"%s %s %s\\n\" \"$$\" \"$(date +%s)\" \"$_tok\" > \"$_lock/owner\" 2>/dev/null; \"$_m\" probe-sources > \"$_out\" 2>&1; date +%s > \"$_done\"; _o=$(cat \"$_lock/owner\" 2>/dev/null); case \"$_o\" in *\" $_tok\") rm -rf \"$_lock\" 2>/dev/null ;; esac";
    spawn_detached(
        &m,
        &[
            "sh",
            "-c",
            script,
            "sh",
            &m.join("nora-adblockd").to_string_lossy(),
            &data.join("run/src_probe.txt").to_string_lossy(),
            &data.join("run/src_probe.done").to_string_lossy(),
            &lock.to_string_lossy(),
            &tok,
        ],
        &[],
    );
    println!("ok probe_started=1");
    0
}

pub fn probe_sources_poll_cmd() -> i32 {
    let m = moddir();
    let data = data_dir(&m);
    println!("done={}", if data.join("run/src_probe.done").exists() { 1 } else { 0 });
    print!("{}", read_lossy(&data.join("run/src_probe.txt")));
    0
}

// IP 刷新触发已迁 ipblk.rs（iprev-refresh -> ipblk::dispatch）

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn set_validation() {
        assert!(valid_set("DNS_FILTER", "1"));
        assert!(!valid_set("DNS_FILTER", "2"));
        assert!(valid_set("THEME_MODE", "warm"));
        assert!(!valid_set("THEME_MODE", "pink"));
        assert!(valid_set("NIGHT_START", "23:00"));
        assert!(!valid_set("NIGHT_START", "24:00"));
        assert!(valid_set("CLOUD_SOURCE", "relay"));
        assert!(!valid_set("CLOUD_SOURCE", "a;b"));
        assert!(!valid_set("NOPE", "1"));
    }
    #[test]
    fn domain_norm() {
        assert_eq!(norm_domain("HTTPS://Ads.Example.COM:443/x").as_deref(), Some("ads.example.com"));
        assert_eq!(norm_domain("nodot"), None);
        assert_eq!(norm_domain("-bad.example.com").as_deref(), Some("-bad.example.com"));
    }
    #[test]
    fn list_validate() {
        assert_eq!(
            validate_list("block", "||Ads.Example.com^\n# c\n0.0.0.0 tracker.example.net\n").as_deref(),
            Some("ads.example.com\ntracker.example.net\n")
        );
        assert_eq!(validate_list("block", "@@||ok.example.com^\n"), None);
        assert_eq!(
            validate_list("white", "@@||ok.example.com^\n").as_deref(),
            Some("ok.example.com\n")
        );
        assert_eq!(validate_list("block", "not a domain line\n"), None);
    }
    #[test]
    fn b64_roundtrip() {
        assert_eq!(b64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(b64_decode("aGVsbG8"), None);
        assert_eq!(b64_decode("!!!="), None);
    }
    #[test]
    fn doh_deny() {
        assert!(doh_deny_hit("dns.alipay.com\n").is_some());
        assert!(doh_deny_hit("dns.example.com\n").is_none());
    }
}
