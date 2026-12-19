//! adblock.sh 剩余非 ipblk 命令 Rust 化（审计基准：fix55 adblock.sh
//! 9345 行，主 dispatch 在 4315 行 case "$1"）。
//!
//! 覆盖（本模块新实现）：dot-precheck / doh-check / doh-watch /
//! get-doh / status / status-fast / counts-rebuild / counts / top /
//! recent / log / conn-log / get-userwhite / get-userblock /
//! save-userwhite / save-userblock / get-sources / save-sources /
//! sources-status / rules-verify / update-check / daemon-state /
//! root-mode / dot-source / restart-verify / boot / top-apps /
//! app-list / app-rule / night-tick / wifi-captive-tick /
//! private-dns-auto-tick / get-observe / panel-probe / panel-doctor /
//! panel-log-tail / panel-log / panel-timing / domain-check /
//! ecom-guard / lists-ensure / status-slow-refresh。
//!
//! 不在本模块（ipblk.rs 本体）：iprev-* / ipblk-* /
//! mode-converge / quic-residue-clean / netcheck。app-rule 的 uid
//! 专用链同步直调 ipblk app_sync 即时对齐（失败如实报）。
//!
//! 复用已有 Rust 实现而非重写：status/status-fast/daemon-state/
//! root-mode/app-list/recent(<=30) 走本二进制 panel-data 对应段
//! （panel.rs 已是 shell sec_* 的 Rust 版，含 ipblk 状态键）；
//! night-tick 走 minute-tick（watchdog.rs 已实现夜间逻辑全套）；
//! status-slow-refresh 走 panel-slow-refresh；rules-verify /
//! update-check 的 https 拉取走本二进制 fetch/probe 子命令。
//! 全程不调用 shell：外部命令一律 argv 数组 exec（settings /
//! iptables / cmd / sha256sum 等系统工具，与 batch2 同口径）。
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------- 上下文（与 hot/panel/batch2 同口径：env 覆盖供沙箱） ----------
struct Ctx {
    moddir: PathBuf,
    data: PathBuf,
    listdir: PathBuf,
}
fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var(k)
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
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
impl Ctx {
    fn new() -> Ctx {
        let m = moddir();
        let data = env_path("NORA_DATA_DIR")
            .or_else(|| env_path("NORA_ADBLOCK_DIR"))
            .unwrap_or_else(|| m.join("data"));
        let listdir = env_path("NORA_LIST_DIR").unwrap_or_else(|| data.join("lists"));
        Ctx {
            moddir: m,
            data,
            listdir,
        }
    }
    fn bin(&self) -> PathBuf {
        let top = self.moddir.join("nora-adblockd");
        if top.is_file() {
            top
        } else {
            let alt = self.moddir.join("bin/nora-adblockd-arm64");
            if alt.is_file() {
                alt
            } else {
                top
            }
        }
    }
    fn sources(&self) -> PathBuf {
        self.data.join("lists/rule_sources.txt")
    }
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
/// shell nora_now：本地时间；年份 <2024（开机时钟未就绪）不写假时间。
fn nora_now() -> String {
    let t = now();
    let s = crate::tz::format_local(t);
    let year: i64 = s.get(..4).and_then(|y| y.parse().ok()).unwrap_or(0);
    if year < 2024 {
        let up = crate::sys::uptime_secs();
        if up > 0 {
            format!("clock-not-ready(+{up}s)")
        } else {
            "clock-not-ready".to_string()
        }
    } else {
        s
    }
}
fn read_lossy(p: &Path) -> String {
    std::fs::read(p)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}
fn read_bytes(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap_or_default()
}
fn file_size(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}
fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}
fn print_out(s: &str) {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(s.as_bytes());
    let _ = lock.flush();
}
fn append_file(p: &Path, s: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(p)
    {
        let _ = f.write_all(s.as_bytes());
    }
}
fn append_daemon_log(ctx: &Ctx, line: &str) {
    append_file(&ctx.data.join("log/daemon.log"), &format!("{line}\n"));
}
fn reload_trigger(ctx: &Ctx) {
    let _ = std::fs::write(ctx.data.join("run/reload.trigger"), format!("{}\n", now()));
}
fn rand_token() -> String {
    let r = crate::sys::random_u16() as u32 * 65536 + crate::sys::random_u16() as u32;
    format!("{}-{}-{:08x}", std::process::id(), now(), r)
}
/// argv 数组 exec 系统工具，返回 (stdout, 成功)。绝不拼 shell 字符串。
fn run_out(name: &str, args: &[&str]) -> (String, bool) {
    let _slot = if crate::ipt::is_ipt_bin(name) {
        match crate::ipt::ipt_slot_wait(std::time::Duration::from_secs(2)) {
            Some(g) => Some(g),
            None => return (String::new(), false),
        }
    } else { None };
    let Some(bin) = crate::util::look_path(name) else {
        return (String::new(), false);
    };
    match std::process::Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(o) => (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            o.status.success(),
        ),
        Err(_) => (String::new(), false),
    }
}
fn settings_get(key: &str) -> String {
    let (out, _) = run_out("settings", &["get", "global", key]);
    out.trim_matches(|c| c == ' ' || c == '\r' || c == '\n')
        .to_string()
}
/// 跑本二进制子命令并捕获 stdout（panel-data/fetch/probe 等已有
/// Rust 实现的复用入口）。env 显式传 ctx 三目录，沙箱覆盖不丢。
fn run_self(ctx: &Ctx, args: &[&str]) -> (String, i32) {
    let exe = crate::util::self_exe_path(&ctx.bin());
    match std::process::Command::new(&exe)
        .args(args)
        .env("NORA_MODDIR", &ctx.moddir)
        .env("NORA_DATA_DIR", &ctx.data)
        .env("NORA_ADBLOCK_DIR", &ctx.data)
        .env("NORA_LIST_DIR", &ctx.listdir)
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(o) => (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            o.status.code().unwrap_or(1),
        ),
        Err(_) => (String::new(), 1),
    }
}
/// 后台 detached 跑本二进制子命令（--detach 关继承 fd）。
fn spawn_self_detached(ctx: &Ctx, args: &[&str]) {
    let exe = crate::util::self_exe_string(&(ctx.bin()));
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--detach").arg("--").arg(&exe);
    for a in args {
        cmd.arg(a);
    }
    cmd.env("NORA_MODDIR", &ctx.moddir)
        .env("NORA_DATA_DIR", &ctx.data)
        .env("NORA_ADBLOCK_DIR", &ctx.data)
        .env("NORA_LIST_DIR", &ctx.listdir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let _ = cmd.spawn();
}
/// panel-data 单段输出剥 @@sec: 头（段内 @@item: 头也剥）。
fn panel_section(ctx: &Ctx, sec: &str) -> String {
    let (out, _) = run_self(ctx, &["panel-data", sec]);
    let mut body = String::new();
    for line in out.lines() {
        if line.starts_with("@@sec:") || line.starts_with("@@item:") {
            continue;
        }
        body.push_str(line);
        body.push('\n');
    }
    body
}

// ---------- config（cfg_get：用户表优先、末行优先、显式空不退默认） ----------
fn cfg_get(ctx: &Ctx, key: &str) -> String {
    let user = ctx.data.join("config");
    let dflt = ctx.moddir.join("data/config");
    let files: Vec<&Path> = if user == dflt {
        vec![&user]
    } else {
        vec![&user, &dflt]
    };
    for f in files {
        let text = read_lossy(f);
        let mut found: Option<String> = None;
        for raw in text.lines() {
            let line = raw.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
            let Some(eq) = line.find('=') else { continue };
            let k = line[..eq].trim_matches(|c| c == ' ' || c == '\t');
            if k == key {
                found = Some(
                    line[eq + 1..]
                        .trim_matches(|c| c == ' ' || c == '\t' || c == '\r')
                        .to_string(),
                );
            }
        }
        if let Some(v) = found {
            return v;
        }
    }
    String::new()
}
fn cfg_get_or(ctx: &Ctx, key: &str, dflt: &str) -> String {
    let v = cfg_get(ctx, key);
    if v.is_empty() {
        dflt.to_string()
    } else {
        v
    }
}
fn enabled(ctx: &Ctx) -> bool {
    cfg_get_or(ctx, "ENABLED", "1") == "1"
}
fn ipblk_mode(ctx: &Ctx) -> String {
    match cfg_get_or(ctx, "IPBLK_MODE", "1").as_str() {
        "0" => "0".into(),
        "2" => "2".into(),
        _ => "1".into(),
    }
}

// ---------- 计数（count_domains / counts_cached / loaded_rules） ----------
fn count_domains(p: &Path) -> i64 {
    read_lossy(p)
        .lines()
        .filter(|l| {
            let t = l.trim_start_matches(|c| c == ' ' || c == '\t');
            !t.is_empty() && !t.starts_with('#')
        })
        .count() as i64
}
fn kv_first(text: &str, key: &str) -> String {
    for line in text.lines() {
        if let Some(eq) = line.find('=') {
            if &line[..eq] == key {
                return line[eq + 1..].trim_end_matches('\r').to_string();
            }
        }
    }
    String::new()
}
fn counts_cached(ctx: &Ctx, key: &str, fallback: &Path) -> i64 {
    let cache = ctx.data.join("run/counts.env");
    if cache.is_file() && fallback.is_file() {
        if let (Some(fm), Some(cm)) = (mtime(fallback), mtime(&cache)) {
            if fm > cm {
                return count_domains(fallback);
            }
        }
    }
    let v = kv_first(&read_lossy(&cache), key);
    match v.parse::<i64>() {
        Ok(n) if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) => n,
        _ => count_domains(fallback),
    }
}
fn loaded_rules(ctx: &Ctx) -> i64 {
    let digits = |s: &str| -> i64 {
        s.chars()
            .filter(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .unwrap_or(0)
    };
    // counts.env block= / blocked_stats rules=（当日），两份取 mtime 新者
    let c = digits(&kv_first(
        &read_lossy(&ctx.data.join("run/counts.env")),
        "block",
    ));
    let stats = read_lossy(&ctx.data.join("run/blocked_stats"));
    let today = crate::tz::format_local_date(now());
    let d = kv_first(&stats, "date");
    let b = if !d.is_empty() && d != today {
        0
    } else {
        digits(&kv_first(&stats, "rules"))
    };
    if c > 0 && b > 0 {
        let newer_stats = match (
            mtime(&ctx.data.join("run/blocked_stats")),
            mtime(&ctx.data.join("run/counts.env")),
        ) {
            (Some(s), Some(e)) => s > e,
            _ => false,
        };
        return if newer_stats { b } else { c };
    }
    if c > 0 {
        return c;
    }
    if b > 0 {
        return b;
    }
    let mut rl = 0i64;
    for f in [
        "daemon.log.3",
        "daemon.log.2",
        "daemon.log.1",
        "daemon.log",
        "daemon.stderr",
    ] {
        for line in read_lossy(&crate::paths::data_path(&ctx.data, f)).lines() {
            if line.contains("started: version=") || line.contains("lists reloaded:") {
                if let Some(pos) = line.rfind("rules=") {
                    let rest = &line[pos + 6..];
                    let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(n) = num.parse::<i64>() {
                        rl = n;
                    }
                }
            }
        }
    }
    rl
}
fn ip6_state() -> &'static str {
    if Path::new("/system/bin/ip6tables").exists() || crate::util::look_path("ip6tables").is_some()
    {
        "ok"
    } else {
        "missing"
    }
}
fn counts_rebuild(ctx: &Ctx) -> bool {
    let body = format!(
        "block={}\nallow={}\nwild_block={}\nwild_allow={}\nuser_block={}\nuser_white={}\nsafety={}\ndoh={}\n",
        count_domains(&ctx.listdir.join("blocklist.txt")),
        count_domains(&ctx.listdir.join("whitelist.txt")),
        count_domains(&ctx.listdir.join("block_wildcard.txt")),
        count_domains(&ctx.listdir.join("allow_wildcard.txt")),
        count_domains(&ctx.data.join("lists/user_blocklist.txt")),
        count_domains(&ctx.data.join("lists/user_whitelist.txt")),
        count_domains(&ctx.data.join("lists/safety_whitelist.txt")),
        count_domains(&ctx.data.join("lists/doh_hosts.txt")),
    );
    let _ = std::fs::create_dir_all(&ctx.data);
    crate::util::write_file_atomic(&ctx.data.join("run/counts.env"), body.as_bytes()).is_ok()
}

// ---------- pid / 版本（pidfile、归属、binary/module 版本） ----------
fn pidfile_fields(ctx: &Ctx) -> Vec<String> {
    read_lossy(&ctx.data.join("run/daemon.pid"))
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .map(|s| s.to_string())
        .collect()
}
fn pidfile_pid(ctx: &Ctx) -> String {
    let f = pidfile_fields(ctx);
    match f.first() {
        Some(p) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => p.clone(),
        _ => String::new(),
    }
}
fn pidfile_version(ctx: &Ctx) -> String {
    pidfile_fields(ctx).get(2).cloned().unwrap_or_default()
}
fn pid_owned(ctx: &Ctx, pid: &str) -> bool {
    if pid.is_empty() || !Path::new(&format!("/proc/{pid}")).exists() {
        return false;
    }
    let cmd = read_bytes(&PathBuf::from(format!("/proc/{pid}/cmdline")));
    let cmd = String::from_utf8_lossy(&cmd).replace('\0', " ");
    // 只认 --start/无参守护本体，fetch/probe 等子命令不算守护
    if cmd.contains("nora-adblockd ") {
        let mut it = cmd.split_whitespace();
        let _exe = it.next();
        match it.next() {
            None | Some("--start") => {}
            Some(_) => return false,
        }
    }
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if exe.is_empty() {
        return false;
    }
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
    let bin = ctx.bin().to_string_lossy().into_owned();
    let brp = std::fs::canonicalize(&bin)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| bin.clone());
    exe == brp
        || exe == bin
        || exe.ends_with("/modules/nora_adblock/nora-adblockd")
        || exe.ends_with("/modules_update/nora_adblock/nora-adblockd")
        || exe.ends_with("/nora_adblock_temproot/nora-adblockd")
}
fn daemon_pids(ctx: &Ctx) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let pf = pidfile_pid(ctx);
    if !pf.is_empty() && pid_owned(ctx, &pf) && !out.contains(&pf) {
        out.push(pf);
    }
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if out.contains(&name) {
                continue;
            }
            let exe = std::fs::read_link(format!("/proc/{name}/exe"))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe);
            let bin = ctx.bin().to_string_lossy().into_owned();
            if exe != bin
                && !exe.ends_with("/modules/nora_adblock/nora-adblockd")
                && !exe.ends_with("/modules_update/nora_adblock/nora-adblockd")
                && !exe.ends_with("/nora_adblock_temproot/nora-adblockd")
            {
                continue;
            }
            if pid_owned(ctx, &name) {
                out.push(name);
            }
        }
    }
    out
}
fn current_pid(ctx: &Ctx) -> String {
    let pf = pidfile_pid(ctx);
    if !pf.is_empty() && pid_owned(ctx, &pf) {
        pf
    } else {
        String::new()
    }
}
fn is_running(ctx: &Ctx) -> bool {
    if !current_pid(ctx).is_empty() {
        return true;
    }
    let live = daemon_pids(ctx);
    if let Some(first) = live.first() {
        pidfile_repair(ctx, first);
        return true;
    }
    false
}
fn pidfile_repair(ctx: &Ctx, pid: &str) -> bool {
    if !pid_owned(ctx, pid) {
        return false;
    }
    let st = proc_start_ticks(pid);
    let bv = binary_version(ctx);
    let body = if !st.is_empty() && !bv.is_empty() {
        format!("{pid} {st} {bv}\n")
    } else {
        format!("{pid}\n")
    };
    std::fs::write(ctx.data.join("run/daemon.pid"), body).is_ok()
}
fn proc_start_ticks(pid: &str) -> String {
    let text = read_lossy(&PathBuf::from(format!("/proc/{pid}/stat")));
    let Some(rest) = text.rsplit(") ").next() else {
        return String::new();
    };
    rest.split_whitespace().nth(19).unwrap_or("").to_string()
}
fn version_like(v: &str) -> bool {
    let mut it = v.split('.');
    matches!(it.next(), Some(a) if !a.is_empty() && a.chars().all(|c| c.is_ascii_digit()))
        && it.next().is_some()
        && it.next().is_some()
}
fn binary_version(ctx: &Ctx) -> String {
    let bin = ctx.bin();
    let cache = ctx.data.join("run/.binver");
    let cache_fresh = cache.is_file()
        && (!bin.is_file()
            || match (mtime(&bin), mtime(&cache)) {
                (Some(b), Some(c)) => b <= c,
                _ => false,
            });
    if cache_fresh {
        let v = read_lossy(&cache).trim().to_string();
        if version_like(&v) {
            return v;
        }
    }
    if std::env::var_os("NORA_NO_EXEC").is_some() {
        return String::new();
    }
    if !bin.is_file() {
        return String::new();
    }
    // 确认二进制认得 parse-rules 才敢调 --version（旧二进制会落进
    // 默认分支直接起守护）；本二进制恒含该字符串。
    let bytes = read_bytes(&bin);
    if !bytes.windows(11).any(|w| w == b"parse-rules") {
        return String::new();
    }
    let out = std::process::Command::new(&bin)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output();
    let v = match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string(),
        Err(_) => String::new(),
    };
    if version_like(&v) {
        let _ = std::fs::write(&cache, format!("{v}\n"));
        v
    } else {
        String::new()
    }
}
fn module_prop_kv(ctx: &Ctx, key: &str) -> String {
    for line in read_lossy(&ctx.moddir.join("module.prop")).lines() {
        if let Some(eq) = line.find('=') {
            if &line[..eq] == key {
                return line[eq + 1..].trim_end_matches('\r').to_string();
            }
        }
    }
    String::new()
}
fn module_version(ctx: &Ctx) -> String {
    module_prop_kv(ctx, "version")
}
fn latest_started_version(ctx: &Ctx) -> String {
    let mut v = String::new();
    for f in ["daemon.log.3", "daemon.log.2", "daemon.log.1", "daemon.log"] {
        for line in read_lossy(&crate::paths::data_path(&ctx.data, f)).lines() {
            if let Some(pos) = line.find("started: version=") {
                let rest = &line[pos + 17..];
                let ver: String = rest
                    .chars()
                    .take_while(|c| !matches!(c, ' ' | '\t' | '\r'))
                    .collect();
                if !ver.is_empty() {
                    v = ver;
                }
            }
        }
    }
    v
}
fn dot_rule_present() -> &'static str {
    for b in ["iptables", "ip6tables"] {
        if crate::util::look_path(b).is_none() {
            continue;
        }
        let (out, _) = run_out(b, &["-w", "1", "-t", "mangle", "-S", "NORA_ADBLOCK"]);
        if crate::rules::chain_has_dot_rule(&out) {
            return "1";
        }
    }
    "0"
}
fn dot_rule_source(ctx: &Ctx) -> String {
    if dot_rule_present() != "1" {
        return "missing".into();
    }
    let meta = ctx.data.join("run/rules.meta");
    if !meta.is_file() {
        return "unknown".into();
    }
    let text = read_lossy(&meta);
    let mv = kv_first(&text, "version");
    let mp = kv_first(&text, "pid");
    let src = kv_first(&text, "dot_rule");
    let bv = binary_version(ctx);
    if src.is_empty() || mv != bv {
        return "unknown".into();
    }
    if mp.is_empty() || !mp.chars().all(|c| c.is_ascii_digit()) {
        return "stale".into();
    }
    if Path::new(&format!("/proc/{mp}")).exists() && pid_owned(ctx, &mp) {
        src
    } else if src == "independent" && is_running(ctx) {
        src
    } else {
        "stale".into()
    }
}

// ---------- 短文件锁（nora_file_lock_*：holder=pid 时间 token） ----------
struct FileLock {
    dir: PathBuf,
    token: String,
}
fn file_lock_acquire(ctx: &Ctx, name: &str) -> Option<FileLock> {
    let dir = ctx.data.join(format!("run/.{name}.lock"));
    let token = rand_token();
    for i in 0..50 {
        if std::fs::create_dir(&dir).is_ok() {
            let _ = std::fs::write(
                dir.join("holder"),
                format!("{} {} {}\n", std::process::id(), now(), token),
            );
            return Some(FileLock { dir, token });
        }
        let holder = read_lossy(&dir.join("holder"));
        let pid_s = holder.split_whitespace().next().unwrap_or("").to_string();
        let pid_ok = !pid_s.is_empty() && pid_s.chars().all(|c| c.is_ascii_digit());
        let stale = if pid_ok {
            !Path::new(&format!("/proc/{pid_s}")).exists()
        } else {
            i >= 5
        };
        if stale && read_lossy(&dir.join("holder")) == holder {
            let stale_dir = ctx
                .data
                .join(format!("run/.{name}.lock.stale.{}", std::process::id()));
            if std::fs::rename(&dir, &stale_dir).is_ok() {
                let _ = std::fs::remove_dir_all(&stale_dir);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}
impl Drop for FileLock {
    fn drop(&mut self) {
        let holder = read_lossy(&self.dir.join("holder"));
        if holder.contains(&format!(" {}", self.token)) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

// ---------- 名单校验（validate_list / doh 守卫，与 shell 同口径） ----------
fn valid_domain(d: &str) -> bool {
    // ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && l.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && l.chars().next().map(|c| c != '-').unwrap_or(false)
            && l.chars().last().map(|c| c != '-').unwrap_or(false)
    })
}
/// 校验并归一化用户名单文本为纯域名行；失败 None（文件不动）。
fn validate_list(kind: &str, text: &str) -> Option<String> {
    let mut out = String::new();
    for raw in text.lines() {
        let mut line = raw
            .trim_matches(|c| c == ' ' || c == '\t' || c == '\r')
            .to_string();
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
        if let Some(p) = line.find('^') {
            line.truncate(p);
        }
        if let Some(p) = line.find('$') {
            line.truncate(p);
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let d = if fields.len() >= 2 && matches!(fields[0], "0.0.0.0" | "127.0.0.1" | "::") {
            fields[1].to_string()
        } else if fields.len() == 1 {
            fields[0].to_string()
        } else {
            return None;
        };
        if d.is_empty() {
            return None;
        }
        let mut d = d.to_ascii_lowercase();
        if d.ends_with('.') {
            d.pop();
        }
        if !valid_domain(&d) {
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
            let suffix = format!("{d}.com");
            if l == suffix || l.ends_with(&format!(".{suffix}")) {
                // grep -Eio 输出命中的那段（.alipay.com 形）
                return Some(if l == suffix {
                    suffix
                } else {
                    format!(".{suffix}")
                });
            }
        }
    }
    None
}
fn doh_hosts_bad(path: &Path) -> Option<String> {
    if file_size(path) == 0 {
        return Some("doh_hosts 为空".into());
    }
    let text = read_lossy(path);
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if !valid_domain(t) {
            return Some(format!("bad host line: {line}"));
        }
    }
    if let Some(hit) = doh_deny_hit(&text) {
        return Some(format!(
            "端点表里出现支付/OTA 域（{hit}），会断支付与系统更新"
        ));
    }
    None
}
fn v4_ok(ip: &str) -> bool {
    let parts: Vec<&str> = ip.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<i64>().map(|n| n <= 255).unwrap_or(false)
                && !(p.len() > 1 && p.starts_with('0'))
        })
}
fn v6_ok(ip: &str) -> bool {
    if ip.is_empty() || !ip.chars().all(|c| c.is_ascii_hexdigit() || c == ':') || ip.contains(":::")
    {
        return false;
    }
    if ip == "::" {
        return true;
    }
    if ip.matches("::").count() > 1 {
        return false;
    }
    let groups: Vec<&str> = ip.split(':').collect();
    let mut empty = 0;
    for g in &groups {
        if g.is_empty() {
            empty += 1;
            continue;
        }
        if g.len() > 4 || !g.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
    }
    if ip.contains("::") {
        empty <= 2
    } else {
        groups.len() == 8 && empty == 0
    }
}
fn doh_nets_bad(path: &Path) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    for line in read_lossy(path).lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let bad = |line: &str| Some(format!("bad nets line: {line}"));
        if f.len() != 2 || !matches!(f[0], "4" | "6") {
            return bad(line);
        }
        let Some((ip, pf_s)) = f[1].split_once('/') else {
            return bad(line);
        };
        if pf_s.is_empty() || !pf_s.chars().all(|c| c.is_ascii_digit()) {
            return bad(line);
        }
        let pf: i64 = pf_s.parse().unwrap_or(-1);
        let ok = if f[0] == "4" {
            v4_ok(ip) && (24..=32).contains(&pf)
        } else {
            v6_ok(ip) && (64..=128).contains(&pf)
        };
        if !ok {
            return bad(line);
        }
    }
    None
}
fn glob_match(pat: &str, s: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            dp[i][j] = match p[i - 1] {
                '*' => dp[i - 1][j] || dp[i][j - 1],
                '?' => dp[i - 1][j - 1],
                c => c == t[j - 1] && dp[i - 1][j - 1],
            };
        }
    }
    dp[p.len()][t.len()]
}
fn clean_list_line(raw: &str) -> String {
    let no_comment = raw.split('#').next().unwrap_or("");
    let cleaned: String = no_comment
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r'))
        .collect();
    cleaned.strip_prefix('!').unwrap_or(&cleaned).to_string()
}
fn in_list(d: &str, path: &Path) -> bool {
    for raw in read_lossy(path).lines() {
        let l = clean_list_line(raw);
        if l.is_empty() {
            continue;
        }
        if l == d
            || (l.len() < d.len() && d.ends_with(&l) && d.as_bytes()[d.len() - l.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}
fn in_wild(d: &str, path: &Path) -> bool {
    for raw in read_lossy(path).lines() {
        let l = clean_list_line(raw);
        if !l.is_empty() && glob_match(&l, d) {
            return true;
        }
    }
    false
}

// ---------- dot-precheck / doh-check / doh-watch / get-doh ----------
fn dot_precheck(ctx: &Ctx) -> i32 {
    let mut pd = settings_get("private_dns_specifier");
    if pd.ends_with('.') {
        pd.pop();
    }
    let pm = settings_get("private_dns_mode");
    if pm != "hostname" {
        println!("ok: private_dns_mode={pm}（非 hostname，无断网风险）");
        return 0;
    }
    if pd.is_empty() || pd == "null" {
        println!("warn: private_dns_mode=hostname 但没有 specifier，系统可能用自动模式");
        return 0;
    }
    if in_list(&pd, &ctx.data.join("lists/user_whitelist.txt"))
        || in_list(&pd, &ctx.data.join("lists/safety_whitelist.txt"))
        || in_wild(&pd, &ctx.data.join("lists/safety_whitelist.txt"))
        || in_wild(&pd, &ctx.listdir.join("allow_wildcard.txt"))
    {
        println!("ok: 系统私人 DNS = {pd}（在放行名单/通配符里，不会被拦）");
        return 0;
    }
    for f in [
        ctx.data.join("lists/doh_hosts.txt"),
        ctx.listdir.join("blocklist.txt"),
        ctx.data.join("lists/user_blocklist.txt"),
    ] {
        if in_list(&pd, &f) {
            println!(
                "error: 系统私人 DNS = {pd}，正在拦截表里（{}）；开启 DoT 拦截会断网。请先改成 off 或换一个解析器",
                f.display()
            );
            return 1;
        }
    }
    println!("ok: 系统私人 DNS = {pd}（不在拦截表里）");
    0
}
fn doh_check(ctx: &Ctx) -> i32 {
    let hosts_path = ctx.data.join("lists/doh_hosts.txt");
    if file_size(&hosts_path) == 0 {
        append_daemon_log(
            ctx,
            &format!("{} doh-check: 缺端点表，自动生成一份", nora_now()),
        );
        const BUILTIN: [&str; 30] = [
            "dns.google",
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "dns.quad9.net",
            "dns.nextdns.io",
            "doh.pub",
            "doh.360.cn",
            "dot.pub",
            "dns.alidns.com",
            "doh.tencent.com",
            "dns.adguard.com",
            "dns.adguard-dns.com",
            "doh.opendns.com",
            "dns.google.com",
            "sm2.doh.pub",
            "doh.onedns.net",
            "dot.onedns.net",
            "dot.360.cn",
            "freedns.controld.com",
            "dns0.eu",
            "open.dns0.eu",
            "zero.dns0.eu",
            "kids.dns0.eu",
            "doh.sb",
            "dns.blokada.org",
            "private.canadianshield.cira.ca",
            "protected.canadianshield.cira.ca",
            "family.canadianshield.cira.ca",
            "doh.familyshield.opendns.com",
            "basic.rethinkdns.com",
        ];
        let mut seen: HashSet<String> = HashSet::new();
        let mut body = String::new();
        let push = |s: &str, body: &mut String, seen: &mut HashSet<String>| {
            let t = s.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
            if !t.is_empty() && !t.starts_with('#') && seen.insert(t.to_string()) {
                body.push_str(t);
                body.push('\n');
            }
        };
        for b in BUILTIN {
            push(b, &mut body, &mut seen);
        }
        // 云端黑名单里 (dns|doh|dot)[.-] 开头的域，最多取 2000 行
        let mut taken = 0usize;
        for line in read_lossy(&ctx.listdir.join("blocklist.txt")).lines() {
            if taken >= 2000 {
                break;
            }
            let l = line.strip_prefix('!').unwrap_or(line);
            let low = l.to_ascii_lowercase();
            let hit = ["dns", "doh", "dot"].iter().any(|kw| {
                let mut from = 0usize;
                loop {
                    let Some(pos) = low[from..].find(kw).map(|p| p + from) else {
                        break false;
                    };
                    let boundary = pos == 0 || low.as_bytes()[pos - 1] == b'.';
                    let after = pos + kw.len();
                    if boundary
                        && after + 1 < low.len()
                        && matches!(low.as_bytes()[after], b'.' | b'-')
                        && low[after + 1..].chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'
                        })
                    {
                        break true;
                    }
                    from = pos + 1;
                }
            });
            if hit {
                taken += 1;
                push(l, &mut body, &mut seen);
            }
        }
        let out = format!("# 由 nora-adblockd 自动生成（1.4.2-fix54）；可在设置里编辑\n{body}");
        let _ = crate::util::write_file_atomic(&hosts_path, out.as_bytes());
    }
    if file_size(&hosts_path) == 0 {
        println!(
            "error: 端点表生成失败（blocklist.txt 可能还没拉下来，先在云端规则里点一次立即更新）"
        );
        return 1;
    }
    let err = doh_hosts_bad(&hosts_path).or_else(|| doh_nets_bad(&ctx.data.join("lists/doh_nets.txt")));
    if let Some(e) = err {
        println!("error: {e}");
        return 1;
    }
    let h = count_domains(&hosts_path);
    let n = read_lossy(&ctx.data.join("lists/doh_nets.txt"))
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count();
    let _ = crate::util::write_file_atomic(
        &ctx.data.join("run/doh_state.txt"),
        format!("hosts={h}\nnets={n}\nchecked={}\n", nora_now()).as_bytes(),
    );
    println!("ok hosts={h} nets={n}");
    0
}
fn arg_n(args: &[String], idx: usize, dflt: usize) -> usize {
    match args.get(idx) {
        Some(s) if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) => {
            s.parse().unwrap_or(dflt)
        }
        _ => dflt,
    }
}
fn doh_watch(ctx: &Ctx, args: &[String]) -> i32 {
    let path = ctx.data.join("log/doh_watch.log");
    if !path.is_file() {
        println!("none");
        return 0;
    }
    let n = arg_n(args, 0, 20);
    let mut agg: HashMap<String, (String, usize)> = HashMap::new();
    for line in read_lossy(&path).lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let domain = f.get(2).unwrap_or(&"").to_string();
        let uid = f.get(3).unwrap_or(&"").to_string();
        let e = agg.entry(domain).or_insert((String::new(), 0));
        e.0 = uid;
        e.1 += 1;
    }
    let mut rows: Vec<(String, String, usize)> =
        agg.into_iter().map(|(d, (u, c))| (d, u, c)).collect();
    // sort -k3 -nr：次数降序，同数整行字典序降序
    rows.sort_by(|a, b| {
        b.2.cmp(&a.2).then_with(|| {
            format!("{} {} {}", b.0, b.1, b.2).cmp(&format!("{} {} {}", a.0, a.1, a.2))
        })
    });
    for r in rows.into_iter().take(n) {
        println!("{} {} {}", r.0, r.1, r.2);
    }
    0
}

// ---------- get/save 用户名单与源表 ----------
fn cat_file(p: &Path) -> i32 {
    print_out(&String::from_utf8_lossy(&read_bytes(p)));
    0
}
fn save_user_list(ctx: &Ctx, kind: &str, b64: &str) -> i32 {
    let target = if kind == "white" {
        ctx.data.join("lists/user_whitelist.txt")
    } else {
        ctx.data.join("lists/user_blocklist.txt")
    };
    let decoded = crate::fetch::base64_decode(b64.trim());
    let Some(bytes) = decoded else {
        println!("error: decode failed");
        return 1;
    };
    if bytes.len() >= 262144 || (bytes.is_empty() && !b64.is_empty()) {
        println!("error: decode failed");
        return 1;
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    match validate_list(kind, &text) {
        Some(norm) => {
            if crate::util::write_file_atomic(&target, norm.as_bytes()).is_err() {
                println!("error: decode failed");
                return 1;
            }
            let _ = std::fs::remove_file(ctx.data.join("run/counts.env"));
            reload_trigger(ctx);
            println!("ok reload=trigger eta_s=2");
            0
        }
        None => {
            println!("error: bad list (block 名单不能含 @@ 例外行)");
            1
        }
    }
}
fn get_sources(ctx: &Ctx) -> i32 {
    let src = ctx.sources();
    if src.is_file() {
        return cat_file(&src);
    }
    let alt = ctx.moddir.join("data/lists/rule_sources.txt");
    if alt.is_file() {
        return cat_file(&alt);
    }
    println!("error: no rule_sources.txt");
    1
}
fn valid_sources(text: &str) -> bool {
    let mut nsrc = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(' ').collect();
        let main_ok = f.len() == 2
            && matches!(f[0], "block" | "allow")
            && f[1].starts_with("https://")
            && !f[1].chars().any(|c| c.is_whitespace());
        let mirror_ok = f.len() == 4
            && f[0] == "mirror"
            && matches!(f[1], "block" | "allow")
            && f[2].starts_with("https://")
            && !f[2].chars().any(|c| c.is_whitespace())
            && !f[3].is_empty()
            && f[3]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if main_ok {
            nsrc += 1;
        } else if !mirror_ok {
            return false;
        }
    }
    nsrc >= 1
}
fn save_sources(ctx: &Ctx, b64: &str) -> i32 {
    let Some(bytes) = crate::fetch::base64_decode(b64.trim()) else {
        println!("error: decode failed");
        return 1;
    };
    let text: String = String::from_utf8_lossy(&bytes)
        .chars()
        .filter(|c| *c != '\r')
        .collect();
    if text.len() >= 65536 {
        println!("error: sources too big");
        return 1;
    }
    if valid_sources(&text) {
        if crate::util::write_file_atomic(&ctx.sources(), text.as_bytes()).is_ok() {
            println!("ok");
            0
        } else {
            println!("error: decode failed");
            1
        }
    } else {
        println!(
            "error: bad sources (need 'block|allow https://...' or 'mirror block|allow https://... name' lines only)"
        );
        1
    }
}
fn sources_status(ctx: &Ctx) -> i32 {
    println!("cloud_source={}", cfg_get(ctx, "CLOUD_SOURCE"));
    let cs = ctx.data.join("run/cloud_status.txt");
    if cs.is_file() {
        return cat_file(&cs);
    }
    println!("last_update=");
    println!("last_success=");
    println!("status=never");
    println!(
        "cloud_block={}",
        count_domains(&ctx.listdir.join("blocklist.txt"))
    );
    println!(
        "cloud_allow={}",
        count_domains(&ctx.listdir.join("whitelist.txt"))
    );
    println!(
        "cloud_block_wild={}",
        count_domains(&ctx.listdir.join("block_wildcard.txt"))
    );
    println!(
        "cloud_allow_wild={}",
        count_domains(&ctx.listdir.join("allow_wildcard.txt"))
    );
    println!("sources_ok=0");
    println!("sources_fail=0");
    0
}

// ---------- top / recent / log / conn-log / observe / top-apps ----------
fn top_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let stats = ctx.data.join("run/blocked_stats");
    if !stats.is_file() {
        println!("none");
        return 0;
    }
    let n = arg_n(args, 0, 20);
    let mut rows: Vec<(i64, String, String)> = Vec::new();
    for line in read_lossy(&stats).lines() {
        if line.contains('=') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 {
            if line.trim().is_empty() {
                continue;
            }
            rows.push((0, f.first().unwrap_or(&"").to_string(), String::new()));
            continue;
        }
        rows.push((
            f[1].parse().unwrap_or(0),
            f[0].to_string(),
            f[1].to_string(),
        ));
    }
    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| format!("{} {}", b.2, b.1).cmp(&format!("{} {}", a.2, a.1)))
    });
    for r in rows.into_iter().take(n) {
        println!("{} {}", r.1, r.2);
    }
    0
}
/// packages.list + packages.xml 合并的 uid->包名 / 包名->(uid,path,flags)
struct PkgMaps {
    uid_pkg: HashMap<i64, String>,
    pkg_uid: HashMap<String, i64>,
    pkg_path: HashMap<String, String>,
    pkg_flags: HashMap<String, i64>,
}
fn packages_xml_rows() -> Vec<(String, i64, String, i64)> {
    let px =
        env_path("NORA_PACKAGES_XML").unwrap_or_else(|| PathBuf::from("/data/system/packages.xml"));
    let text = read_lossy(&px);
    let attr = |line: &str, key: &str| -> String {
        let pat = format!("{key}=\"");
        let Some(i) = line.find(&pat) else {
            return String::new();
        };
        let rest = &line[i + pat.len()..];
        match rest.find('"') {
            Some(e) => rest[..e].to_string(),
            None => String::new(),
        }
    };
    let mut rows = Vec::new();
    for line in text.lines() {
        if !line.contains("<package ") {
            continue;
        }
        let name = attr(line, "name");
        let mut path = attr(line, "codePath");
        if !path.is_empty() && !path.ends_with(".apk") {
            path.push_str("/base.apk");
        }
        let mut uid_s = attr(line, "userId");
        if uid_s.is_empty() {
            uid_s = attr(line, "sharedUserId");
        }
        let flags: i64 = attr(line, "publicFlags").parse().unwrap_or(0);
        if !name.is_empty() {
            if let Ok(uid) = uid_s.parse::<i64>() {
                rows.push((name, uid, path, flags));
            }
        }
    }
    rows
}
fn pkg_maps() -> PkgMaps {
    let mut m = PkgMaps {
        uid_pkg: HashMap::new(),
        pkg_uid: HashMap::new(),
        pkg_path: HashMap::new(),
        pkg_flags: HashMap::new(),
    };
    // packages.xml 主源
    for (name, uid, path, flags) in packages_xml_rows() {
        m.pkg_uid.entry(name.clone()).or_insert(uid);
        if !path.is_empty() {
            m.pkg_path.entry(name.clone()).or_insert(path);
        }
        m.pkg_flags.entry(name.clone()).or_insert(flags);
        let slot = m.uid_pkg.entry(uid).or_insert_with(|| name.clone());
        if slot.starts_with("com.android.") && !name.starts_with("com.android.") {
            *slot = name;
        }
    }
    // packages.list 补齐
    let pl = env_path("NORA_PACKAGES_LIST")
        .unwrap_or_else(|| PathBuf::from("/data/system/packages.list"));
    for line in read_lossy(&pl).lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 2 {
            if let Ok(uid) = f[1].parse::<i64>() {
                m.pkg_uid.entry(f[0].to_string()).or_insert(uid);
                let slot = m.uid_pkg.entry(uid).or_insert_with(|| f[0].to_string());
                if slot.starts_with("com.android.") && !f[0].starts_with("com.android.") {
                    *slot = f[0].to_string();
                }
            }
        }
    }
    m
}
fn app_labels_map(ctx: &Ctx) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in read_lossy(&ctx.data.join("run/app_labels.tsv")).lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() >= 4 {
            map.insert(f[0].to_string(), f[3].to_string());
        }
    }
    map
}
fn recent_own(ctx: &Ctx, n: usize) -> String {
    let stats = ctx.data.join("run/blocked_stats");
    if !stats.is_file() {
        return String::new();
    }
    let maps = pkg_maps();
    let labels = app_labels_map(ctx);
    let mut out = String::new();
    let mut missing_label = false;
    let mut count = 0usize;
    for line in read_lossy(&stats).lines() {
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() < 2 || f[0].contains('=') {
            continue;
        }
        count += 1;
        if count > n {
            break;
        }
        let uid: i64 = f.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
        let mut pkg = maps
            .uid_pkg
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| "-".into());
        if pkg == "-" && uid >= 100000 {
            if let Some(p) = maps.uid_pkg.get(&(uid % 100000)) {
                pkg = p.clone();
            }
        }
        let cat = if uid >= 100000 {
            "user"
        } else if let Some(flags) = maps.pkg_flags.get(&pkg) {
            if flags % 2 == 1 {
                "system"
            } else {
                "user"
            }
        } else if uid < 10000 {
            "system"
        } else {
            "user"
        };
        let label = labels.get(&pkg).cloned().unwrap_or_default();
        if pkg != "-" && label.is_empty() {
            missing_label = true;
        }
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            f[0],
            f[1],
            f.get(2).unwrap_or(&"0"),
            uid,
            pkg,
            label,
            cat
        ));
    }
    if missing_label {
        spawn_self_detached(ctx, &["app-labels-warm"]);
    }
    out
}
fn recent_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let n = arg_n(args, 0, 30);
    if n <= 30 {
        // panel recent 段含归属推断+同步补名，比自实现更准
        let body = panel_section(ctx, "recent");
        if !body.is_empty() || !ctx.data.join("run/blocked_stats").is_file() {
            let out: String = body.lines().take(n).map(|l| format!("{l}\n")).collect();
            print_out(&out);
            return 0;
        }
    }
    print_out(&recent_own(ctx, n));
    0
}
fn tail_lines(p: &Path, n: usize) -> String {
    let text = read_lossy(p);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(n);
    let mut out = String::new();
    for l in &lines[start..] {
        out.push_str(l);
        out.push('\n');
    }
    out
}
fn log_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let mut n = arg_n(args, 0, 200);
    if n > 2000 {
        n = 2000;
    }
    if n < 1 {
        n = 200;
    }
    print_out(&tail_lines(&ctx.data.join("log/daemon.log"), n));
    0
}
fn conn_log_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let n = arg_n(args, 0, 200);
    print_out(&tail_lines(&ctx.data.join("log/conn.log"), n));
    0
}
fn get_observe(ctx: &Ctx) -> i32 {
    let mut out = String::new();
    for line in read_lossy(&ctx.data.join("run/hour_stats.tsv")).lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() == 3 {
            let j: i64 = f[1].parse().unwrap_or(0);
            let b: i64 = f[2].parse().unwrap_or(0);
            out.push_str(&format!("h={};j={j};b={b}\n", f[0]));
        }
    }
    let observe = ctx.data.join("run/block_observe.tsv");
    if !observe.is_file() {
        out.push_str("rows=0\n");
        print_out(&out);
        return 0;
    }
    let maps = pkg_maps();
    let text = read_lossy(&observe);
    let lines: Vec<&str> = text.lines().collect();
    let tail = if lines.len() > 3000 {
        &lines[lines.len() - 3000..]
    } else {
        &lines[..]
    };
    // (hour,domain) -> (count, uid)；hour -> total。保序输出小时。
    let mut agg: HashMap<(String, String), (i64, String)> = HashMap::new();
    let mut hour_total: Vec<(String, i64)> = Vec::new();
    let mut rows = 0usize;
    for line in tail {
        let f: Vec<&str> = line.split('\t').collect();
        let (hour, domain, uid_s, count_s) = match f.len() {
            5 => (f[1], f[2], f[3], f[4]),
            4 => (f[0], f[1], f[2], f[3]),
            _ => continue,
        };
        if hour.is_empty() {
            continue;
        }
        rows += 1;
        let c: i64 = count_s.parse::<f64>().map(|v| v as i64).unwrap_or(0);
        match hour_total.iter_mut().find(|(h, _)| h == hour) {
            Some(slot) => slot.1 += c,
            None => hour_total.push((hour.to_string(), c)),
        }
        let e = agg
            .entry((hour.to_string(), domain.to_string()))
            .or_insert((0, uid_s.to_string()));
        e.0 += c;
        if e.1.parse::<i64>().unwrap_or(0) == 0 && uid_s.parse::<i64>().unwrap_or(0) > 0 {
            e.1 = uid_s.to_string();
        }
    }
    out.push_str(&format!("rows={rows}\n"));
    for (h, t) in &hour_total {
        out.push_str(&format!("b={h};t={t}\n"));
    }
    for (h, _) in &hour_total {
        let mut items: Vec<(&String, i64, &String)> = agg
            .iter()
            .filter(|((hh, _), _)| hh == h)
            .map(|((_, d), (c, u))| (d, *c, u))
            .collect();
        // awk 版同数时序不稳；这里次数降序、域名升序定序
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        for (d, c, u) in items.into_iter().take(10) {
            let uid: i64 = u.parse().unwrap_or(0);
            let pkg = maps.uid_pkg.get(&uid).cloned().unwrap_or_default();
            out.push_str(&format!("r={h};d={d};c={c};u={u};p={pkg}\n"));
        }
    }
    print_out(&out);
    0
}
fn top_apps(ctx: &Ctx, args: &[String]) -> i32 {
    let mut n = arg_n(args, 0, 15);
    if n > 100 {
        n = 100;
    }
    let path = ctx.data.join("run/block_observe.tsv");
    if !path.is_file() {
        println!("none");
        return 0;
    }
    let mut agg: HashMap<String, i64> = HashMap::new();
    for line in read_lossy(&path).lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let (uid, c) = match f.len() {
            5 => (f[3], f[4]),
            4 => (f[2], f[3]),
            _ => continue,
        };
        *agg.entry(uid.to_string()).or_insert(0) += c.parse::<f64>().map(|v| v as i64).unwrap_or(0);
    }
    let mut rows: Vec<(String, i64)> = agg.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    let maps = pkg_maps();
    for (uid, c) in rows.into_iter().take(n) {
        if uid.is_empty() {
            continue;
        }
        let pkg = uid
            .parse::<i64>()
            .ok()
            .and_then(|u| maps.uid_pkg.get(&u).cloned())
            .unwrap_or_default();
        println!("uid={uid} pkg={pkg} count={c}");
    }
    0
}

// ---------- status / boot / daemon-state / root-mode / dot-source / counts ----------
fn status_cmd(ctx: &Ctx) -> i32 {
    // panel status 段 = shell sec_status + ipblk_status 的 Rust 版
    let body = panel_section(ctx, "status");
    if body.is_empty() {
        // panel-data 不可用时的最小诚实输出（不假报规则数）
        println!("running={}", if is_running(ctx) { 1 } else { 0 });
        println!("enabled={}", cfg_get_or(ctx, "ENABLED", "1"));
        println!("module_version={}", module_version(ctx));
        println!("ipblk_mode={}", ipblk_mode(ctx));
        println!("status_source=legacy_fallback");
        return 0;
    }
    print_out(&body);
    0
}
fn status_fast_cmd(ctx: &Ctx) -> i32 {
    if !ctx.data.join("run/counts.env").is_file() {
        counts_rebuild(ctx);
    }
    status_cmd(ctx)
}
fn boot_cmd(ctx: &Ctx) -> i32 {
    println!("##STATUS##");
    status_cmd(ctx);
    println!("##RECENT##");
    recent_cmd(ctx, &[]);
    println!("##OBSERVE##");
    get_observe(ctx);
    0
}
fn daemon_state_cmd(ctx: &Ctx) -> i32 {
    let body = panel_section(ctx, "daemon");
    if body.is_empty() {
        let bv0 = binary_version(ctx);
        let (bv, src) = if bv0.is_empty() {
            (module_version(ctx), "module_fallback")
        } else {
            (bv0, "cache")
        };
        println!("pidfile_version={}", pidfile_version(ctx));
        println!("binary_version={bv}");
        println!("binary_version_source={src}");
        println!("pid={}", pidfile_pid(ctx));
        println!("current=0");
        println!("latest_log_version={}", latest_started_version(ctx));
        println!("exe=");
        println!("uptime=");
        println!("running={}", if is_running(ctx) { 1 } else { 0 });
        return root_mode_cmd(ctx);
    }
    print_out(&body);
    0
}
fn root_mode_cmd(ctx: &Ctx) -> i32 {
    // panel daemon 段尾部即 root_info 全文（root_* 八行）
    let body = panel_section(ctx, "daemon");
    let mut out = String::new();
    for line in body.lines() {
        if line.starts_with("root_") {
            out.push_str(line);
            out.push('\n');
        }
    }
    if out.is_empty() {
        println!("root_mode=unknown");
        println!("root_manager=none");
        println!("root_persistent=unknown");
        println!("root_mode_reason=no_evidence");
        println!("root_boot_locked=not_used");
        println!("root_official_mode=");
        println!("root_user_choice=");
        println!("root_info_v=5");
        return 0;
    }
    print_out(&out);
    0
}
fn dot_source_cmd(ctx: &Ctx) -> i32 {
    println!("daemon_bin_version={}", binary_version(ctx));
    println!("running_version={}", latest_started_version(ctx));
    println!("module_version={}", module_version(ctx));
    println!("sni_filter={}", cfg_get_or(ctx, "SNI_FILTER", "1"));
    println!("dot_filter={}", cfg_get_or(ctx, "DOT_FILTER", "0"));
    println!("doh_filter={}", cfg_get_or(ctx, "DOH_FILTER", "0"));
    println!("dot_rule_present={}", dot_rule_present());
    println!("dot_rule_source={}", dot_rule_source(ctx));
    let meta = ctx.data.join("run/rules.meta");
    if meta.is_file() {
        let text = read_lossy(&meta);
        println!("rules_meta_version={}", kv_first(&text, "version"));
        println!("rules_meta_pid={}", kv_first(&text, "pid"));
        println!("rules_meta_at={}", kv_first(&text, "at"));
    }
    0
}
fn counts_cmd(ctx: &Ctx) -> i32 {
    println!(
        "cloud_block={}",
        counts_cached(ctx, "block", &ctx.listdir.join("blocklist.txt"))
    );
    println!(
        "cloud_allow={}",
        counts_cached(ctx, "allow", &ctx.listdir.join("whitelist.txt"))
    );
    println!(
        "cloud_block_wild={}",
        counts_cached(ctx, "wild_block", &ctx.listdir.join("block_wildcard.txt"))
    );
    println!(
        "cloud_allow_wild={}",
        counts_cached(ctx, "wild_allow", &ctx.listdir.join("allow_wildcard.txt"))
    );
    println!("rules_loaded={}", loaded_rules(ctx));
    println!("ip6tables={}", ip6_state());
    println!("dot_rule_present={}", dot_rule_present());
    0
}
fn app_list_cmd(ctx: &Ctx) -> i32 {
    // panel apps 段与 shell sec_app_list 同 TSV 八列（排序为 r125 新口径）
    let body = panel_section(ctx, "apps");
    print_out(&body);
    0
}

// ---------- app-rule ----------
fn app_rule_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let pkg = args.first().cloned().unwrap_or_default();
    let mode = args.get(1).cloned().unwrap_or_default();
    let uid_in = args.get(2).cloned().unwrap_or_default();
    if pkg.is_empty()
        || !pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))
    {
        println!("error: bad package");
        return 1;
    }
    if !matches!(mode.as_str(), "allow" | "block" | "default") {
        println!("error: bad mode");
        return 1;
    }
    let maps = pkg_maps();
    let main_uid = maps.pkg_uid.get(&pkg).copied();
    let mut uid = main_uid;
    if !uid_in.is_empty() && uid_in.chars().all(|c| c.is_ascii_digit()) {
        let want: i64 = uid_in.parse().unwrap_or(-1);
        if Some(want) != main_uid {
            let user = want / 100000;
            let app = want % 100000;
            let mut ok = user >= 1 && app >= 10000 && Some(app) == main_uid;
            if !ok && user >= 1 {
                let (out, _) = run_out(
                    "cmd",
                    &[
                        "package",
                        "list",
                        "packages",
                        "-U",
                        "--user",
                        &user.to_string(),
                    ],
                );
                ok = out
                    .lines()
                    .any(|l| l.trim() == format!("package:{pkg} uid:{want}"));
            }
            if !ok {
                println!("error: uid {want} does not belong to {pkg}");
                return 1;
            }
            uid = Some(want);
        }
    }
    let Some(uid) = uid else {
        println!("error: package not found");
        return 1;
    };
    if uid < 10000 {
        println!("error: system app uid {uid} not allowed");
        return 1;
    }
    let Some(_lock) = file_lock_acquire(ctx, "apprules") else {
        println!("error: list busy");
        return 1;
    };
    let path = ctx.data.join("app_rules.tsv");
    let text = read_lossy(&path);
    // 第一遍：同 uid 末行档位
    let parse_row = |line: &str| -> Option<(String, i64, String)> {
        let f: Vec<&str> = line
            .trim_end_matches('\r')
            .split(|c| c == ' ' || c == '\t')
            .filter(|s| !s.is_empty())
            .collect();
        if f.len() >= 3
            && f[0]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))
            && f[1].chars().all(|c| c.is_ascii_digit())
            && f[1].parse::<i64>().map(|u| u >= 10000).unwrap_or(false)
            && matches!(f[2], "allow" | "block")
        {
            Some((
                f[0].to_string(),
                f[1].parse().unwrap_or(0),
                f[2].to_string(),
            ))
        } else {
            None
        }
    };
    let mut last: HashMap<i64, String> = HashMap::new();
    for line in text.lines() {
        if let Some((_, u, m)) = parse_row(line) {
            last.insert(u, m);
        }
    }
    let mut out = String::new();
    let mut seen: HashSet<(String, i64)> = HashSet::new();
    let mut shared = 0usize;
    let mut found = false;
    for line in text.lines() {
        let t = line.trim_start_matches(|c| c == ' ' || c == '\t');
        if t.is_empty() || t.starts_with('#') {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let Some((p, u, _)) = parse_row(line) else {
            continue;
        };
        if !seen.insert((p.clone(), u)) {
            continue;
        }
        if u == uid {
            shared += 1;
            if mode == "default" {
                continue;
            }
            out.push_str(&format!("{p}\t{u}\t{mode}\n"));
            if p == pkg {
                found = true;
            }
        } else {
            let m = last.get(&u).cloned().unwrap_or_default();
            out.push_str(&format!("{p}\t{u}\t{m}\n"));
        }
    }
    if mode != "default" && !found {
        out.push_str(&format!("{pkg}\t{uid}\t{mode}\n"));
    }
    if crate::util::write_file_atomic(&path, out.as_bytes()).is_err() {
        println!("error: write failed");
        return 1;
    }
    drop(_lock);
    reload_trigger(ctx);
    // r60/r61: uid 专用链即时对齐（ipblk 本体 app_sync），失败如实报；
    // 入口链 owner 规则靠后台 ensure 按 app_sig 重灌。
    let ip = crate::ipblk::Ctx::with_dirs(ctx.moddir.clone(), ctx.data.clone(), ctx.listdir.clone());
    let sync_ok = ip.app_sync();
    ip.reapply_bg();
    if !sync_ok {
        println!("error: app uid chain sync failed (rule saved, tick will retry) uid={uid} mode={mode}");
        return 1;
    }
    println!("ok uid={uid} mode={mode} shared_rows={shared}");
    0
}

// ---------- ticks（night / wifi-captive / private-dns-auto） ----------
fn night_tick_cmd(ctx: &Ctx) -> i32 {
    // watchdog minute-tick 已含 night_tick 全套（含档位收敛回调）；
    // settings 部分有 300/900s 节流，顺带跑无副作用。
    let (_, _) = run_self(ctx, &["minute-tick"]);
    println!("ok");
    0
}
fn settings_snapshot() -> Option<HashMap<String, String>> {
    let (out, ok) = run_out("settings", &["list", "global"]);
    if !ok && out.is_empty() {
        return None;
    }
    let mut map = HashMap::new();
    for line in out.lines() {
        if let Some(eq) = line.find('=') {
            map.insert(
                line[..eq].to_string(),
                line[eq + 1..].trim_end_matches('\r').to_string(),
            );
        }
    }
    Some(map)
}
fn settings_put(key: &str, val: &str) -> bool {
    run_out("settings", &["put", "global", key, val]).1
}
fn private_dns_tick_cmd(ctx: &Ctx) -> i32 {
    if let Some(snap) = settings_snapshot() {
        if cfg_get_or(ctx, "PRIVATE_DNS_AUTO", "1") == "1" && enabled(ctx) {
            let mode = snap
                .get("private_dns_mode")
                .cloned()
                .unwrap_or_else(|| "null".into());
            let spec = snap
                .get("private_dns_specifier")
                .cloned()
                .unwrap_or_else(|| "null".into());
            let mut changed = String::new();
            if mode != "opportunistic" && settings_put("private_dns_mode", "opportunistic") {
                changed.push_str(&format!("mode:{mode}->opportunistic"));
            }
            if !spec.is_empty() && spec != "null" && settings_put("private_dns_specifier", "") {
                changed.push_str(" specifier:cleared");
            }
            if !changed.is_empty() {
                append_daemon_log(ctx, &format!("{} private-dns-auto:{changed}", nora_now()));
            }
        }
    }
    println!("ok");
    0
}
const WIFI_CAPTIVE_PAIRS: [(&str, &str); 8] = [
    ("captive_portal_mode", "1"),
    ("captive_portal_use_https", "1"),
    ("captive_portal_detection_enabled", "1"),
    ("captive_portal_server", "conn1.oppomobile.com"),
    ("captive_portal_http_url", "http://conn1.oppomobile.com/generate_204"),
    ("captive_portal_https_url", "https://conn1.oppomobile.com/generate_204"),
    ("captive_portal_fallback_url", "https://conn2.oppomobile.com/generate_204"),
    (
        "captive_portal_other_fallback_urls",
        "https://connectivitycheck.platform.hicloud.com/generate_204,https://connectivitycheck.coloros.com/generate_204",
    ),
];
fn wifi_captive_tick_cmd(ctx: &Ctx) -> i32 {
    if let Some(snap) = settings_snapshot() {
        if cfg_get_or(ctx, "WIFI_CAPTIVE_FIX", "1") == "1" && enabled(ctx) {
            let mut changed = String::new();
            for (key, val) in WIFI_CAPTIVE_PAIRS {
                if snap.get(key).map(|s| s.as_str()).unwrap_or("") != val && settings_put(key, val)
                {
                    changed.push_str(&format!(" {key}"));
                }
            }
            if !changed.is_empty() {
                append_daemon_log(
                    ctx,
                    &format!("{} wifi-captive-fix: set{changed}", nora_now()),
                );
            }
        }
    }
    println!("ok");
    0
}

// ---------- lists-ensure ----------
fn maintain_active(ctx: &Ctx) -> bool {
    let at: i64 = read_lossy(&ctx.data.join("run/.maintain-stop"))
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    at > 0 && (0..180).contains(&(now() - at))
}
fn lists_ensure_cmd(ctx: &Ctx) -> i32 {
    if maintain_active(ctx) {
        return 0;
    }
    if ctx.data.join("run/.cloud_cleared").is_file() {
        return 0;
    }
    let specs: [(&str, &str, i64, u64); 4] = [
        ("blocklist.txt", "block", 1000, 20000),
        ("whitelist.txt", "allow", 20, 1000),
        ("block_wildcard.txt", "wild_block", 5, 300),
        ("allow_wildcard.txt", "wild_allow", 5, 300),
    ];
    let counts = ctx.data.join("run/counts.env");
    let mut need = false;
    for (file, key, min_n, min_bytes) in specs {
        let path = ctx.listdir.join(file);
        if !path.is_file() {
            need = true;
            continue;
        }
        let cache_fresh = counts.is_file()
            && match (mtime(&path), mtime(&counts)) {
                (Some(p), Some(c)) => p <= c,
                _ => false,
            };
        if cache_fresh {
            let v = kv_first(&read_lossy(&counts), key);
            if let Ok(n) = v.parse::<i64>() {
                if n < min_n {
                    need = true;
                }
                continue;
            }
        }
        if file_size(&path) < min_bytes {
            need = true;
        }
    }
    if !need {
        return 0;
    }
    let stamp = ctx.data.join("run/.lists_ensure");
    let last: i64 = read_lossy(&stamp).trim().parse().unwrap_or(0);
    if now() - last < 60 {
        return 1;
    }
    let _ = std::fs::write(&stamp, format!("{}\n", now()));
    append_daemon_log(
        ctx,
        &format!(
            "{} lists-ensure: 云名单缺失/过短，自动补一次云端更新",
            nora_now()
        ),
    );
    let (_, _) = run_self(ctx, &["update-rules-bg"]);
    0
}

// ---------- rules-verify / update-check（https 拉取走本二进制 fetch/probe） ----------
fn fetch_to(ctx: &Ctx, url: &str, out: &Path, secs: u64) -> i64 {
    // fetch <url> <out> <max_sec> <proxy>，stdout "code ip"
    let (stdout, _) = run_self(
        ctx,
        &["fetch", url, &out.to_string_lossy(), &secs.to_string(), ""],
    );
    stdout
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}
fn sha256_head(path: &Path, n: usize) -> String {
    // r206 自研 sha256, 不再外部 sha256sum。
    crate::archive::sha256_file_hex(path)
        .unwrap_or_default()
        .chars()
        .take(n)
        .collect()
}
fn rules_verify_cmd(ctx: &Ctx) -> i32 {
    let tmp = ctx
        .data
        .join(format!("run/.rules_verify_tmp.{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    if std::fs::create_dir_all(&tmp).is_err() {
        println!("error: cannot create tmpdir");
        return 1;
    }
    let cleanup = |tmp: &Path| {
        let _ = std::fs::remove_dir_all(tmp);
    };
    let src = if ctx.sources().is_file() {
        ctx.sources()
    } else {
        ctx.moddir.join("data/lists/rule_sources.txt")
    };
    let local: HashSet<String> = read_lossy(&ctx.listdir.join("blocklist.txt"))
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.is_empty() && !t.starts_with('#')
        })
        .map(|l| l.to_string())
        .collect();
    let mut cloud: HashSet<String> = HashSet::new();
    let (mut n, mut ok_n, mut raw_lines) = (0usize, 0usize, 0usize);
    let mut sha = String::new();
    for raw in read_lossy(&src).lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.splitn(2, ' ');
        let kind = it.next().unwrap_or("");
        let url = it.next().unwrap_or("").trim();
        if kind != "block" || url.is_empty() {
            continue;
        }
        n += 1;
        let bust = if url.contains('?') {
            format!("{url}&v={}", now())
        } else {
            format!("{url}?v={}", now())
        };
        let dl = tmp.join(format!("dl_{n}"));
        let code = fetch_to(ctx, &bust, &dl, 60);
        if !(200..400).contains(&code) {
            println!("src_{n}_status=fail");
            continue;
        }
        if file_size(&dl) > 8388608 {
            println!("src_{n}_status=too_big");
            continue;
        }
        if file_size(&dl) == 0 {
            println!("src_{n}_status=empty");
            continue;
        }
        ok_n += 1;
        raw_lines += read_lossy(&dl).lines().count();
        if sha.is_empty() {
            sha = sha256_head(&dl, 16);
        }
        let plain = tmp.join(format!("p_{n}"));
        let wild = tmp.join(format!("p_{n}.wild"));
        if crate::parsecmd::parse_rules_file(&dl, &plain, &wild).is_err() {
            println!("error: binary parse-rules unavailable");
            cleanup(&tmp);
            return 1;
        }
        for l in read_lossy(&plain).lines() {
            cloud.insert(l.to_string());
        }
    }
    let mut missing: Vec<&String> = cloud.difference(&local).collect();
    let mut extra: Vec<&String> = local.difference(&cloud).collect();
    missing.sort();
    extra.sort();
    let mut report = format!(
        "at={}\nsources={n}\nsources_ok={ok_n}\ncloud_raw_lines={raw_lines}\ncloud_parsed={}\nlocal={}\nmissing={}\nextra={}\nsha256={sha}\n--- missing（云端有、本地没有）---\n",
        nora_now(),
        cloud.len(),
        local.len(),
        missing.len(),
        extra.len()
    );
    for l in missing.iter().take(10) {
        report.push_str(l);
        report.push('\n');
    }
    report.push_str("--- extra（本地有、云端没有）---\n");
    for l in extra.iter().take(10) {
        report.push_str(l);
        report.push('\n');
    }
    let _ = std::fs::write(ctx.data.join("run/rules_verify.txt"), report);
    println!(
        "verify sources_ok={ok_n}/{n} cloud_raw_lines={raw_lines} cloud_parsed={} local={} missing={} extra={}",
        cloud.len(),
        local.len(),
        missing.len(),
        extra.len()
    );
    cleanup(&tmp);
    0
}
fn json_field(text: &str, key: &str) -> String {
    // 单层对象 k:v 取值（字符串或数字），与 shell grep 口径一致
    let pat = format!("\"{key}\"");
    let Some(i) = text.find(&pat) else {
        return String::new();
    };
    let rest = &text[i + pat.len()..];
    let Some(colon) = rest.find(':') else {
        return String::new();
    };
    let v = rest[colon + 1..].trim_start();
    if let Some(stripped) = v.strip_prefix('"') {
        match stripped.find('"') {
            Some(e) => stripped[..e].to_string(),
            None => String::new(),
        }
    } else {
        v.chars().take_while(|c| c.is_ascii_digit()).collect()
    }
}
fn update_check_cmd(ctx: &Ctx) -> i32 {
    let mp = ctx.moddir.join("module.prop");
    if !mp.is_file() {
        println!("error: module.prop not found");
        return 1;
    }
    let ver = module_prop_kv(ctx, "version").replace(['\r', ' '], "");
    let code_s = module_prop_kv(ctx, "versionCode").replace(['\r', ' '], "");
    let id = module_prop_kv(ctx, "id").replace(['\r', ' '], "");
    let url = module_prop_kv(ctx, "updateJson").replace('\r', "");
    println!(
        "local_version={}",
        if ver.is_empty() { "<missing>" } else { &ver }
    );
    println!(
        "local_versionCode={}",
        if code_s.is_empty() {
            "<missing>"
        } else {
            &code_s
        }
    );
    println!(
        "module_id={}",
        if id.is_empty() { "<missing>" } else { &id }
    );
    println!("updateJson={url}");
    if url.is_empty() {
        println!("result=bad_updatejson（module.prop 里没有 updateJson）");
        return 1;
    }
    if !url.starts_with("https://") {
        println!("result=bad_updatejson（必须是 https 绝对地址）");
        return 1;
    }
    let tmp = ctx
        .data
        .join(format!("run/.update_check.json.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let fetch_url = if url.contains('?') {
        format!("{url}&_={}", now())
    } else {
        format!("{url}?_={}", now())
    };
    let http = fetch_to(ctx, &fetch_url, &tmp, 15);
    println!(
        "http_status={}",
        if http == 0 {
            "000".to_string()
        } else {
            http.to_string()
        }
    );
    if file_size(&tmp) == 0 {
        println!("result=fetch_failed（updateJson 拉不到内容）");
        let _ = std::fs::remove_file(&tmp);
        return 1;
    }
    let text = read_lossy(&tmp);
    let rver = json_field(&text, "version");
    let rcode_s = json_field(&text, "versionCode");
    let rzip = json_field(&text, "zipUrl");
    let rlog = json_field(&text, "changelog");
    let show = |v: &str| {
        if v.is_empty() {
            "<missing>".to_string()
        } else {
            v.to_string()
        }
    };
    println!("remote_version={}", show(&rver));
    println!("remote_versionCode={}", show(&rcode_s));
    println!("remote_zipUrl={}", show(&rzip));
    println!("remote_changelog={}", show(&rlog));
    let mut bad = String::new();
    if rver.is_empty() {
        bad.push_str(" version");
    }
    if rcode_s.is_empty() || !rcode_s.chars().all(|c| c.is_ascii_digit()) {
        bad.push_str(" versionCode");
    }
    if !rzip.starts_with("https://") {
        bad.push_str(" zipUrl");
    }
    if !rlog.starts_with("https://") {
        bad.push_str(" changelog");
    }
    if !bad.is_empty() {
        println!("result=bad_json（以下字段缺失或不是 https 地址:{bad}）");
        let _ = std::fs::remove_file(&tmp);
        return 1;
    }
    // zipUrl 探活（probe 范围请求，不整包下载）
    let (probe_out, _) = run_self(ctx, &["probe", &rzip, "20", ""]);
    let zip_http: i64 = probe_out
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    println!(
        "zipUrl_http_status={}",
        if zip_http == 0 {
            "000".to_string()
        } else {
            zip_http.to_string()
        }
    );
    if !(200..400).contains(&zip_http) {
        println!(
            "result=bad_zipurl（zipUrl 返回 {}，Release 附件可能没上传）",
            if zip_http == 0 {
                "000".to_string()
            } else {
                zip_http.to_string()
            }
        );
        let _ = std::fs::remove_file(&tmp);
        return 1;
    }
    let local_code: i64 = code_s.parse().unwrap_or(0);
    let remote_code: i64 = rcode_s.parse().unwrap_or(0);
    if remote_code > local_code {
        println!("result=update_available（远端 {rver}/{remote_code} > 本地 {ver}/{local_code}）");
    } else if remote_code == local_code {
        println!(
            "result=up_to_date（两边 versionCode 都是 {remote_code}；KSU 只在远端更大时提示，相等就静默）"
        );
    } else {
        println!(
            "result=remote_older（远端 {remote_code} < 本地 {local_code}，管理器永远不会提示）"
        );
    }
    let _ = std::fs::remove_file(&tmp);
    0
}

// ---------- restart-verify（只读验证，不停/不起守护） ----------
fn md5_of(path: &Path) -> String {
    let (out, ok) = run_out("md5sum", &[&path.to_string_lossy()]);
    if !ok {
        return String::new();
    }
    out.split_whitespace().next().unwrap_or("").to_string()
}
fn restart_verify(ctx: &Ctx) -> Result<(), String> {
    // pidfile 可迟到（装规则/等 xtables 锁），最多等 20 秒
    let mut pid: String;
    for i in 0..80 {
        pid = pidfile_pid(ctx);
        if !pid.is_empty() && pid_owned(ctx, &pid) {
            break;
        }
        if i % 8 == 7 {
            let live = daemon_pids(ctx);
            if let Some(first) = live.first() {
                pidfile_repair(ctx, first);
                pid = pidfile_pid(ctx);
                if !pid.is_empty() {
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    pid = pidfile_pid(ctx);
    if pid.is_empty() {
        return Err("no pidfile after start (waited 20s)".into());
    }
    let bin = ctx.bin();
    let want = std::fs::canonicalize(&bin)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| bin.to_string_lossy().into_owned());
    let exe_raw = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let exe = exe_raw
        .strip_suffix(" (deleted)")
        .unwrap_or(&exe_raw)
        .to_string();
    let exe_ok = exe == want
        || exe == bin.to_string_lossy()
        || exe.ends_with("/modules/nora_adblock/nora-adblockd")
        || exe.ends_with("/modules_update/nora_adblock/nora-adblockd")
        || exe.ends_with("/nora_adblock_temproot/nora-adblockd");
    if !exe_ok {
        return Err(format!("exe mismatch: {exe_raw} != {want}"));
    }
    if !Path::new(&format!("/proc/{pid}")).exists() {
        return Err(format!("daemon not alive: pid={pid} exe={exe}"));
    }
    let bv = binary_version(ctx);
    let mv = module_version(ctx);
    let pv = pidfile_version(ctx);
    if bv.is_empty() || pv != bv {
        return Err(format!(
            "pidfile version mismatch: pidfile={pv} binary={bv}"
        ));
    }
    if bv != mv {
        return Err(format!(
            "binary/module version mismatch: binary={bv} module={mv}"
        ));
    }
    let emd5 = md5_of(&PathBuf::from(format!("/proc/{pid}/exe")));
    if !emd5.is_empty() {
        let bmd5 = md5_of(&PathBuf::from(&want));
        if !bmd5.is_empty() && emd5 != bmd5 {
            return Err(format!("exe md5 mismatch: running={emd5} module={bmd5}"));
        }
    }
    let _ = std::fs::remove_file(ctx.data.join("run/restart.note"));
    if cfg_get_or(ctx, "LOGGING", "1") == "0" {
        return Ok(());
    }
    // started 行只是旁证（装 15 万规则可超 30s），等不到不判失败
    let wait: i64 = cfg_get_or(ctx, "RESTART_LOG_WAIT", "120")
        .parse()
        .unwrap_or(120);
    for _ in 0..wait.max(0) {
        let rv = latest_started_version(ctx);
        if !rv.is_empty() && rv == bv {
            return Ok(());
        }
        if !Path::new(&format!("/proc/{pid}")).exists() {
            return Err(format!("daemon died during verify: pid={pid} log={rv}"));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let rv = latest_started_version(ctx);
    eprintln!(
        "restart ok (log late): started line not written after {wait}s but pid={pid} alive, exe={exe}, binary={bv} module={mv} pidfile={pv}, log_version={}",
        if rv.is_empty() { "<none>" } else { &rv }
    );
    let _ = std::fs::write(
        ctx.data.join("run/restart.note"),
        format!(
            "log late: started line missing after {wait}s; pid={pid} alive, exe+versions ok, log_version={}\n",
            if rv.is_empty() { "<none>" } else { &rv }
        ),
    );
    Ok(())
}
fn restart_verify_cmd(ctx: &Ctx) -> i32 {
    match restart_verify(ctx) {
        Ok(()) => {
            println!("verify_rc=0");
            0
        }
        Err(e) => {
            println!("{e}");
            println!("verify_rc=1");
            1
        }
    }
}

// ---------- domain-check ----------
fn domain_scan(path: &Path, label: &str, d: &str) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    for (i, raw) in read_lossy(path).lines().enumerate() {
        let mut line = raw.to_ascii_lowercase();
        if let Some(p) = line.find('#') {
            line.truncate(p);
        }
        let mut line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        if let Some(r) = line.strip_prefix("@@||") {
            line = r.to_string();
        } else if let Some(r) = line.strip_prefix("||") {
            line = r.to_string();
        }
        if let Some(p) = line.find('^') {
            line.truncate(p);
        }
        if let Some(p) = line.find('$') {
            line.truncate(p);
        }
        if line.ends_with('.') {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }
        let hit = if line.contains('*') {
            glob_match(&line, d)
        } else {
            let l = line.strip_prefix('.').unwrap_or(&line);
            l == d
                || (l.len() < d.len()
                    && d.ends_with(l)
                    && d.as_bytes()[d.len() - l.len() - 1] == b'.')
        };
        if hit {
            return Some(format!(
                "matched_layer={label}\nmatched_line={}\nmatched_rule={raw}\n",
                i + 1
            ));
        }
    }
    None
}
fn domain_check_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let mut d = args
        .first()
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if let Some(pos) = d.find("://") {
        d = d[pos + 3..].to_string();
    }
    if let Some(pos) = d.find('/') {
        d.truncate(pos);
    }
    d = d.chars().filter(|c| !matches!(c, ' ' | '\r')).collect();
    while d.ends_with('.') {
        d.pop();
    }
    if d.is_empty() {
        println!("error: 用法: adblock.sh domain-check <域名>");
        return 1;
    }
    println!("domain={d}");
    println!(
        "daemon={}",
        if is_running(ctx) {
            "running"
        } else {
            "stopped"
        }
    );
    let layers: Vec<(PathBuf, &str, &str)> = vec![
        (ctx.data.join("lists/user_whitelist.txt"), "我的放行", "allow"),
        (ctx.data.join("lists/safety_whitelist.txt"), "安全白名单", "allow"),
        (
            ctx.listdir.join("allow_wildcard.txt"),
            "云端放行通配",
            "allow",
        ),
        (ctx.data.join("lists/user_blocklist.txt"), "我的拦截", "block"),
        (ctx.listdir.join("whitelist.txt"), "云端放行", "allow"),
        (
            ctx.listdir.join("block_wildcard.txt"),
            "云端拦截通配",
            "block",
        ),
        (ctx.listdir.join("blocklist.txt"), "云端拦截", "block"),
        (ctx.data.join("lists/doh_hosts.txt"), "DoH端点表", "block"),
    ];
    let mut verdict = "allow";
    let mut hit = false;
    for (path, label, v) in &layers {
        if let Some(r) = domain_scan(path, label, &d) {
            print_out(&r);
            verdict = v;
            hit = true;
            break;
        }
    }
    if !hit {
        println!("matched_layer=none（没有名单命中）");
    }
    println!("verdict={verdict}");
    if verdict == "allow" {
        println!("hint=放行；若仍打不开，问题不在域名名单（查代理 / DNS / 应用缓存）");
    } else {
        println!("hint=被拦截。放行请 adblock.sh allow {d}（守护热重载，无需重启）");
    }
    println!(
        "blocklist={} whitelist={} safety={}",
        count_domains(&ctx.listdir.join("blocklist.txt")),
        count_domains(&ctx.listdir.join("whitelist.txt")),
        count_domains(&ctx.data.join("lists/safety_whitelist.txt"))
    );
    0
}

// ---------- panel-probe / panel-doctor / panel-log-tail / panel-log / panel-timing ----------
fn fmt_mtime(p: &Path) -> String {
    match mtime(p).and_then(|t| t.duration_since(UNIX_EPOCH).ok()) {
        Some(d) => crate::tz::format_local(d.as_secs() as i64),
        None => "?".into(),
    }
}
fn panel_probe_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let msg: String = args
        .first()
        .cloned()
        .unwrap_or_else(|| "?".into())
        .chars()
        .filter(|c| *c != '\r')
        .take(200)
        .collect();
    let idx = ctx.moddir.join("webroot/index.html");
    let bytes = if idx.is_file() {
        file_size(&idx).to_string()
    } else {
        "?".into()
    };
    let mut sha = sha256_head(&idx, 64);
    if sha.is_empty() {
        sha = md5_of(&idx);
    }
    if sha.is_empty() {
        sha = "?".into();
    }
    let mt = fmt_mtime(&idx);
    append_file(
        &ctx.data.join("log/panel.log"),
        &format!(
            "{} panel-probe build=1.4.2-fix54 msg={msg} index_bytes={bytes} index_sha={sha} index_mtime={mt}\n",
            nora_now()
        ),
    );
    println!(
        "probe-ok build=1.4.2-fix54 msg={msg} index_bytes={bytes} index_sha={sha} index_mtime={mt}"
    );
    0
}
fn count_occurrences(text: &str, needle: &str) -> usize {
    text.lines().filter(|l| l.contains(needle)).count()
}
fn panel_doctor_cmd(ctx: &Ctx) -> i32 {
    println!("build=1.4.2-fix54");
    println!("data={}", ctx.data.display());
    for f in [
        "nora-adblockd",
        "webroot/index.html",
        "module.prop",
        "service.sh",
    ] {
        let p = ctx.moddir.join(f);
        if p.is_file() {
            println!("{f} bytes={} mtime={}", file_size(&p), fmt_mtime(&p));
        } else {
            println!("{f} MISSING");
        }
    }
    let panel_log = ctx.data.join("log/panel.log");
    if panel_log.is_file() {
        println!("panel_log=lines={}", read_lossy(&panel_log).lines().count());
    } else {
        println!("panel_log=missing（前端一次都没跑过 exec）");
    }
    println!("--- 校验和 ---");
    for f in ["webroot/index.html", "nora-adblockd"] {
        let p = ctx.moddir.join(f);
        if p.is_file() {
            let mut h = sha256_head(&p, 64);
            if h.is_empty() {
                h = md5_of(&p);
            }
            println!("{f} bytes={} sha256={h}", file_size(&p));
        } else {
            println!("{f} MISSING");
        }
    }
    println!("--- index.html 特征 ---");
    let idx_text = read_lossy(&ctx.moddir.join("webroot/index.html"));
    for k in [
        "panel-data",
        "panel-log-tail",
        "splitSections",
        "probeTag",
        "ksu.exec",
    ] {
        println!("{k}={}", count_occurrences(&idx_text, k));
    }
    println!("--- 入口特征 ---");
    let sh_text = read_lossy(&ctx.moddir.join("service.sh"));
    for k in [
        "panel-data args=",
        "panel-log-tail)",
        "panel-probe)",
        "panel-doctor)",
    ] {
        println!("{k}={}", count_occurrences(&sh_text, k));
    }
    println!("--- panel.log 尾部 ---");
    if panel_log.is_file() {
        print_out(&tail_lines(&panel_log, 10));
    } else {
        println!("(no panel.log)");
    }
    println!("--- 同名页面副本 ---");
    // find /data/adb/modules -maxdepth 3 -name index.html | head -10
    fn walk(dir: &Path, depth: usize, out: &mut Vec<String>) {
        if depth > 3 || out.len() >= 10 {
            return;
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, depth + 1, out);
                } else if e.file_name() == "index.html" {
                    out.push(p.to_string_lossy().into_owned());
                    if out.len() >= 10 {
                        return;
                    }
                }
            }
        }
    }
    let mut found = Vec::new();
    walk(Path::new("/data/adb/modules"), 1, &mut found);
    for f in found {
        println!("{f}");
    }
    0
}
fn panel_log_tail_cmd(ctx: &Ctx) -> i32 {
    let p = ctx.data.join("log/panel.log");
    if p.is_file() {
        println!(
            "path={} lines={}",
            p.display(),
            read_lossy(&p).lines().count()
        );
        print_out(&tail_lines(&p, 30));
    } else {
        println!("path={} lines=0", p.display());
        println!("(panel.log 还没有内容：面板还没触发过 panel-data，或 DATA 路径不对)");
    }
    0
}
fn panel_log_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let msg = args
        .first()
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(empty)".into());
    let p = ctx.data.join("log/panel.log");
    append_file(&p, &format!("{} {msg}\n", nora_now()));
    let text = read_lossy(&p);
    if text.lines().count() > 400 {
        let _ = crate::util::write_file_atomic(&p, tail_lines(&p, 200).as_bytes());
    }
    println!("ok");
    0
}
fn panel_timing_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let p = ctx.data.join("log/panel_perf.log");
    let arg = args.first().cloned().unwrap_or_default();
    if arg == "show" || arg.is_empty() {
        if p.is_file() {
            print_out(&tail_lines(&p, 20));
        } else {
            println!("none");
        }
        return 0;
    }
    let stamp = crate::tz::format_local(now());
    let short = stamp.get(5..).unwrap_or(&stamp).to_string(); // MM-DD HH:MM:SS
    append_file(&p, &format!("{short} {arg}\n"));
    if read_lossy(&p).lines().count() > 200 {
        let _ = crate::util::write_file_atomic(&p, tail_lines(&p, 200).as_bytes());
    }
    println!("ok");
    0
}

// ---------- ecom-guard（抖音电商保险丝，内化 ecom-guard.sh 逻辑） ----------
// r207: 补字节共享域 (amemv/douyinvod/douyinpic/byteimg/pstatp/
// zijieapi), 名单里整片拦这些域会误杀抖音正常流量; 广告子域
// 由 ECOM_KEEP 优先保留 (log.zijieapi.com 等), 不受影响。
const ECOM_BASES: [&str; 27] = [
    "douyin.com",
    "douyinec.com",
    "ecombdapi.com",
    "ecombdimg.com",
    "ecombdstatic.com",
    "douyinstatic.com",
    "douyincdn.com",
    "jinritemai.com",
    "douyinpay.com",
    "bytedancepay.com",
    "bytedance.com",
    "snssdk.com",
    "amemv.com",
    "douyinvod.com",
    "douyinpic.com",
    "byteimg.com",
    "pstatp.com",
    "zijieapi.com",
    // r212: 诊断1513 vc-brain/vc-mirror/vc-hole.ndcpp.com
    // 视频云信令整片被拦 + bytelink CNAME 到 byte008 连坐。
    // 内容/信令域整片剔除, KEEP 广告子域仍优先保留。
    "ndcpp.com",
    "ndcimgs.com",
    "iesdouyin.com",
    "toutiaoimg.com",
    "toutiaovod.com",
    "toutiaoapi.com",
    "bytedanceapi.com",
    "volces.com",
    "byte008.com",
];
const ECOM_KEEP: [&str; 11] = [
    "*.ad.douyin.com",
    "*.ad.ecombdimg.com",
    "*.pangolin-sdk-toutiao.com",
    "*.pangolin-sdk-toutiao1.com",
    "*.pangolin-sdk-toutiao-b.com",
    "*.pglstatp-toutiao.com",
    "*.gromore.pangolin-sdk-toutiao.com",
    "*.log.zijieapi.com",
    "*.mssdk.volces.com",
    "*.mssdk-bu.bytedance.com",
    "*.apmplus.volces.com",
];
const ECOM_ALLOW: [&str; 36] = [
    "ecomuser.snssdk.com",
    "ecom-normal-m.ecombdapi.com",
    "ecom3-normal-m-hj.ecombdapi.com",
    "ecom3-normal-hl.ecombdapi.com",
    "ecom5-normal-m-hj.ecombdapi.com",
    "ecset5-core-m-hj.ecombdapi.com",
    "growth5-normal-m-hj.ecombdapi.com",
    "p26-item.ecombdimg.com",
    "p3-cm-sign.ecombdimg.com",
    "mall.douyin.com",
    "ec.douyin.com",
    "life.douyin.com",
    "order.douyin.com",
    "pay.douyin.com",
    "douyinpay.com",
    "sso.douyin.com",
    "login.douyin.com",
    "sso.bytedance.com",
    "passport.bytedance.com",
    "pay.bytedance.com",
    "ecom5-normal-lq.ecombdapi.com",
    "ecom5-normal-xh.ecombdapi.com",
    "ecom5-normal-lf.ecombdapi.com",
    "stark-gate.zijieapi.com",
    "verify-hj.zijieapi.com",
    "scc.bytedance.com",
    "pitaya.bytedance.com",
    "frontier.snssdk.com",
    // r207: 抖音主 API/直播域明确放行。
    "api.amemv.com",
    "aweme.snssdk.com",
    "webcast.amemv.com",
    // r211: 诊断1437 抖音评论无网络。vcs-hj.zijieapi.com
    // 评论时段反复被拦 (通配 *vcs*zijieapi*com* 绕过剔除,
    // 见 ecom_filter_line); vc-gate/lf*-vccdn.ndcpp.com
    // 同期域名层被拦 (ndcpp 整域在云黑名单, r210 只免 IP
    // 层)。只放行实测这几个业务主机, ndcpp 其余
    // (vc-brain/vc-mirror 等) 与 log/ads/mssdk 照拦。
    "vcs-hj.zijieapi.com",
    "vc-gate.ndcpp.com",
    "lf3-vccdn.ndcpp.com",
    "lf6-vccdn.ndcpp.com",
    "lf9-vccdn.ndcpp.com",
];
// r208: 酷安发帖/点赞报「网络环境可能异常, 请关闭去广告…」。
// 只放行检测相关域: 酷安自身业务 (自营广告与业务同域, 云白
// 本就整域放行, 这里本地兜底防云白缺失/被覆盖)、风控验证/
// 推送/一键登录、广告 SDK 的配置握手域 (穿山甲 TNC 配置、
// 优量汇 sdk 配置、Bugly/百川启动依赖)。广告投放域
// (api-access.pangolin-*, mi.gdt.qq.com, adx*.anythinktech,
// adservice.sigmob.cn, e.kuaishou.com 等) 不在表内, 照拦;
// COOLAPK_KEEP_BLOCK 再钉一层通配保拦, 防云名单误删后漏拦。
const COOLAPK_ALLOW: [&str; 29] = [
    "coolapk.com",
    "coolapkmarket.com",
    // 网易易盾风控验证 / 数美风控 (发帖校验走这里)
    "dun.163.com",
    "cstaticdun.126.net",
    "shuzilm.cn",
    // 推送 / 一键登录
    "tpns.tencent.com",
    "cmpassport.com",
    "e.189.cn",
    // 穿山甲 TNC 配置握手 (只配置, 不投放)
    "tnc0-aliec2.zijieapi.com",
    "tnc0-alisc1.zijieapi.com",
    "tnc0-bjlgy.zijieapi.com",
    "tnc11-bjlgy.zijieapi.com",
    "tnc3-aliec1.zijieapi.com",
    "tnc3-aliec2.zijieapi.com",
    "tnc3-aliec2.snssdk.com",
    "tnc3-aliec2.toutiaoapi.com",
    "tnc3-alisc1.snssdk.com",
    "tnc3-alisc1.toutiaoapi.com",
    "tnc3-bjlgy.snssdk.com",
    "tnc3-bjlgy.toutiaoapi.com",
    "tnc16-alisg.isnssdk.com",
    "tnc16-useast1a.isnssdk.com",
    // 优量汇 SDK 配置 / Bugly / 百川启动依赖
    "sdk.e.qq.com",
    "android.bugly.qq.com",
    "baichuan-sdk.alicdn.com",
    // QQ 登录/分享静态资源
    "i.gtimg.cn",
    "qzonestyle.gtimg.cn",
    // 友盟统计握手 (非广告投放)
    "umengacs.m.taobao.com",
    "umengjmacs.m.taobao.com",
];
const COOLAPK_KEEP_BLOCK: [&str; 10] = [
    "*.api-access.pangolin-sdk-toutiao.com",
    "*.api-access.pangolin-sdk-toutiao1.com",
    "*.api-access.pangolin-sdk-toutiao-b.com",
    "*.gromore.pangolin-sdk-toutiao.com",
    "*.mi.gdt.qq.com",
    "*.v2mi.gdt.qq.com",
    "*.win.gdt.qq.com",
    "*.adx.anythinktech.com",
    "*.adservice.sigmob.cn",
    "*.e.kuaishou.com",
];
/// POSIX cksum CRC（与 toybox/GNU cksum 同值，stamp 与 shell 版互认）。
fn posix_cksum(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut crc = (i as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04c1_1db7
            } else {
                crc << 1
            };
        }
        *slot = crc;
    }
    let mut crc = 0u32;
    for &b in data {
        crc = (crc << 8) ^ table[(((crc >> 24) as u8) ^ b) as usize];
    }
    let mut len = data.len() as u64;
    while len > 0 {
        let b = (len & 0xff) as u8;
        crc = (crc << 8) ^ table[(((crc >> 24) as u8) ^ b) as usize];
        len >>= 8;
    }
    !crc
}
fn cksum_line(path: &Path) -> String {
    // cksum 输出 "<crc> <bytes> <path>"；文件缺失时 shell 版无此行
    if !path.is_file() {
        return String::new();
    }
    let data = read_bytes(path);
    format!("{} {} {}\n", posix_cksum(&data), data.len(), path.display())
}
fn ecom_guard_hash(listdir: &Path) -> String {
    // r212: ECOM/COOLAPK 表变更须换种子, 否则名单未变时
    // hash 跳过, 新放行/剔除永不落盘。
    let mut inner = String::from("r212\n");
    for f in ["blocklist.txt", "block_wildcard.txt", "whitelist.txt"] {
        inner.push_str(&cksum_line(&listdir.join(f)));
    }
    let bytes = inner.as_bytes();
    format!("{}-{}", posix_cksum(bytes), bytes.len())
}
fn ecom_filter_line(raw: &str) -> bool {
    // 返回 true=保留
    let h0 = raw.to_ascii_lowercase();
    let h = h0.trim_matches(|c| c == ' ' || c == '\t');
    if h.starts_with('#') {
        return true;
    }
    let h = h.strip_prefix("*.").unwrap_or(h);
    let h = h.strip_prefix('.').unwrap_or(h);
    if h.is_empty() {
        return true;
    }
    let keep: HashSet<&str> = ECOM_KEEP
        .iter()
        .map(|k| k.strip_prefix("*.").unwrap_or(k))
        .collect();
    // KEEP：等于 keep 域或其子域优先保留
    let mut s = h;
    loop {
        if keep.contains(s) {
            return true;
        }
        match s.find('.') {
            Some(dot) => s = &s[dot + 1..],
            None => break,
        }
    }
    if h.contains('*') {
        let core: String = h.chars().filter(|c| *c != '*').collect();
        if core.len() >= 6 {
            for b in ECOM_BASES {
                if core.contains(b) || b.contains(&core) {
                    return false;
                }
            }
        }
        // r211: 通配用 * 代替点号绕过上面的子串检查, 如云
        // 名单 *vcs*zijieapi*com* 去 * 后是 vcszijieapicom,
        // 不含 zijieapi.com, 于是漏过剔除、抖音评论域
        // vcs-hj.zijieapi.com 被拦 (诊断1437)。两侧同去
        // 点号再比; KEEP 广告形态 (*log*zijieapi*com* 等)
        // 先认, 保拦不误剔。
        let core_nd: String = core.chars().filter(|c| *c != '.').collect();
        let keep_hit = ECOM_KEEP.iter().any(|k| {
            let k_nd: String = k
                .strip_prefix("*.")
                .unwrap_or(k)
                .chars()
                .filter(|c| *c != '.')
                .collect();
            core_nd.contains(&k_nd)
        });
        if !keep_hit
            && ECOM_BASES
                .iter()
                .any(|b| core_nd.contains(&b.replace('.', "")))
        {
            return false;
        }
    }
    let mut s = h;
    loop {
        if ECOM_BASES.contains(&s) {
            return false;
        }
        match s.find('.') {
            Some(dot) => s = &s[dot + 1..],
            None => break,
        }
    }
    true
}
fn append_unique(path: &Path, entries: &[&str]) -> Option<usize> {
    if !path.is_file() {
        let _ = std::fs::write(path, "");
    }
    let text = read_lossy(path);
    let before = text.lines().count();
    let mut seen: HashSet<String> = text.lines().map(|l| l.to_string()).collect();
    let mut out = text.clone();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    let mut added = 0usize;
    for e in entries {
        if !e.is_empty() && seen.insert(e.to_string()) {
            out.push_str(e);
            out.push('\n');
            added += 1;
        }
    }
    let _ = before;
    if added > 0 {
        crate::util::write_file_atomic(path, out.as_bytes()).ok()?;
    }
    Some(added)
}
/// ecom-guard 位置参数覆盖：调用方（watchdog/cloud self-exec 或
/// 旧 ecom-guard.sh 薄壳）传 [LISTDIR] [DATA] 时以参数为准，
/// 缺省走 env 推导的 ctx。名单在 listdir，锁/stamp 在 data。
fn ecom_ctx(ctx: &Ctx, args: &[String]) -> Ctx {
    Ctx {
        moddir: ctx.moddir.clone(),
        data: args
            .get(1)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| ctx.data.clone()),
        listdir: args
            .first()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| ctx.listdir.clone()),
    }
}
fn ecom_guard_cmd(ctx: &Ctx, args: &[String]) -> i32 {
    let owned = ecom_ctx(ctx, args);
    let ctx = &owned;
    let listdir = &ctx.listdir;
    let lockdir = &ctx.data;
    if !listdir.is_dir() {
        println!(
            "{} ecom-guard: FAIL 数据目录不存在 {}",
            nora_now(),
            listdir.display()
        );
        println!("hint=执行 adblock.sh restart 让守护重读名单");
        return 1;
    }
    // mkdir 锁，owner=pid-token；锁主已死或龄>600s 回收
    let lock = lockdir.join("run/.ecom-guard.lock");
    let token = format!("{}-{}", std::process::id(), rand_token());
    let try_lock = |lock: &Path, token: &str| -> bool {
        if std::fs::create_dir(lock).is_ok() {
            let _ = std::fs::write(lock.join("owner"), format!("{token}\n"));
            true
        } else {
            false
        }
    };
    if !try_lock(&lock, &token) {
        let owner = read_lossy(&lock.join("owner"));
        let opid: i64 = owner
            .split('-')
            .next()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let age = now()
            - mtime(&lock)
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
        let dead = opid <= 0 || !Path::new(&format!("/proc/{opid}")).exists();
        if age > 600 || dead {
            let _ = std::fs::remove_dir_all(&lock);
            if !try_lock(&lock, &token) {
                println!("{} ecom-guard: SKIP 另一实例在跑", nora_now());
                println!("hint=执行 adblock.sh restart 让守护重读名单");
                return 0;
            }
        } else {
            println!("{} ecom-guard: SKIP 另一实例在跑 (pid={opid})", nora_now());
            println!("hint=执行 adblock.sh restart 让守护重读名单");
            return 0;
        }
    }
    let rc = ecom_guard_inner(ctx);
    if read_lossy(&lock.join("owner")).trim() == token {
        let _ = std::fs::remove_dir_all(&lock);
    }
    println!("hint=执行 adblock.sh restart 让守护重读名单");
    rc
}
fn ecom_guard_inner(ctx: &Ctx) -> i32 {
    let listdir = &ctx.listdir;
    let stamp = ctx.data.join("run/.ecom-guard.stamp");
    if listdir.join("blocklist.txt").is_file() && stamp.is_file() {
        let cur = ecom_guard_hash(listdir);
        let old = read_lossy(&stamp).trim().to_string();
        if !cur.is_empty() && cur == old {
            println!(
                "{} ecom-guard: pruned=0 allowed_added=0 fail=0 skipped=hash (输入未变，跳过全表扫)",
                nora_now()
            );
            return 0;
        }
    }
    // 清旧 .bak（r105 数据目录不留备份）
    if let Ok(rd) = std::fs::read_dir(listdir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.ends_with(".bak") || name.contains(".guard.bak.") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let (mut pruned, mut fail) = (0i64, 0i32);
    for f in ["blocklist.txt", "block_wildcard.txt"] {
        let path = listdir.join(f);
        if !path.is_file() {
            if f == "blocklist.txt" {
                fail = 1;
            }
            continue;
        }
        let text = read_lossy(&path);
        let before = text.lines().count() as i64;
        if before <= 0 {
            println!("{} ecom-guard: SKIP {f} (empty source)", nora_now());
            if f == "blocklist.txt" {
                fail = 1;
            }
            continue;
        }
        let mut out = String::new();
        for line in text.lines() {
            if ecom_filter_line(line) {
                out.push_str(line);
                out.push('\n');
            }
        }
        let after = out.lines().count() as i64;
        if after <= 0 || after > before {
            println!(
                "{} ecom-guard: SKIP {f} (rc=0 before={before} after={after}) 保留原文件",
                nora_now()
            );
            fail = 1;
            continue;
        }
        if out != text {
            if crate::util::write_file_atomic(&path, out.as_bytes()).is_ok() {
                pruned += before - after;
            } else {
                fail = 1;
            }
        }
    }
    for f in ["block_wildcard.txt", "whitelist.txt"] {
        let p = listdir.join(f);
        if !p.is_file() {
            let _ = std::fs::write(&p, "");
        }
    }
    if append_unique(&listdir.join("block_wildcard.txt"), &ECOM_KEEP).is_none() {
        fail = 1;
    }
    // r208: 酷安广告投放域保拦通配 (与 ECOM_KEEP 同机制)。
    if append_unique(&listdir.join("block_wildcard.txt"), &COOLAPK_KEEP_BLOCK).is_none() {
        fail = 1;
    }
    let mut allow_all: Vec<&str> = ECOM_ALLOW.to_vec();
    allow_all.extend_from_slice(&COOLAPK_ALLOW);
    let added = append_unique(&listdir.join("whitelist.txt"), &allow_all);
    if added.is_none() {
        fail = 1;
    }
    let added = added.unwrap_or(0);
    if fail == 0 {
        let _ = crate::util::write_file_atomic(
            &stamp,
            format!("{}\n", ecom_guard_hash(listdir)).as_bytes(),
        );
    }
    println!(
        "{} ecom-guard: pruned={pruned} allowed_added={added} fail={fail} (抖音商城/订单/支付)",
        nora_now()
    );
    fail
}

// ---------- dispatch ----------
pub fn legacy_cmd(mode: &str, args: &[String]) -> i32 {
    // 管道下游提前关闭（| head）时按 shell 语义静默死于 SIGPIPE，
    // 不让 println! 破管 panic 成 101。
    unsafe { crate::sys::signal(crate::sys::SIGPIPE, 0) };
    let ctx = Ctx::new();
    let _ = std::fs::create_dir_all(&ctx.data);
    match mode {
        "dot-precheck" => dot_precheck(&ctx),
        "doh-check" => doh_check(&ctx),
        "doh-watch" => doh_watch(&ctx, args),
        "get-doh" => cat_file(&ctx.data.join("lists/doh_hosts.txt")),
        "status" => status_cmd(&ctx),
        "status-fast" => status_fast_cmd(&ctx),
        "counts-rebuild" => {
            counts_rebuild(&ctx);
            println!("ok");
            0
        }
        "counts" => counts_cmd(&ctx),
        "top" => top_cmd(&ctx, args),
        "recent" => recent_cmd(&ctx, args),
        "log" => log_cmd(&ctx, args),
        "conn-log" => conn_log_cmd(&ctx, args),
        "get-userwhite" => cat_file(&ctx.data.join("lists/user_whitelist.txt")),
        "get-userblock" => cat_file(&ctx.data.join("lists/user_blocklist.txt")),
        "save-userwhite" => save_user_list(
            &ctx,
            "white",
            args.first().map(|s| s.as_str()).unwrap_or(""),
        ),
        "save-userblock" => save_user_list(
            &ctx,
            "block",
            args.first().map(|s| s.as_str()).unwrap_or(""),
        ),
        "get-sources" => get_sources(&ctx),
        "custom-sources-list" | "custom-sources-add" | "custom-sources-del" => {
            crate::cloud::custom_sources_cmd(mode, args)
        }
        "save-sources" => save_sources(&ctx, args.first().map(|s| s.as_str()).unwrap_or("")),
        "sources-status" => sources_status(&ctx),
        "rules-verify" => rules_verify_cmd(&ctx),
        "update-check" => update_check_cmd(&ctx),
        "daemon-state" => daemon_state_cmd(&ctx),
        "root-mode" => root_mode_cmd(&ctx),
        "dot-source" => dot_source_cmd(&ctx),
        "restart-verify" => restart_verify_cmd(&ctx),
        "boot" => boot_cmd(&ctx),
        "top-apps" => top_apps(&ctx, args),
        "app-list" => app_list_cmd(&ctx),
        "app-rule" => app_rule_cmd(&ctx, args),
        "night-tick" => night_tick_cmd(&ctx),
        "wifi-captive-tick" => wifi_captive_tick_cmd(&ctx),
        "private-dns-auto-tick" => private_dns_tick_cmd(&ctx),
        "get-observe" => get_observe(&ctx),
        "panel-probe" => panel_probe_cmd(&ctx, args),
        "panel-doctor" => panel_doctor_cmd(&ctx),
        "panel-log-tail" => panel_log_tail_cmd(&ctx),
        "panel-log" => panel_log_cmd(&ctx, args),
        "panel-timing" => panel_timing_cmd(&ctx, args),
        "domain-check" => domain_check_cmd(&ctx, args),
        "ecom-guard" => ecom_guard_cmd(&ctx, args),
        "lists-ensure" => lists_ensure_cmd(&ctx),
        "status-slow-refresh" => crate::panel::panel_slow_refresh_cmd(args),
        _ => {
            eprintln!("error: unknown command: {mode}");
            1
        }
    }
}

#[cfg(test)]
mod legacy_tests {
    use super::*;

    fn tmp_ctx(tag: &str) -> Ctx {
        let base =
            std::env::temp_dir().join(format!("nora-legacy-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let moddir = base.join("mod");
        let data = moddir.join("data");
        crate::paths::ensure_layout(&data);
        Ctx {
            listdir: data.join("lists"),
            moddir,
            data,
        }
    }

    #[test]
    fn ecom_ctx_positional_override() {
        let ctx = tmp_ctx("ecom-ctx");
        // 无参：env 推导口径不变
        let c = ecom_ctx(&ctx, &[]);
        assert_eq!(c.listdir, ctx.listdir);
        assert_eq!(c.data, ctx.data);
        // [LISTDIR] [DATA] 位置参数为准（watchdog/cloud self-exec）
        let c = ecom_ctx(
            &ctx,
            &["/x/list".to_string(), "/x/data".to_string()],
        );
        assert_eq!(c.listdir, PathBuf::from("/x/list"));
        assert_eq!(c.data, PathBuf::from("/x/data"));
        // 空串参数不覆盖
        let c = ecom_ctx(&ctx, &["".to_string(), "".to_string()]);
        assert_eq!(c.listdir, ctx.listdir);
        assert_eq!(c.data, ctx.data);
    }

    #[test]
    fn validate_list_normalizes_and_rejects() {
        let ok = validate_list(
            "white",
            "# c\n@@||Ads.Example.COM^\n||tracker.example.net$important\n0.0.0.0 hosts.example.org\n",
        )
        .unwrap();
        assert_eq!(
            ok,
            "ads.example.com\ntracker.example.net\nhosts.example.org\n"
        );
        // block 名单含 @@ 例外行必须拒绝
        assert!(validate_list("block", "@@||ads.example.com^\n").is_none());
        assert!(validate_list("white", "not a domain!!\n").is_none());
        assert!(validate_list("white", "singlelabel\n").is_none());
        assert_eq!(validate_list("white", "").unwrap(), "");
    }

    #[test]
    fn glob_and_in_list() {
        assert!(glob_match("*.example.com", "a.example.com"));
        assert!(!glob_match("*.example.com", "example.com"));
        assert!(glob_match("a?c.example.com", "abc.example.com"));
    }

    #[test]
    fn posix_cksum_known_values() {
        // 与 GNU/toybox cksum 实测一致
        assert_eq!(posix_cksum(b""), 4294967295);
        assert_eq!(posix_cksum(b"abc"), 1219131554);
        assert_eq!(posix_cksum(b"123456789"), 930766865);
    }

    #[test]
    fn ecom_filter_keeps_ad_subdomains() {
        assert!(!ecom_filter_line("douyin.com"));
        assert!(!ecom_filter_line("mall.douyin.com"));
        assert!(!ecom_filter_line("*.douyin.com"));
        assert!(ecom_filter_line("ad.douyin.com"));
        assert!(ecom_filter_line("x.ad.douyin.com"));
        assert!(ecom_filter_line("*.ad.douyin.com"));
        assert!(ecom_filter_line("example.com"));
        assert!(ecom_filter_line("# comment"));
        assert!(!ecom_filter_line("*ecombdapi*"));
        // r207: 字节共享域整片行剔除 (含子域/通配), KEEP 广告
        // 子域仍优先保留。
        for d in [
            "amemv.com", "api.amemv.com", "*.amemv.com",
            "v.douyinvod.com", "p.douyinpic.com", "p3.byteimg.com",
            "s3.pstatp.com", "stark-gate.zijieapi.com",
        ] {
            assert!(!ecom_filter_line(d), "{d}");
        }
        assert!(ecom_filter_line("log.zijieapi.com"));
        assert!(ecom_filter_line("x.log.zijieapi.com"));
        assert!(ecom_filter_line("*.log.zijieapi.com"));
        assert!(ecom_filter_line("mssdk.volces.com"));
        // r211: * 代替点号的通配不得绕过剔除; KEEP 形态保拦。
        assert!(!ecom_filter_line("*vcs*zijieapi*com*"));
        assert!(!ecom_filter_line("*vcs*douyin*com*"));
        assert!(ecom_filter_line("*log*zijieapi*com*"));
        assert!(ecom_filter_line("*ad*douyin*com*"));
        for d in [
            "vcs-hj.zijieapi.com", "vc-gate.ndcpp.com",
            "lf3-vccdn.ndcpp.com", "lf6-vccdn.ndcpp.com",
            "lf9-vccdn.ndcpp.com",
        ] {
            assert!(ECOM_ALLOW.contains(&d), "{d}");
        }
        for d in ["log.zijieapi.com", "ads.zijieapi.com"] {
            assert!(!ECOM_ALLOW.contains(&d), "{d}");
        }
        assert!(ecom_filter_line("apmplus.volces.com"));
        // r212: ndcpp 信令/byte008 GTM 整片剔除。
        for d in ["vc-brain.ndcpp.com", "vc-mirror-v6.ndcpp.com",
                  "vc-new-hole.ndcpp.com", "x.gtm.byte008.com",
                  "p3.ndcimgs.com", "api.toutiaoapi.com"] {
            assert!(!ecom_filter_line(d), "{d}");
        }
        // r207 放行表含抖音主 API/直播域。
        for d in ["api.amemv.com", "aweme.snssdk.com", "webcast.amemv.com"] {
            assert!(ECOM_ALLOW.contains(&d), "{d}");
        }
    }

    #[test]
    fn coolapk_allow_detection_only_ads_still_blocked() {
        // r208: 检测/握手域在放行表, 广告投放域不在且保拦。
        for d in [
            "coolapk.com", "coolapkmarket.com", "dun.163.com",
            "tnc3-aliec2.zijieapi.com", "sdk.e.qq.com",
        ] {
            assert!(COOLAPK_ALLOW.contains(&d), "{d}");
        }
        for d in [
            "api-access.pangolin-sdk-toutiao.com", "mi.gdt.qq.com",
            "adx.anythinktech.com", "adservice.sigmob.cn",
            "e.kuaishou.com", "pangolin-sdk-toutiao.com", "gdt.qq.com",
        ] {
            assert!(!COOLAPK_ALLOW.contains(&d), "{d}");
        }
        assert!(COOLAPK_KEEP_BLOCK
            .contains(&"*.api-access.pangolin-sdk-toutiao.com"));
        assert!(COOLAPK_KEEP_BLOCK.contains(&"*.mi.gdt.qq.com"));
    }

    #[test]
    fn sources_validation() {
        assert!(valid_sources(
            "block https://a.example.com/b.txt\nmirror block https://b.example.com/b.txt jsdelivr\n"
        ));
        assert!(!valid_sources(
            "mirror block https://b.example.com/b.txt jsdelivr\n"
        ));
        assert!(!valid_sources("block http://a.example.com/b.txt\n"));
        assert!(!valid_sources("block https://a.example.com/b.txt extra\n"));
    }

    #[test]
    fn doh_guards() {
        let ctx = tmp_ctx("doh");
        let hosts = ctx.data.join("lists/doh_hosts.txt");
        std::fs::write(&hosts, "dns.google\nalipay.com\n").unwrap();
        assert!(doh_hosts_bad(&hosts).is_some());
        std::fs::write(&hosts, "dns.google\n").unwrap();
        assert!(doh_hosts_bad(&hosts).is_none());
        let nets = ctx.data.join("lists/doh_nets.txt");
        std::fs::write(&nets, "4 8.8.8.0/24\n6 2001:4860:4860::/64\n").unwrap();
        assert!(doh_nets_bad(&nets).is_none());
        std::fs::write(&nets, "4 0.0.0.0/0\n").unwrap();
        assert!(doh_nets_bad(&nets).is_some());
    }

    #[test]
    fn counts_and_save_roundtrip() {
        let ctx = tmp_ctx("counts");
        std::fs::write(ctx.listdir.join("blocklist.txt"), "a.com\n# c\nb.com\n").unwrap();
        assert_eq!(count_domains(&ctx.listdir.join("blocklist.txt")), 2);
        let b64 = crate::fetch::base64_encode(b"User.Example.com\n");
        assert_eq!(save_user_list(&ctx, "white", &b64), 0);
        assert_eq!(
            read_lossy(&ctx.data.join("lists/user_whitelist.txt")),
            "user.example.com\n"
        );
        let bad = crate::fetch::base64_encode(b"@@||x.example.com^\n");
        assert_eq!(save_user_list(&ctx, "block", &bad), 1);
    }

    #[test]
    fn domain_scan_suffix_and_wildcard() {
        let ctx = tmp_ctx("dc");
        let f = ctx.data.join("lists/blocklist.txt");
        std::fs::write(&f, "example.com\n*.ads.example.net\n").unwrap();
        assert!(domain_scan(&f, "x", "sub.example.com").is_some());
        assert!(domain_scan(&f, "x", "a.ads.example.net").is_some());
        assert!(domain_scan(&f, "x", "other.org").is_none());
        assert!(domain_scan(&f, "x", "notexample.com").is_none());
    }

    #[test]
    fn observe_aggregation() {
        let ctx = tmp_ctx("obs");
        std::fs::write(
            ctx.data.join("run/block_observe.tsv"),
            "100\t2026-12-17 10\tads.example.com\t10001\t3\n101\t2026-12-17 10\tads.example.com\t10001\t2\n",
        )
        .unwrap();
        assert_eq!(get_observe(&ctx), 0);
        assert_eq!(top_apps(&ctx, &[]), 0);
    }

    #[test]
    fn ecom_guard_end_to_end_idempotent() {
        let ctx = tmp_ctx("ecom");
        std::fs::write(
            ctx.listdir.join("blocklist.txt"),
            "douyin.com\nmall.douyin.com\nad.douyin.com\nexample.com\n",
        )
        .unwrap();
        std::fs::write(
            ctx.listdir.join("block_wildcard.txt"),
            "*.douyin.com\n*.example.com\n",
        )
        .unwrap();
        std::fs::write(ctx.listdir.join("whitelist.txt"), "keep.example.com\n").unwrap();
        assert_eq!(ecom_guard_cmd(&ctx, &[]), 0);
        let block = read_lossy(&ctx.listdir.join("blocklist.txt"));
        assert!(block.contains("ad.douyin.com"));
        assert!(block.contains("example.com"));
        assert!(!block.contains("mall.douyin.com"));
        let white = read_lossy(&ctx.listdir.join("whitelist.txt"));
        assert!(white.contains("mall.douyin.com"));
        // 第二轮 hash 跳过，仍成功
        assert_eq!(ecom_guard_cmd(&ctx, &[]), 0);
    }

    #[test]
    fn json_field_extract() {
        let t = r#"{"version":"1.6.0","versionCode":302,"zipUrl":"https://x/y.zip"}"#;
        assert_eq!(json_field(t, "version"), "1.6.0");
        assert_eq!(json_field(t, "versionCode"), "302");
        assert_eq!(json_field(t, "zipUrl"), "https://x/y.zip");
        assert_eq!(json_field(t, "changelog"), "");
    }
}
