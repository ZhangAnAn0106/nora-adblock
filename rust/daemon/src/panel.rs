//! r107: 面板数据/配置读取全 Rust。原 panel.sh 骨架/缓存 + adblock.sh
//! panel-data 各段（status/recent/daemon/cloud/lists/top/observe/doh/apps）
//! 全部在此现读现算：配置一趟解析（默认表先、用户表覆盖、重复键末行
//! 优先、键值剥空格/tab/CR，与守护 load_config 同口径），不再有骨架
//! 假状态、不再有过期缓存，刚重启冷开也不解析大脚本。脚本只留入口
//! （panel.sh / adblock.sh panel-data 转发到本子命令）。
//! 输出格式与 shell 版逐段兼容（@@sec:/@@item: 分段、key=value）。
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub struct Ctx {
    moddir: PathBuf,
    data: PathBuf,
    listdir: PathBuf,
    cfg: HashMap<String, String>, // 默认表+用户表合并后（末行优先）
    cfg_keys: usize,
}

fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var(k).ok().filter(|s| !s.is_empty()).map(PathBuf::from)
}

fn moddir() -> PathBuf {
    if let Some(p) = env_path("NORA_MODDIR") {
        return p;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            // $MODDIR/nora-adblockd 或 $MODDIR/bin/nora-adblockd-arm64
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

fn read_lossy(p: &Path) -> Option<String> {
    std::fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}
fn read_bytes(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap_or_default()
}
fn trim_cfg(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t' || c == '\r')
}

/// 一趟解析 config 文件进 map（只认 KEY= 行，键须 [A-Za-z_][A-Za-z0-9_]*，
/// 与 sec_status awk / cfg_get 同口径；注释行键含 # 被键名校验挡掉）。
fn parse_cfg_into(path: &Path, map: &mut HashMap<String, String>) {
    let Some(text) = read_lossy(path) else { return };
    for line in text.lines() {
        let Some(eq) = line.find('=') else { continue };
        let k = trim_cfg(&line[..eq]);
        if k.is_empty()
            || !k.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        map.insert(k.to_string(), trim_cfg(&line[eq + 1..]).to_string());
    }
}

/// key=value 文件（末行优先，值剥 CR；无 = 行跳过）。
fn parse_kv(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(text) = read_lossy(path) {
        for line in text.lines() {
            if let Some(eq) = line.find('=') {
                map.insert(
                    line[..eq].to_string(),
                    line[eq + 1..].trim_end_matches('\r').to_string(),
                );
            }
        }
    }
    map
}

impl Ctx {
    fn new() -> Ctx {
        let moddir = moddir();
        let data = env_path("NORA_DATA_DIR")
            .or_else(|| env_path("NORA_ADBLOCK_DIR"))
            .unwrap_or_else(|| moddir.join("data"));
        let listdir = env_path("NORA_LIST_DIR").unwrap_or_else(|| data.join("lists"));
        let cfg_user = data.join("config");
        // r111: existing configs from older builds miss newer default
        // keys (61 keys, no QUIC_FILTER -> self-check warn forever).
        // Append only the missing defaults; user values untouched.
        ensure_config_keys(&cfg_user);
        let cfg_default = moddir.join("data/config");
        let mut cfg = HashMap::new();
        // 同文件只读一遍；不同时默认表先、用户表覆盖（cfg_get 语义：
        // 用户表显式空值也覆盖，不退默认——map 覆盖天然如此）。
        let same = cfg_user == cfg_default
            || (cfg_user.exists()
                && cfg_default.exists()
                && std::fs::canonicalize(&cfg_user).ok()
                    == std::fs::canonicalize(&cfg_default).ok());
        if !same {
            parse_cfg_into(&cfg_default, &mut cfg);
        }
        parse_cfg_into(&cfg_user, &mut cfg);
        let cfg_keys = cfg.len();
        Ctx { moddir, data, listdir, cfg, cfg_keys }
    }
    fn cfgv(&self, k: &str, d: &str) -> String {
        match self.cfg.get(k) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => d.to_string(),
        }
    }
    fn cfg_raw(&self, k: &str) -> String {
        self.cfg.get(k).cloned().unwrap_or_default()
    }
    /// boolv：缺键/空=m，1=1，0=0，非法=i（sec_status 同表）。
    fn boolv(&self, k: &str, m: &str, i: &str) -> String {
        match self.cfg.get(k) {
            None => m.to_string(),
            Some(v) if v.is_empty() => m.to_string(),
            Some(v) if v == "1" => "1".to_string(),
            Some(v) if v == "0" => "0".to_string(),
            Some(_) => i.to_string(),
        }
    }
    fn module_prop(&self) -> (String, String) {
        let kv = parse_kv(&self.moddir.join("module.prop"));
        (
            kv.get("version").cloned().unwrap_or_default(),
            kv.get("versionCode").cloned().unwrap_or_default(),
        )
    }
}

fn uptime_s() -> i64 {
    read_lossy(Path::new("/proc/uptime"))
        .and_then(|t| t.split_whitespace().next().map(|s| s.to_string()))
        .and_then(|s| s.parse::<f64>().ok())
        .map(|f| f as i64)
        .unwrap_or(0)
}
fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
fn file_size(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}
fn count_domains(p: &Path) -> usize {
    // r111: byte scan (154k-line lists; lossy String alloc was part of
    // the 298ms status spike on vivo).
    let Ok(bytes) = std::fs::read(p) else { return 0 };
    let mut n = 0usize;
    for line in bytes.split(|b| *b == b'\n') {
        let t = match line.iter().position(|b| *b != b' ' && *b != b'\t') {
            Some(i) => &line[i..],
            None => continue,
        };
        if !t.is_empty() && t[0] != b'#' && t != b"\r" {
            n += 1;
        }
    }
    n
}

/// mtime(nanos)+len signature for cache stamps; "" when missing.
fn file_sig(p: &Path) -> String {
    std::fs::metadata(p)
        .map(|m| {
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("{}-{}", mt, m.len())
        })
        .unwrap_or_default()
}


/// 只读文件尾部 max 字节（大日志/observe 不整读，tools/core 减负）。
fn read_tail(p: &Path, max: u64) -> String {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let Ok(mut f) = std::fs::File::open(p) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > max {
        let _ = f.seek(SeekFrom::Start(len - max));
    }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}
fn read_head(p: &Path, max: usize) -> String {
    use std::io::Read as _;
    let Ok(mut f) = std::fs::File::open(p) else { return String::new() };
    let mut buf = vec![0u8; max];
    let n = f.read(&mut buf).unwrap_or(0);
    buf.truncate(n);
    String::from_utf8_lossy(&buf).into_owned()
}
fn proc_alive(pid: i64) -> bool {
    pid > 0 && Path::new(&format!("/proc/{pid}")).exists()
}
/// IP 刷新状态: ipblk.refresh.lock(owner pid)+ipblk.refresh.pid。
/// 返回 (refreshing, age_s, pid, stale_lock)。锁在但 pid 已死且
/// 锁龄 >600s = 残留锁(不算刷新中, cleanup 会清)。
pub(crate) fn ipblk_refresh_state(data: &Path) -> (bool, i64, i64, bool) {
    let lock = data.join("run/ipblk.refresh.lock");
    if !lock.is_dir() {
        return (false, 0, 0, false);
    }
    let mut pid: i64 = read_lossy(&data.join("run/ipblk.refresh.pid"))
        .map(|t| t.trim().parse().unwrap_or(0))
        .unwrap_or(0);
    if pid <= 0 {
        let owner = read_lossy(&lock.join("owner")).unwrap_or_default();
        pid = owner
            .split_whitespace()
            .find_map(|f| f.strip_prefix("pid=").and_then(|v| v.parse().ok()))
            .unwrap_or(0);
    }
    let age = std::fs::metadata(&lock)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // r124: pid 存活须验 cmdline 是 worker,防 pid 复用永久刷新中;
    // 锁龄超刷新预算 360s 判残留
    let worker_alive = proc_alive(pid) && {
        let cmd = read_lossy(&Path::new(&format!("/proc/{pid}/cmdline")))
            .unwrap_or_default()
            .replace('\0', " ");
        cmd.contains("iprev-worker") || cmd.contains("ipblk") || cmd.contains("nora-ipblock")
    };
    if worker_alive && age <= 360 {
        (true, age, pid, false)
    } else if age <= 120 && !proc_alive(pid) {
        // worker 刚 spawn、pidfile 未落: 锁龄内按刷新中
        (true, age, pid, false)
    } else {
        (false, age, pid, true)
    }
}
/// 云端下载路线原因(口径同 cloud.rs: 直连先行, 直连全灭且本机
/// 代理探活通过才走代理; routes_tried/proxy 落 cloud_status)。
pub(crate) fn cloud_route_reason(cs: &HashMap<String, String>, cloud_source: &str) -> String {
    let tried = kv_get(cs, "routes_tried");
    let proxy = kv_get(cs, "proxy");
    let route = if !proxy.is_empty() { proxy } else { tried };
    let pref = if cloud_source.is_empty() || cloud_source == "auto" {
        "线路自动选最快".to_string()
    } else {
        format!("线路已锁定 {cloud_source}")
    };
    match route {
        "proxy" => format!("代理路线(127.0.0.1:7890): 直连线路全灭后代理探活通过才切代理; {pref}"),
        "direct" => format!("直连路线: 直连有线路可达, 不走代理; {pref}"),
        "" => format!("尚未下载/无路线记录: 直连先行, 全灭才试代理; {pref}"),
        other => format!("路线 {other}(已试 {tried}); {pref}"),
    }
}
/// 守护死因分类: 扫 daemon.stderr+daemon.log 尾部, 区分 crash/
/// watchdog 拉起/被杀/主动停/版本拒绝。返回 (kind, 证据行)。
pub(crate) fn daemon_death_cause(data: &Path) -> (String, String) {
    let down = parse_kv(&data.join("run/.daemon_down"));
    let down_reason = kv_get(&down, "reason").to_string();
    let mut lines: Vec<String> = Vec::new();
    for f in ["daemon.stderr", "daemon.log.3", "daemon.log.2", "daemon.log.1", "daemon.log"] {
        for l in read_tail(&crate::paths::data_path(&data, f), 65536).lines() {
            lines.push(l.to_string());
        }
    }
    let last_match = |pats: &[&str]| -> Option<String> {
        lines.iter().rev().find(|l| {
            let low = l.to_ascii_lowercase();
            pats.iter().any(|p| low.contains(p) || l.contains(p))
        }).cloned()
    };
    if let Some(l) = last_match(&["(deleted)", "ensure failed"]) {
        return ("start_failed".into(), l.chars().take(200).collect());
    }
    if let Some(l) = last_match(&["panic", "fatal", "segfault", "abort", "crash"]) {
        return ("crash".into(), l.chars().take(200).collect());
    }
    if let Some(l) = last_match(&["crash-loop", "crash loop"]) {
        return ("watchdog_crash_loop".into(), l.chars().take(200).collect());
    }
    if down_reason.contains("did not start") {
        return ("start_timeout".into(), down_reason.chars().take(200).collect());
    }
    if let Some(l) = last_match(&["version mismatch", "版本不一致", "refusing to start", "拒绝启动"]) {
        return ("version_mismatch".into(), l.chars().take(200).collect());
    }
    if let Some(l) = last_match(&["killed", "sigkill", "oom", "lowmemorykiller", "signal 9"]) {
        return ("killed".into(), l.chars().take(200).collect());
    }
    if let Some(l) = last_match(&["watchdog", "ensure spawn", "拉起", "restarting daemon"]) {
        return ("watchdog".into(), l.chars().take(200).collect());
    }
    if let Some(l) = last_match(&["stopped", "shutdown", "exiting", "主动停止", "sigterm"]) {
        return ("stopped".into(), l.chars().take(200).collect());
    }
    if !down_reason.is_empty() {
        return ("down_recorded".into(), down_reason.chars().take(200).collect());
    }
    ("unknown".into(), String::new())
}

// ---------- 守护进程识别（daemon_pid_owned / is_running 口径） ----------
fn pidfile(ctx: &Ctx) -> (String, String) {
    // (pid, version)；格式 "pid starttime version"
    let text = read_lossy(&ctx.data.join("run/daemon.pid")).unwrap_or_default();
    let first = text.lines().next().unwrap_or("");
    let mut f = first.split_whitespace();
    let pid = f.next().unwrap_or("").to_string();
    let _st = f.next();
    let ver = f.next().unwrap_or("").to_string();
    if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_digit()) {
        return (String::new(), ver);
    }
    (pid, ver)
}

fn pid_owned(ctx: &Ctx, pid: &str) -> bool {
    if pid.is_empty() {
        return false;
    }
    // r111: exe 先行（一次 readlink）。旧版对 /proc 每个进程先
    // open/read cmdline，守护未运行时全扫是 status 298ms 主因；
    // exe 不匹配直接否，匹配了才读 cmdline 排除 fetch/probe。
    // 判定结果与旧版等价（旧版 exe 为空/不匹配最终也是否）。
    let exe = std::fs::read_link(format!("/proc/{}/exe", pid))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if exe.is_empty() {
        return false;
    }
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
    let bin = ctx.moddir.join("nora-adblockd").to_string_lossy().into_owned();
    let exe_ok = exe == bin
        || exe.ends_with("/modules/nora_adblock/nora-adblockd")
        || exe.ends_with("/modules_update/nora_adblock/nora-adblockd")
        || exe.ends_with("/nora_adblock_temproot/nora-adblockd")
        || exe.ends_with("/bin/nora-adblockd-arm64");
    if !exe_ok {
        return false;
    }
    let cmd = read_bytes(&PathBuf::from(format!("/proc/{}/cmdline", pid)));
    let cmd_s = String::from_utf8_lossy(&cmd).replace('\0', " ");
    // fetch/probe/parse-rules 与守护同 exe，只认 --start/无参（r85）
    if cmd_s.contains("nora-adblockd ") && !cmd_s.contains("nora-adblockd --start") {
        let tail = cmd_s.split("nora-adblockd").last().unwrap_or("").trim();
        if !tail.is_empty() && tail != "--start" {
            return false;
        }
    }
    true
}

/// (running, pid)：pidfile 优先，失效时 /proc 全扫兜底。
/// r111: 全扫未命中落 3s 负缓存（面板轮询期守护未运行不再每轮
/// 全扫）；pidfile 一变（守护起来写 pidfile）立即失效重查。
fn daemon_running(ctx: &Ctx) -> (bool, String) {
    let (pid, _) = pidfile(ctx);
    if pid_owned(ctx, &pid) {
        return (true, pid);
    }
    let scan_cache = ctx.data.join("run/.daemon_scan.cache");
    let up = uptime_s();
    if let Some(text) = read_lossy(&scan_cache) {
        let mut f = text.split_whitespace();
        let at: i64 = f.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        let cached_pid = f.next().unwrap_or("");
        if at > 0 && (0..3).contains(&(up - at)) && cached_pid == pid {
            return (false, String::new());
        }
    }
    // r118: 全扫带 200ms 硬时限。守护重启窗口 pidfile 失效时
    // 面板 core 会走全扫，进程多/系统忙时逐个 readlink 能拖住
    // 读取配置数秒（概率卡死感）；超时按未运行回，负缓存后
    // 下轮 pidfile 多半已写好。正常命中在时限内不受影响。
    let scan_deadline = Instant::now() + std::time::Duration::from_millis(200);
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if Instant::now() >= scan_deadline {
                break;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if name.chars().all(|c| c.is_ascii_digit()) && pid_owned(ctx, &name) {
                return (true, name);
            }
        }
    }
    let _ = std::fs::write(&scan_cache, format!("{} {}\n", up, pid));
    (false, String::new())
}

fn binary_version(ctx: &Ctx) -> String {
    // .binver 缓存，二进制比缓存新则作废回空（调用方回退 module_version）
    let cache = ctx.data.join("run/.binver");
    let bin = {
        let top = ctx.moddir.join("nora-adblockd");
        if top.is_file() { top } else { ctx.moddir.join("bin/nora-adblockd-arm64") }
    };
    if cache.exists() {
        let newer = match (std::fs::metadata(&bin), std::fs::metadata(&cache)) {
            (Ok(b), Ok(c)) => match (b.modified(), c.modified()) {
                (Ok(bt), Ok(ct)) => bt > ct,
                _ => false,
            },
            _ => false,
        };
        if !newer {
            if let Some(t) = read_lossy(&cache) {
                let v = t.lines().next().unwrap_or("").trim().to_string();
                let parts: Vec<&str> = v.split('.').collect();
                if parts.len() >= 3
                    && parts[..3].iter().all(|p| {
                        !p.is_empty() && p.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                    })
                {
                    return v;
                }
            }
        }
    }
    String::new()
}

fn latest_started_version(ctx: &Ctx) -> String {
    let mut ver = String::new();
    for suffix in ["daemon.log.3", "daemon.log.2", "daemon.log.1", "daemon.log"] {
        if let Some(text) = read_lossy(&crate::paths::data_path(&ctx.data, suffix)) {
            for line in text.lines() {
                if let Some(pos) = line.find("started: version=") {
                    let rest = &line[pos + "started: version=".len()..];
                    ver = rest
                        .split(|c| c == ' ' || c == '\t' || c == '\r')
                        .next()
                        .unwrap_or("")
                        .to_string();
                }
            }
        }
    }
    ver
}

// ---------- root 模式（nora_root_info 口径，官方信号优先） ----------
fn root_info(ctx: &Ctx) -> String {
    let choice = read_lossy(&ctx.data.join("run/root_mode.user"))
        .map(|t| t.lines().next().unwrap_or("").trim().to_string())
        .filter(|s| s == "permanent" || s == "temporary")
        .unwrap_or_default();
    let boot = read_lossy(Path::new("/proc/sys/kernel/random/boot_id"))
        .map(|t| t.trim().to_string())
        .unwrap_or_default();
    let mut official = std::env::var("NORA_KSU_RUNTIME_MODE")
        .or_else(|_| std::env::var("KSU_RUNTIME_MODE"))
        .unwrap_or_default();
    let late = std::env::var("NORA_KSU_LATE_LOAD")
        .or_else(|_| std::env::var("KSU_LATE_LOAD"))
        .unwrap_or_default();
    if late == "1" {
        official = "late-load".to_string();
    }
    if !matches!(official.as_str(), "built-in" | "lkm" | "late-load") {
        official = String::new();
    }
    if !official.is_empty() && !boot.is_empty() {
        let cur = parse_kv(&ctx.data.join("run/.ksu_runtime"));
        if cur.get("boot_id").map(|s| s.as_str()) != Some(boot.as_str())
            || cur.get("mode").map(|s| s.as_str()) != Some(official.as_str())
        {
            let _ = crate::util::write_file_atomic(
                &ctx.data.join("run/.ksu_runtime"),
                format!("boot_id={}\nmode={}\n", boot, official).as_bytes(),
            );
        }
    } else if official.is_empty() && !boot.is_empty() {
        let cur = parse_kv(&ctx.data.join("run/.ksu_runtime"));
        if cur.get("boot_id").map(|s| s.as_str()) == Some(boot.as_str()) {
            if let Some(m) = cur.get("mode") {
                if matches!(m.as_str(), "built-in" | "lkm" | "late-load") {
                    official = m.clone();
                }
            }
        }
    }
    // 同 boot 缓存命中直接回（root_mode.state，v4）
    let cache_path = ctx.data.join("run/root_mode.state");
    if std::env::var("NORA_ROOT_NOCACHE").is_err() && !boot.is_empty() {
        if let Some(text) = read_lossy(&cache_path) {
            let kv = parse_kv(&cache_path);
            if kv.get("boot_id").map(|s| s.as_str()) == Some(boot.as_str())
                && kv.get("root_info_v").map(|s| s.as_str()) == Some("5")
                && kv.get("root_user_choice").cloned().unwrap_or_default() == choice
                && kv.get("root_official_mode").cloned().unwrap_or_default() == official
            {
                let body: Vec<&str> =
                    text.lines().filter(|l| !l.starts_with("boot_id=")).collect();
                return body.join("\n") + "\n";
            }
        }
    }
    let pm = std::env::var("NORA_PROC_MODULES").unwrap_or_else(|_| "/proc/modules".into());
    let loaded = read_lossy(Path::new(&pm))
        .map(|t| t.lines().any(|l| l.starts_with("kernelsu ")))
        .unwrap_or(false);
    let sysmod =
        std::env::var("NORA_SYS_MODULE_KERNELSU").unwrap_or_else(|_| "/sys/module/kernelsu".into());
    let builtin = Path::new(&sysmod).is_dir() && !loaded;
    let (mut boot_early, mut boot_late) = (false, false);
    let bs_path = std::env::var("NORA_BOOT_STAGE_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| ctx.data.join("run/.boot_stage"));
    let bs = parse_kv(&bs_path);
    if !boot.is_empty() && bs.get("boot_id").map(|s| s.as_str()) == Some(boot.as_str()) {
        if let Ok(u) = bs.get("uptime").cloned().unwrap_or_default().parse::<i64>() {
            if u <= 120 {
                boot_early = true;
            } else {
                boot_late = true;
            }
        }
    }
    let uid = std::env::var("NORA_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or_else(|| unsafe { crate::sys::getuid() });
    let (mut mode, mut mgr, mut persist, mut reason) =
        ("unknown", "none", "unknown", "no_evidence".to_string());
    if !official.is_empty() {
        mgr = "kernelsu";
        match official.as_str() {
            "late-load" => {
                mode = "jailbreak";
                persist = "0";
                reason = "ksu_official_late_load".into();
            }
            "built-in" => {
                mode = "gki";
                persist = "1";
                reason = "ksu_official_built_in".into();
            }
            _ => {
                mode = "lkm";
                persist = "1";
                reason = "ksu_official_lkm".into();
            }
        }
    } else if loaded || builtin || std::env::var("KSU").map(|v| v == "true").unwrap_or(false) {
        mgr = "kernelsu";
        if builtin {
            mode = "gki";
            persist = "1";
            reason = "builtin_no_proc_module".into();
        } else if loaded {
            if boot_early {
                mode = "lkm";
                persist = "1";
                reason = "lkm_boot_stage_early".into();
            } else if boot_late {
                mode = "jailbreak";
                persist = "0";
                reason = "boot_stage_late_soft_reboot".into();
            } else {
                mode = "lkm";
                persist = "1";
                reason = "lkm_loaded_load_time_unknown".into();
            }
        } else {
            mode = "persistent";
            persist = "1";
            reason = "ksu_env_driver_hidden".into();
        }
    } else if std::env::var("APATCH").map(|v| v == "true").unwrap_or(false)
        || Path::new("/data/adb/apatch").is_dir()
    {
        mode = "apatch";
        mgr = "apatch";
        persist = "1";
        reason = "apatch_present".into();
    } else if std::env::var("MAGISK_VER").is_ok()
        || std::env::var("MAGISK_VER_CODE").is_ok()
        || Path::new("/data/adb/magisk").is_dir()
    {
        mode = "magisk";
        mgr = "magisk";
        persist = "1";
        reason = "magisk_present".into();
    } else if uid == 0 {
        mode = "jailbreak";
        persist = "0";
        reason = "root_without_manager".into();
    }
    // r116: 官方信号存在时旧音量键选择只作记录、不压判定/reason
    // （diag 0250 official=lkm 却报 user_choice_permanent）。
    if !official.is_empty() {
        // keep official mode/persist/reason
    } else if choice == "permanent" {
        if mode == "jailbreak" {
            mode = "lkm";
        }
        if mode == "unknown" {
            mode = "persistent";
        }
        persist = "1";
        reason = "user_choice_permanent".into();
    } else if choice == "temporary" {
        mode = "jailbreak";
        persist = "0";
        reason = "user_choice_temporary".into();
    }
    let out = format!(
        "root_mode={}\nroot_manager={}\nroot_persistent={}\nroot_mode_reason={}\nroot_boot_locked=not_used\nroot_official_mode={}\nroot_user_choice={}\nroot_info_v=5\n",
        mode, mgr, persist, reason, official, choice
    );
    if !boot.is_empty() && mode != "unknown" {
        let _ = crate::util::write_file_atomic(
            &cache_path,
            format!("boot_id={}\n{}", boot, out).as_bytes(),
        );
    }
    out
}

// ---------- status 段（sec_status + nora_ipblk_status） ----------
fn tz_offset_s() -> i64 {
    // 本地 UTC 偏移：localtime 与 UTC 之差。无 libc localtime 绑定时
    // 读 /etc/localtime 不可靠；Android 上 TZ 环境/系统时区由守护
    // tz::init_timezone 处理，这里用其偏移（秒）。
    crate::tz::cached_offset_at(now_epoch())
}

fn civil_days(y: i64, m: i64, d: i64) -> i64 {
    let yy = if m <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
fn epoch_of(s: &str) -> Option<i64> {
    let p: Vec<i64> = s
        .split(|c: char| !c.is_ascii_digit())
        .filter(|x| !x.is_empty())
        .filter_map(|x| x.parse().ok())
        .collect();
    if p.len() < 3 {
        return None;
    }
    if p.len() < 6 {
        return Some(civil_days(p[0], p[1], p[2]) * 86400);
    }
    Some(civil_days(p[0], p[1], p[2]) * 86400 + p[3] * 3600 + p[4] * 60 + p[5])
}
fn civil_str(days: i64) -> String {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{:04}-{:02}-{:02}", y, m, d)
}
fn stamp(e: i64) -> String {
    // 开机时钟未同步（1970）与 watchdog 同口径，不污染 panel.log
    if e < 1_704_067_200 {
        let up = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
        let secs = up.split_whitespace().next().unwrap_or("0").split('.').next().unwrap_or("0");
        return format!("clock-not-ready(+{secs}s)");
    }
    let mut days = e.div_euclid(86400);
    let mut secs = e - days * 86400;
    if secs < 0 {
        secs += 86400;
        days -= 1;
    }
    format!(
        "{} {:02}:{:02}:{:02}",
        civil_str(days),
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn kv_get<'a>(m: &'a HashMap<String, String>, k: &str) -> &'a str {
    m.get(k).map(|s| s.as_str()).unwrap_or("")
}
fn kv_i64(m: &HashMap<String, String>, k: &str) -> i64 {
    kv_get(m, k).parse().unwrap_or(0)
}

/// r111 Box 状态口径：.status_slow.env（慢刷新探针）与
/// boxproxy.state（安装/apply 时落盘）谁新谁说了算；时间比不了
/// 时 present 胜 absent（探针漏检比状态误报常见，diag 02:05
/// state=present/exemptions=on 而 status 报 absent 即此形态）。
/// 返回 (boxproxy, exemptions)。
pub(crate) fn boxproxy_decide(
    ss_bp: &str,
    ss_at: i64,
    st_bp: &str,
    st_checked_epoch: i64,
    st_exemptions: &str,
) -> (String, String) {
    let ss_ok = matches!(ss_bp, "present" | "absent");
    let st_ok = matches!(st_bp, "present" | "absent");
    let bp = if st_ok && ss_ok && st_bp != ss_bp {
        if st_checked_epoch > 0 && ss_at > 0 {
            if st_checked_epoch >= ss_at { st_bp } else { ss_bp }
        } else if st_bp == "present" || ss_bp == "present" {
            "present"
        } else {
            "absent"
        }
    } else if st_ok {
        st_bp
    } else if ss_ok {
        ss_bp
    } else {
        "absent"
    };
    let exemptions = if bp == "present" {
        if matches!(st_exemptions, "on" | "off") && st_bp == "present" {
            st_exemptions
        } else {
            "on"
        }
    } else {
        "off"
    };
    (bp.to_string(), exemptions.to_string())
}

fn sec_status(ctx: &Ctx, out: &mut String) {
    let (running, curpid) = daemon_running(ctx);
    let run = if running { "1" } else { "0" };
    let (mv, mvc) = ctx.module_prop();
    let bv = binary_version(ctx);
    let stb = if bv.is_empty() { mv.clone() } else { bv.clone() };
    let (_pf_pid, pf_ver) = pidfile(ctx);
    let mut stv = String::new();
    if running && !pf_ver.is_empty() && (bv.is_empty() || pf_ver == bv) {
        stv = pf_ver.clone();
    }
    let down_reason = if !running {
        kv_get(&parse_kv(&ctx.data.join("run/.daemon_down")), "reason").to_string()
    } else {
        String::new()
    };
    let night_state = ctx.data.join("run/.night_ip.state").exists();
    let now = now_epoch();
    let tzoff = tz_offset_s();
    let dlb = file_size(&ctx.data.join("log/daemon.log"));
    let blb = file_size(&ctx.data.join("log/blocked.log"));
    // counts：counts.env 缺失或名单比它新时现数并落盘（Rust 数 15 万行
    // 毫秒级，不再后台重建）；否则读缓存。
    let list_files: [(&str, PathBuf); 8] = [
        ("block", ctx.listdir.join("blocklist.txt")),
        ("allow", ctx.listdir.join("whitelist.txt")),
        ("wild_block", ctx.listdir.join("block_wildcard.txt")),
        ("wild_allow", ctx.listdir.join("allow_wildcard.txt")),
        ("user_block", ctx.data.join("lists/user_blocklist.txt")),
        ("user_white", ctx.data.join("lists/user_whitelist.txt")),
        ("safety", ctx.data.join("lists/safety_whitelist.txt")),
        ("doh", ctx.data.join("lists/doh_hosts.txt")),
    ];
    let counts_path = ctx.data.join("run/counts.env");
    let counts_mtime = std::fs::metadata(&counts_path).and_then(|m| m.modified()).ok();
    let cnt_cached = parse_kv(&counts_path);
    // r111: 按文件重算——只有比 counts.env 新的名单才现数，
    // 其余用缓存（旧版任一名单更新就把 8 个文件全数一遍）。
    let mut recalc = counts_mtime.is_none();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for (k, f) in &list_files {
        // r174: 我的名单小文件恒现数。counts.env 曾被守护按引擎计数
        // 写过 (含 r172 内置补充 9 条), 缓存会把 9 冒充我的拦截。
        let stale = matches!(*k, "user_block" | "user_white") || match counts_mtime {
            None => true,
            Some(cm) => std::fs::metadata(f)
                .and_then(|m| m.modified())
                .map(|t| t > cm)
                .unwrap_or(false),
        };
        let v = if stale {
            recalc = true;
            count_domains(f)
        } else {
            match cnt_cached.get(*k).and_then(|s| s.parse::<usize>().ok()) {
                Some(n) => n,
                None => {
                    recalc = true;
                    count_domains(f)
                }
            }
        };
        counts.insert(k.to_string(), v);
    }
    if recalc {
    let body = format!(
            "block={}\nallow={}\nwild_block={}\nwild_allow={}\nuser_block={}\nuser_white={}\nsafety={}\ndoh={}\ncloud_block={}\ncloud_allow={}\ncloud_block_wild={}\ncloud_allow_wild={}\n",
            counts["block"], counts["allow"], counts["wild_block"], counts["wild_allow"],
            counts["user_block"], counts["user_white"], counts["safety"], counts["doh"],
            counts["block"], counts["allow"], counts["wild_block"], counts["wild_allow"]
        );
        let _ = crate::util::write_file_atomic(&counts_path, body.as_bytes());
    }
    // r173: 首页横幅读 rules.env 前先自愈（60s 节流），链已建好
    // 就不再报 install_failed 误导更新云端。
    if running {
        crate::ipt::heal_rules_env(&ctx.data);
    }
    let rl = parse_kv(&ctx.data.join("run/rules.env"));
    let rs = parse_kv(&ctx.data.join("run/restart.result"));
    let rn = parse_kv(&ctx.data.join("run/run.state"));
    let cs = parse_kv(&ctx.data.join("run/cloud_status.txt"));
    let bs = parse_kv(&ctx.data.join("run/blocked_stats"));
    let mut p = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    p(format!("running={}", run));
    p(format!("cfg_keys={}", ctx.cfg_keys));
    p(format!("enabled={}", ctx.boolv("ENABLED", "1", "0")));
    p(format!("dns_filter={}", ctx.boolv("DNS_FILTER", "1", "1")));
    p(format!("sni_filter={}", ctx.boolv("SNI_FILTER", "1", "1")));
    p(format!("dot_filter={}", ctx.boolv("DOT_FILTER", "0", "0")));
    p(format!("doh_filter={}", ctx.boolv("DOH_FILTER", "0", "0")));
    p(format!("doh_watch={}", ctx.boolv("DOH_WATCH", "1", "1")));
    p(format!("sni_reasm={}", ctx.boolv("SNI_REASM", "1", "1")));
    let im_raw = ctx.cfg_raw("IPBLK_MODE");
    let (im, qm) = if matches!(im_raw.as_str(), "0" | "1" | "2") {
        (im_raw.clone(), im_raw)
    } else {
        let q = ctx.cfg_raw("QUIC_MODE");
        let qm = if matches!(q.as_str(), "0" | "1" | "2") {
            q
        } else if ctx.cfg_raw("QUIC_FILTER") == "0" {
            "0".to_string()
        } else {
            "1".to_string()
        };
        (qm.clone(), qm)
    };
    p(format!("ipblk_mode={}", im));
    p(format!("quic_mode={}", qm));
    let eff = if qm == "2" && stv != mv { "1" } else { qm.as_str() };
    p(format!("quic_mode_effective={}", eff));
    p(format!(
        "quic_mode_note={}",
        if qm == "2" && eff == "1" { "stale_daemon" } else { "-" }
    ));
    if !kv_get(&rl, "ok").is_empty() {
        p(format!("rules_ok={}", kv_get(&rl, "ok")));
        let r = kv_get(&rl, "reason");
        p(format!("rules_reason={}", if r.is_empty() { "-" } else { r }));
    } else if running {
        p("rules_ok=0".into());
        p("rules_reason=rules_env_missing".into());
    } else {
        // r173: 守护没运行 (含 force-restart 删了 rules.env 又
        // 清链失败的假死态) 首页已有守护未运行横幅, 不再叠
        // rules_env_missing 第二条误导横幅。
        p("rules_ok=1".into());
        p("rules_reason=daemon_down_no_rules_env".into());
    }
    p(format!("rules_failed={}", kv_get(&rl, "failed")));
    let en_raw = ctx.cfg_raw("ENABLED");
    let down = !running && (en_raw.is_empty() || en_raw == "1");
    p(format!("daemon_down={}", if down { 1 } else { 0 }));
    p(format!(
        "daemon_down_reason={}",
        if down {
            if !down_reason.is_empty() {
                down_reason.clone()
            } else if !kv_get(&rs, "error").is_empty() {
                kv_get(&rs, "error").to_string()
            } else {
                "守护未运行，ensure 将自动拉起".to_string()
            }
        } else {
            String::new()
        }
    ));
    // r116: 无 restart.result 时给明确 none，不留空值假装未知
    p(format!("restart_ok={}", if kv_get(&rs, "ok").is_empty() { "none" } else { kv_get(&rs, "ok") }));
    let rerr = kv_get(&rs, "error");
    p(format!("restart_error={}", if rerr.is_empty() { "-" } else { rerr }));
    p(format!("restart_pid={}", kv_get(&rs, "pid")));
    p(format!("restart_exe={}", kv_get(&rs, "exe")));
    p(format!("restart_running_version={}", kv_get(&rs, "running_version")));
    let rv = kv_get(&rs, "running_version");
    let mut ver_stale = !rv.is_empty() && rv != mv;
    let mut pid_stale =
        !kv_get(&rs, "pid").is_empty() && !curpid.is_empty() && kv_get(&rs, "pid") != curpid;
    let rn_e = epoch_of(kv_get(&rn, "at_h"));
    let rs_e = epoch_of(kv_get(&rs, "at"));
    let mut run_at_h = kv_get(&rn, "at_h").to_string();
    let mut rn_local = rn_e;
    if let Some(e) = rn_e {
        if e > now + 600 {
            rn_local = Some(e);
        } else {
            rn_local = Some(e + tzoff);
            run_at_h = stamp(e + tzoff);
        }
    }
    let sup_common = kv_get(&rs, "ok") == "1"
        && !kv_get(&rn, "pid").is_empty()
        && kv_get(&rn, "pid") == curpid
        && kv_get(&rn, "version") == mv
        && !kv_get(&rn, "at_h").is_empty();
    let superseded = if !sup_common {
        false
    } else if let (Some(_), Some(se)) = (rn_e, rs_e) {
        kv_get(&rs, "at").is_empty() || rn_local.unwrap_or(0) >= se
    } else {
        kv_get(&rs, "at").is_empty() || kv_get(&rn, "at_h") >= kv_get(&rs, "at")
    };
    if superseded {
        ver_stale = false;
        pid_stale = false;
    }
    p(format!(
        "restart_stale={}",
        if kv_get(&rs, "ok") == "1" && (ver_stale || pid_stale) { 1 } else { 0 }
    ));
    p(format!(
        "restart_stale_reason={}",
        if ver_stale {
            "version_mismatch"
        } else if pid_stale {
            "pid_mismatch"
        } else {
            ""
        }
    ));
    p(format!("restart_superseded={}", if superseded { 1 } else { 0 }));
    p(format!("run_pid={}", kv_get(&rn, "pid")));
    p(format!("run_version={}", kv_get(&rn, "version")));
    p(format!("run_at={}", run_at_h));
    p(format!("dns_capture_root={}", ctx.boolv("DNS_CAPTURE_ROOT", "1", "1")));
    p(format!("doh_hosts={}", counts["doh"]));
    p(format!("conn_log={}", ctx.boolv("CONN_LOG", "0", "0")));
    p(format!("quic_filter={}", if qm == "0" { 0 } else { 1 }));
    p(format!("logging={}", ctx.boolv("LOGGING", "1", "1")));
    p(format!("daemon_log_bytes={}", dlb));
    p(format!("blocked_log_bytes={}", blb));
    let (bl, wl) = (counts["block"], counts["allow"]);
    p(format!("rules={}", bl));
    p(format!("whitelist={}", wl));
    p(format!("user_rules={}", counts["user_block"]));
    p(format!("user_whitelist={}", counts["user_white"]));
    p(format!("safety_whitelist={}", counts["safety"]));
    let cnum = |k: &str, fb: usize| kv_get(&cs, k).parse::<usize>().unwrap_or(fb);
    let (cb, ca) = (cnum("cloud_block", bl), cnum("cloud_allow", wl));
    p(format!("cloud_rules={}", cb));
    p(format!("cloud_whitelist={}", ca));
    p(format!("cloud_total={}", cb + ca));
    p(format!("cloud_block_wild={}", cnum("cloud_block_wild", counts["wild_block"])));
    p(format!("cloud_allow_wild={}", cnum("cloud_allow_wild", counts["wild_allow"])));
    p(format!("cloud_enabled={}", ctx.boolv("CLOUD_RULES", "1", "1")));
    p(format!("cloud_auto={}", ctx.boolv("CLOUD_AUTO", "1", "1")));
    p(format!(
        "cloud_interval_h={}",
        ctx.cfgv("CLOUD_INTERVAL_HOURS", &ctx.cfgv("CLOUD_INTERVAL_H", "12"))
    ));
    p(format!("theme_mode={}", ctx.cfgv("THEME_MODE", "auto")));
    p(format!("liquid_glass={}", ctx.boolv("LIQUID_GLASS", "1", "1")));
    p(format!("panel_bg={}", ctx.cfgv("PANEL_BG", "aurora")));
    p(format!("panel_bg_opacity={}", ctx.cfgv("PANEL_BG_OPACITY", "100")));
    p(format!("panel_bg_blur={}", ctx.cfgv("PANEL_BG_BLUR", "0")));
    p(format!("blur={}", ctx.boolv("BLUR", "1", "1")));
    // r174: 首页 fmt_time 只认 epoch, last_update 是日期串恒显 —;
    // 用 last_update_ts, 缺失回退 last_success_ts (与规则页同口径)。
    let cloud_updated = ["last_update_ts", "last_success_ts"]
        .iter()
        .map(|k| kv_get(&cs, k))
        .find(|v| v.parse::<i64>().is_ok_and(|n| n > 0))
        .unwrap_or("");
    p(format!("cloud_updated={cloud_updated}"));
    p(format!("cloud_status={}", kv_get(&cs, "status")));
    p(format!("cloud_error={}", kv_get(&cs, "error")));
    let gb = kv_get(&cs, "guard_blocked");
    p(format!("guard_blocked={}", if gb.is_empty() { "0" } else { gb }));
    p(format!("guard_reason={}", kv_get(&cs, "guard_reason")));
    p(format!("rules_guard={}", ctx.cfgv("RULE_DROP_GUARD", "1")));
    for k in [
        "rules_sync_ok", "rules_sync_cloud", "rules_sync_local", "rules_sync_reason",
        "rules_pruned", "cloud_raw_lines", "cloud_parsed_lines", "cloud_dedup_delta",
    ] {
        p(format!("{}={}", k, kv_get(&cs, k)));
    }
    // 统计口径: blocked_stats 带 date, 非今天(守护跨夜未跑)时
    // today_* 是昨天的数, 不许冒充今日; 归零并标 stale。
    // total 可大于 judged(record_domain 只计 total 不计 judged,
    // 自家探测/域名直记), rate 封顶 100 不报 >100% 假率。
    let stats_date = kv_get(&bs, "date").to_string();
    let today_local = stamp(now + tzoff)[..10].to_string();
    let stats_stale = !stats_date.is_empty() && stats_date != today_local;
    let (tt, tj) = if stats_stale {
        (0, 0)
    } else {
        (kv_i64(&bs, "total"), kv_i64(&bs, "judged"))
    };
    p(format!("stats_date={}", stats_date));
    p(format!("stats_stale={}", if stats_stale { 1 } else { 0 }));
    p("stats_note=judged含自家探测判定;doh/cname/svcb/ech为子层与主层重叠不可相加".into());
    p(format!("today_total={}", tt));
    p(format!(
        "today_unique={}",
        if stats_stale { "0".into() } else if kv_get(&bs, "unique").is_empty() { "0".into() } else { kv_get(&bs, "unique").to_string() }
    ));
    p(format!("today_unique_capped={}", if kv_i64(&bs, "unique") >= 500 { 1 } else { 0 }));
    p(format!("today_judged={}", tj));
    p(format!(
        "today_rate={}",
        if tj > 0 { format!("{:.1}", (tt as f64 * 100.0 / tj as f64).min(100.0)) } else { "0.0".into() }
    ));
    for ln in ["dns", "sni", "quic", "doh", "cname", "svcb", "ech"] {
        let lj = if stats_stale { 0 } else { kv_i64(&bs, &format!("layer_{}_judged", ln)) };
        let lb = if stats_stale { 0 } else { kv_i64(&bs, &format!("layer_{}_blocked", ln)) };
        let lu = kv_i64(&bs, &format!("layer_{}_us_total", ln));
        p(format!("layer_{}_judged={}", ln, lj));
        p(format!("layer_{}_blocked={}", ln, lb));
        p(format!(
            "layer_{}_rate={}",
            ln,
            if lj > 0 { format!("{:.1}", lb as f64 * 100.0 / lj as f64) } else { "0.0".into() }
        ));
        p(format!("layer_{}_avg_us={}", ln, if lj > 0 { lu / lj } else { 0 }));
    }
    p(format!("proxy_marks={}", ctx.cfgv("PROXY_MARKS", "")));
    p(format!("night_ip_off={}", ctx.boolv("NIGHT_IP_OFF", "0", "0")));
    p(format!("private_dns_auto={}", ctx.boolv("PRIVATE_DNS_AUTO", "1", "0")));
    p(format!("wifi_captive_fix={}", ctx.boolv("WIFI_CAPTIVE_FIX", "1", "0")));
    // r219: AI 自学习状态 (learnai.stats 守护节流落盘)。
    p(format!("learn_ai={}", ctx.boolv("LEARN_AI", "1", "1")));
    let lai = parse_kv(&ctx.data.join("run/learnai.stats"));
    for k in ["learnai_samples", "learnai_blocks", "learnai_entries",
              "learnai_top1", "learnai_top2", "learnai_top3", "learnai_top4", "learnai_top5"] {
        p(format!("{}={}", k, kv_get(&lai, k)));
    }
    p(format!("night_start={}", ctx.cfgv("NIGHT_START", "23:00")));
    p(format!("night_end={}", ctx.cfgv("NIGHT_END", "07:00")));
    p(format!("observe_on={}", ctx.boolv("BLOCK_OBSERVE", "1", "1")));
    p(format!(
        "night_active={}",
        if night_state || ctx.cfg_raw("NIGHT_SAVED_MODE") == "2" { 1 } else { 0 }
    ));
    // rules_sync.state / rules_verify.txt
    let rss = parse_kv(&ctx.data.join("run/rules_sync.state"));
    let rvt = parse_kv(&ctx.data.join("run/rules_verify.txt"));
    let dirty = kv_get(&rss, "dirty");
    p(format!("rules_sync_dirty={}", if dirty.is_empty() { "0" } else { dirty }));
    p(format!("rules_synced_at={}", kv_get(&rss, "synced_at")));
    p(format!("rules_synced_block={}", kv_get(&rss, "synced_block")));
    p(format!("rules_verify_missing={}", kv_get(&rvt, "missing")));
    p(format!("rules_verify_at={}", kv_get(&rvt, "at")));
    // 待生效更新
    let pend = parse_kv(Path::new("/data/adb/modules_update/nora_adblock/module.prop"));
    let pend_vc = kv_get(&pend, "versionCode").to_string();
    p(format!("module_version_code={}", mvc));
    if !pend_vc.is_empty() && pend_vc != mvc {
        p("update_pending=1".into());
        p(format!("pending_version_code={}", pend_vc));
    } else {
        p("update_pending=0".into());
        p("pending_version_code=".into());
    }
    p(root_info(ctx).trim_end_matches('\n').to_string());
    // 慢计数缓存（.status_slow.env，service 预热维护；过期只标年龄，
    // 不在面板路径跑 iptables 全表——与 shell 口径一致）
    let ss = parse_kv(&ctx.data.join("run/.status_slow.env"));
    let ss_at = kv_i64(&ss, "at");
    let ss_age = if ss_at == 0 { 9999 } else { (now - ss_at).max(0) };
    let ss_age = if ss_at != 0 && now < ss_at { 9999 } else { ss_age };
    p(format!("status_slow_age={}", ss_age));
    if ss_age >= 30 {
        spawn_detached(ctx, &[&crate::util::self_exe_string(&(ctx.moddir.join("nora-adblockd"))), "panel-slow-refresh"]);
    }
    // r111: boxproxy.state 与慢缓存按新旧统一口径（boxproxy_decide），
    // exemptions 跟 state 文件走，proxy_uid 慢缓存缺时查 packages.list。
    let st = parse_kv(&ctx.data.join("run/boxproxy.state"));
    let st_checked_epoch = epoch_of(kv_get(&st, "checked"))
        .map(|e| e - tzoff)
        .unwrap_or(0);
    let (bp, exemptions) = boxproxy_decide(
        kv_get(&ss, "boxproxy"),
        ss_at,
        kv_get(&st, "boxproxy"),
        st_checked_epoch,
        kv_get(&st, "exemptions"),
    );
    p(format!("boxproxy={}", bp));
    if bp == "present" {
        p(format!("exemptions={}", exemptions));
        p("proxy_found=1".into());
        let mut puid = kv_get(&ss, "proxy_uid").to_string();
        if puid.is_empty() {
            let pl = env_path("NORA_PACKAGES_LIST")
                .unwrap_or_else(|| PathBuf::from("/data/system/packages.list"));
            if let Some(text) = read_lossy(&pl) {
                for line in text.lines() {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    if f.len() >= 2 && f[0] == "com.boxproxy.box" {
                        puid = f[1].to_string();
                        break;
                    }
                }
            }
        }
        p(format!("proxy_uid={}", puid));
    } else {
        p("exemptions=off".into());
        p("proxy_found=0".into());
        p("proxy_uid=".into());
    }
    // r154: Box 模式（tproxy/redirect/tun/unknown）+ 证据，state
    // v2 与慢缓存谁有读谁；旧 state 无 mode 字段时报 unknown/absent。
    let box_mode = {
        let m = kv_get(&st, "mode");
        if !m.is_empty() {
            m.to_string()
        } else {
            let m2 = kv_get(&ss, "box_mode");
            if !m2.is_empty() {
                m2.to_string()
            } else if bp == "present" {
                "unknown".to_string()
            } else {
                "absent".to_string()
            }
        }
    };
    p(format!("box_mode={}", box_mode));
    p(format!("box_evidence={}", kv_get(&st, "evidence")));
    p(format!("daemon_bin_version={}", stb));
    p(format!("running_version={}", stv));
    p(format!("running_version_log={}", kv_get(&ss, "running_version_log")));
    p(format!("module_version={}", mv));
    if !stv.is_empty() && !stb.is_empty() && stv != stb {
        p("daemon_stale=1".into());
        p(format!(
            "daemon_stale_note=运行中的守护是 {}（pid {}），当前二进制是 {}",
            stv, curpid, stb
        ));
    } else {
        p("daemon_stale=0".into());
        p("daemon_stale_note=".into());
    }
    let (pf_pid2, _) = pidfile(ctx);
    p(format!("daemon_pid={}", pf_pid2));
    // r116: observe 直读文件计数（慢缓存开机未刷时恒 0 假报，
    // diag 0250 BLOCK_OBSERVE=1 却 observe_rows=0）
    {
        // 大文件不整读: 行数用慢缓存(过期也只是诊断口径), 列数/样本读头 4KB
        let obs_path = ctx.data.join("run/block_observe.tsv");
        let obs_size = file_size(&obs_path);
        let head = read_head(&obs_path, 4096);
        let first = head.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        let rows_n = if obs_size <= 2_000_000 {
            read_lossy(&obs_path)
                .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0)
        } else {
            kv_get(&ss, "observe_rows").parse().unwrap_or(0)
        };
        p(format!("observe_rows={}", rows_n));
        p(format!("observe_cols={}", if first.is_empty() { 0 } else { first.split('\t').count() }));
        p(format!("observe_sample={}", first.replace('\t', "|").chars().take(120).collect::<String>()));
    }
    for (out_k, in_k, dflt) in [
        ("queue_0_drops", "queue_0_drops", "0"),
        ("queue_1_drops", "queue_1_drops", "0"),
        ("queue_2_drops", "queue_2_drops", "0"),
        ("queue_3_drops", "queue_3_drops", "0"),
        ("ipv6_default_route", "ipv6_default_route", "0"),
        ("ipv6_global_addr", "ipv6_global_addr", "0"),
        ("connmark_allow_hits", "connmark_allow_hits", "0"),
        ("connmark_drop_hits", "connmark_drop_hits", "0"),
        ("connmark_filter_allow_hits", "connmark_filter_allow_hits", "0"),
        ("verdict_fail", "verdict_fail", "0"),
    ] {
        let v = kv_get(&ss, in_k);
        p(format!("{}={}", out_k, if v.is_empty() { dflt } else { v }));
    }
    let mut ar_n = 0usize;
    if let Some(text) = read_lossy(&ctx.data.join("app_rules.tsv")) {
        for line in text.lines() {
            let t = line.trim_start_matches(' ');
            if !t.is_empty() && !t.starts_with('#') {
                ar_n += 1;
            }
        }
    }
    p(format!("app_rules={}", ar_n));
    drop(p);
    sec_ipblk_status(ctx, out, &ss);
}

// ---------- ipblk 状态（ipblk_status_compute 文件口径） ----------
fn valid_chain(v: &str, dflt: &str) -> String {
    if !v.is_empty()
        && v.len() <= 28
        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        v.to_string()
    } else {
        dflt.to_string()
    }
}

fn sec_ipblk_status(ctx: &Ctx, out: &mut String, ss: &HashMap<String, String>) {
    let mut p = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    let mode_raw = ctx.cfgv("IPBLK_MODE", "1");
    let mode = if matches!(mode_raw.as_str(), "0" | "1" | "2") { mode_raw } else { "1".into() };
    let enabled = if mode == "2" { "1" } else { "0" };
    let backend_kv = parse_kv(&ctx.data.join("run/ipblk.backend"));
    let backend = {
        // r189: 显示实际生效后端 (ipblk.apply), 直写失败回退
        // 时不再拿探测缓存冒充直写; apply 无记录才用缓存。
        let apply_kv = parse_kv(&ctx.data.join("run/ipblk.apply"));
        let ab = kv_get(&apply_kv, "backend");
        let b = if matches!(ab, "kernel" | "xkernel" | "ipset" | "nft" | "iptables" | "none") {
            ab
        } else {
            kv_get(&backend_kv, "backend")
        };
        // r155: 旧缓存 backend=ebpf 已作废，按未探测报（下轮 sync 重探 ipset 链）
        if b.is_empty() || b == "ebpf" { "unknown".to_string() } else { b.to_string() }
    };
    let ipt6 = if kv_get(&backend_kv, "ipt6") == "1" { "1" } else { "0" };
    let backend_label = match backend.as_str() {
        "unknown" => "未探测（下轮 sync/apply 时探测）".to_string(),
        "kernel" => "自研内核直写（netlink hash:net）".to_string(),
        "xkernel" => "自研集合（内核规则树）".to_string(),
        "ipset" => "ipset 集合（hash:net，内置）".to_string(),
        "nft" => "nftables 命名集合".to_string(),
        "iptables" => {
            if ipt6 == "1" {
                "iptables 分桶链（v4 + v6）".into()
            } else {
                "iptables 分桶链（只有 v4，没有可用 ip6tables）".into()
            }
        }
        "none" => "无可用后端（IP 层降级，守护 QUIC 解析兜底）".to_string(),
        _ => "不可用".to_string(),
    };
    let max_ovr: i64 = read_lossy(&ctx.data.join("run/ipblk.maxovr"))
        .and_then(|t| t.lines().next().map(|s| s.trim().parse().unwrap_or(0)))
        .unwrap_or(0);
    // r202 与 ipblk::max 同口径分档 (0/旧默认8192=自动)
    let cfg_max: i64 = ctx.cfgv("IPBLK_MAX", "0").parse().unwrap_or(0);
    let ipblk_max = if max_ovr > 0 {
        max_ovr.min(131072)
    } else if cfg_max > 0 && cfg_max != 8192 {
        cfg_max.min(131072)
    } else {
        match backend.as_str() {
            "kernel" | "ipset" | "nft" | "xkernel" => 65536,
            _ => 16384,
        }
    };
    // r116: ipblk_mode 已由 sec_status 输出，这里不重复（diag status 双份）
    p(format!("ipblk_enable={}", enabled));
    p(format!("ipblk_scope={}", crate::ipblk::SCOPE));
    p(format!("ipblk_backend={}", backend));
    p(format!("ipblk_backend_label={}", backend_label));
    p(format!("ipblk_max={}", ipblk_max));
    p(format!("ipblk_ipt6={}", ipt6));
    p(format!(
        "ipblk_chain4={}",
        valid_chain(&ctx.cfgv("IPBLK_CHAIN4", "NORA_AD_IP"), "NORA_AD_IP")
    ));
    p(format!(
        "ipblk_chain6={}",
        valid_chain(&ctx.cfgv("IPBLK_CHAIN6", "NORA_AD_IP6"), "NORA_AD_IP6")
    ));
    p(format!("ipblk_interval_h={}", ctx.cfgv("IPBLOCK_INTERVAL_H", "2")));
    p(format!("ipblk_upstream={}", ctx.cfgv("IPBLOCK_UPSTREAM", "223.5.5.5")));
    p(format!("ipblk_upstream2={}", ctx.cfgv("IPBLOCK_UPSTREAM2", "119.29.29.29")));
    let bf = parse_kv(&ctx.data.join("run/ipblock.state"));
    let done_epoch: i64 = read_lossy(&ctx.data.join("run/ipblk.refresh.done"))
        .and_then(|t| t.split_whitespace().next().map(|s| s.parse().unwrap_or(0)))
        .unwrap_or(0);
    let lr_fmt = if done_epoch > 0 {
        stamp(done_epoch + tz_offset_s())
    } else {
        String::new()
    };
    if done_epoch > 0 {
        p(format!("ipblk_build_last_run={}", lr_fmt));
        p("ipblk_build_last_run_src=done".into());
    } else {
        p(format!("ipblk_build_last_run={}", kv_get(&bf, "last_run")));
        p("ipblk_build_last_run_src=state".into());
    }
    p(format!("ipblk_build_last_done={}", lr_fmt));
    let (ip_refreshing, ip_refresh_age, ip_refresh_pid, ip_refresh_stale) =
        ipblk_refresh_state(&ctx.data);
    p(format!("ipblk_refreshing={}", if ip_refreshing { 1 } else { 0 }));
    p(format!("ipblk_refresh_age_s={}", ip_refresh_age));
    p(format!("ipblk_refresh_pid={}", ip_refresh_pid));
    p(format!("ipblk_refresh_stale_lock={}", if ip_refresh_stale { 1 } else { 0 }));
    let queried = kv_i64(&bf, "queried");
    let domain_base = parse_kv(&ctx.data.join("run/counts.env"))
        .get("block")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(|| count_domains(&ctx.listdir.join("blocklist.txt")) as i64);
    let _ = domain_base;
    p(format!("ipblk_fail_unqueried={}", if kv_get(&bf, "kind") == "refresh" && !ip_refreshing { (kv_i64(&bf, "domains_block") - queried).max(0) } else { -1 }));
    p(format!("ipblk_fail_note={}", kv_get(&bf, "note")));
    p(format!("ipblk_build_kind={}", kv_get(&bf, "kind")));
    p(format!("ipblk_build_ok={}", kv_get(&bf, "ok")));
    p(format!("ipblk_build_note={}", kv_get(&bf, "note")));
    p(format!("ipblk_build_queried={}", kv_get(&bf, "queried")));
    p(format!("ipblk_build_query_ok={}", kv_get(&bf, "query_ok")));
    p(format!("ipblk_build_query_fail={}", kv_get(&bf, "query_fail")));
    p(format!("ipblk_build_fail_domains={}", kv_get(&bf, "fail_domains")));
    p(format!("ipblk_build_fail_nodata={}", kv_get(&bf, "fail_nodata")));
    p(format!("ipblk_build_fail_examples={}", kv_get(&bf, "fail_examples")));
    p(format!("ipblk_build_domains_block={}", kv_get(&bf, "domains_block")));
    p(format!("ipblk_build_ips4={}", kv_get(&bf, "ips4")));
    p(format!("ipblk_build_ips6={}", kv_get(&bf, "ips6")));
    p(format!("ipblk_build_vetoed={}", kv_get(&bf, "ips_vetoed")));
    p(format!("ipblk_build_cache_total={}", kv_get(&bf, "cache_total")));
    let ips4 = kv_i64(&bf, "ips4");
    let ips6 = kv_i64(&bf, "ips6");
    let build_reason = if ips4 + ips6 > 0 {
        "ok".to_string()
    } else if domain_base == 0 {
        "no_domains".to_string()
    } else if queried == 0 {
        "not_queried".to_string()
    } else if !kv_get(&bf, "note").is_empty() {
        kv_get(&bf, "note").to_string()
    } else {
        "no_ips".to_string()
    };
    p(format!("ipblk_build_reason={}", build_reason));
    p(format!("ipblk_domain_base={}", domain_base));
    let bin_ok = ctx.moddir.join("nora-ipblock").exists()
        || ctx.moddir.join("bin/nora-ipblock-arm64").exists()
        || ctx.moddir.join("bin/nora-ipblock-amd64").exists();
    p(format!("ipblk_bin={}", if bin_ok { "ok" } else { "missing" }));
    // apply 文件原样（合法键、去重首现、剥 CR）
    let apply = parse_kv(&ctx.data.join("run/ipblk.apply"));
    let mut seen = HashSet::new();
    let mut chain4_apply = String::new();
    let mut cap_dropped = "0".to_string();
    let mut applied_total_raw = String::new();
    if let Some(text) = read_lossy(&ctx.data.join("run/ipblk.apply")) {
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if let Some(eq) = line.find('=') {
                let k = &line[..eq];
                if !k.is_empty()
                    && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && seen.insert(k.to_string())
                {
                    // r116: applied_total 后面按 live 统一输出一份，不透传重复
                    if k != "applied_total" {
                        p(line.to_string());
                    }
                    match k {
                        "chain4" => chain4_apply = line[eq + 1..].to_string(),
                        "cap_dropped" => cap_dropped = line[eq + 1..].to_string(),
                        "applied_total" => applied_total_raw = line[eq + 1..].to_string(),
                        _ => {}
                    }
                }
            }
        }
    }
    let _ = apply;
    if cap_dropped.is_empty() || !cap_dropped.chars().all(|c| c.is_ascii_digit()) {
        cap_dropped = "0".into();
    }
    let ss_or = |k: &str, d: &str| -> String {
        let v = kv_get(ss, k);
        if v.is_empty() { d.to_string() } else { v.to_string() }
    };
    p(format!("ipblk_rules4={}", ss_or("ipblk_rules4", "0")));
    p(format!("ipblk_rules6={}", ss_or("ipblk_rules6", "0")));
    if !chain4_apply.is_empty() {
        p(format!("ipblk_chain_name={}", chain4_apply));
    }
    p(format!("ipblk_cap_dropped={}", cap_dropped));
    // r116: 慢缓存 0 时直数清单（开机慢刷新未跑恒假 0）
    let list_total: i64 = ss_or("ipblk_list_total", "0").parse().unwrap_or(0);
    let list_total = if list_total > 0 {
        list_total
    } else {
        read_lossy(&ctx.data.join("run/ipblock.list"))
            .map(|t| t.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).count() as i64)
            .unwrap_or(0)
    };
    p(format!("ipblk_list_total={}", list_total));
    p(format!("ipblk_pkt4={}", ss_or("ipblk_pkt4", "0")));
    p(format!("ipblk_pkt6={}", ss_or("ipblk_pkt6", "0")));
    let live_raw = ss_or("ipblk_set_entries", "");
    // r124: 慢缓存假 0 不盖 apply 真条数,取大
    let live: i64 = live_raw
        .parse::<i64>()
        .unwrap_or(0)
        .max(applied_total_raw.parse().unwrap_or(0));
    p(format!("ipblk_set_entries={}", live));
    p(format!("applied_total={}", live));
    let fallback_path = ctx.data.join("run/ipblock.fallback");
    if fallback_path.exists() {
        let reason = read_lossy(&fallback_path)
            .map(|t| t.lines().next().unwrap_or("").trim_end_matches('\r').to_string())
            .unwrap_or_default();
        p("ipblk_fallback=1".into());
        p(format!("ipblk_fallback_reason={}", reason));
        if enabled != "1" {
            p("ipblk_unavailable=0".into());
            p("ipblk_reason=档位不是第 2 项「IP 拦截」（在上面的下拉里选它，卡里的开关也跟着它）".into());
        } else {
            p("ipblk_unavailable=1".into());
            p(format!(
                "ipblk_reason=IP 拦截后端起不来（档位保持 2，443 由守护 QUIC 解析/内核回落拒绝兜底）：{}",
                reason
            ));
        }
    } else {
        p("ipblk_fallback=0".into());
        p("ipblk_fallback_reason=".into());
        if enabled != "1" {
            p("ipblk_unavailable=0".into());
            p("ipblk_reason=档位不是第 2 项「IP 拦截」（在上面的下拉里选它，卡里的开关也跟着它）".into());
        } else if backend == "none" {
            p("ipblk_unavailable=1".into());
            p("ipblk_reason=无可用后端：IP 层降级，UDP443 由守护 QUIC 解析兜底；点「诊断」看逐项结论".into());
        } else if backend == "unknown" {
            p("ipblk_unavailable=0".into());
            p("ipblk_reason=后端还没探测过（下轮 sync/apply 时探测并缓存）".into());
        } else if live <= 0 {
            // r116: 档位2+后端已知但 0 条不报 "-" 假正常
            let ae = kv_get(&parse_kv(&ctx.data.join("run/ipblk.apply")), "apply_error").to_string();
            p("ipblk_unavailable=0".into());
            p(format!("ipblk_reason={}", if ae.is_empty() { "清单/灌装未完成，后台收敛中".to_string() } else { format!("灌装失败：{ae}") }));
        } else {
            p("ipblk_unavailable=0".into());
            p("ipblk_reason=-".into());
        }
    }
    // r115: 档位 2 已识别但后端 0 条（开机 apply 还没跑/被清链）：
    // 面板打开即后台收敛一次（120s 节流），不再等 service tick/
    // 手动重选档位才灌。回包不等待，下轮刷新条数上来。
    if enabled == "1" && live <= 0 && !fallback_path.exists() {
        let stamp = ctx.data.join("run/.ipblk_panel_ensure.stamp");
        let at: i64 = read_lossy(&stamp)
            .and_then(|t| t.split_whitespace().next().map(|x| x.parse().unwrap_or(0)))
            .unwrap_or(0);
        let up = uptime_s();
        if at <= 0 || up - at >= 30 || up < at {
            let _ = std::fs::write(&stamp, format!("{}\n", up));
            spawn_self_detached(ctx, &["mode-converge", "2"]);
        }
    }
    let net = parse_kv(&ctx.data.join("run/ipblk.net"));
    let nb_raw = kv_get(&net, "net_bypass");
    let nb = if nb_raw.is_empty() { "off" } else { nb_raw };
    p(format!("ipblk_net_bypass={}", nb));
    for k in ["net_dev", "net_table", "net_fake", "net_note", "net_egress", "net_hijacked", "net_active"] {
        p(format!("ipblk_{}={}", k, kv_get(&net, k)));
    }
    let verdict = match nb {
        "on" => format!(
            "DNS 出口正常：解析从物理网络 {} 出去，绕开 tun；本轮另有 {} 个域名返回 198.18/0.0.0.0/127.x 假地址，已逐条剔除（规则只在建表期间挂着，跑完已拆）",
            kv_get(&net, "net_egress"),
            kv_i64(&net, "net_fake")
        ),
        "fail" => format!(
            "可选旁路未建成（{}）；不等于劫持，假地址已逐条剔除",
            kv_get(&net, "net_note")
        ),
        "off" => "旁路已关（IPBLK_NET_BYPASS=0）：解析走系统默认出口，假地址/本机地址会被整条滤掉".into(),
        _ => "还没有跑过解析，当前是否被劫持未知".into(),
    };
    p(format!("ipblk_net_verdict={}", verdict));
    // state_class / state_text
    let apply_kv = parse_kv(&ctx.data.join("run/ipblk.apply"));
    let fake_n = kv_i64(&net, "net_fake");
    // r116: 清单条数慢缓存缺失时直数 ipblock.list（小文件），
    // state_class 读 apply 落盘值（旧版读不存在的 last_epoch 恒 idle）
    let list_total_n: i64 = list_total; // 上面已算, 不再重读 ipblock.list
    let apply_class = kv_get(&apply_kv, "state_class").to_string();
    let state_class = if enabled == "1" && live <= 0 && list_total_n > 0 {
        if apply_class == "error" { "error" } else { "pending" }
    } else if kv_get(&net, "net_hijacked") == "1" {
        "hijacked"
    } else if fake_n > 50 {
        "fake"
    } else if live > 0 {
        "active"
    } else if !apply_class.is_empty() {
        // leak-free: map known classes, else idle
        match apply_class.as_str() {
            "off" => "off",
            "error" => "error",
            "applying" => "pending",
            _ => "idle",
        }
    } else {
        "idle"
    };
    p(format!("ipblk_state_class={}", state_class));
    let list_total = list_total_n.to_string();
    let apply_err = kv_get(&apply_kv, "apply_error").to_string();
    let mut state_text = if live > 0 {
        format!("内核生效 {} 条（聚合后）", live)
    } else if enabled == "1" && list_total_n > 0 {
        if apply_err.is_empty() {
            "清单已就绪但内核 0 条，后台收敛灌装中（下轮刷新看条数）".to_string()
        } else {
            format!("清单已就绪但内核 0 条，灌装失败：{apply_err}")
        }
    } else {
        "内核未生效（0 条）".to_string()
    };
    if list_total != "0" && !list_total.is_empty() {
        state_text.push_str(&format!("；清单 {} 条", list_total));
    }
    if fake_n > 0 {
        state_text.push_str(&format!("；已剔除假地址 {} 个", fake_n));
    }
    p(format!("ipblk_state_text={}", state_text));
    // app uid 计数
    let (mut allow_n, mut block_n) = (0usize, 0usize);
    {
        let mut m: HashMap<i64, String> = HashMap::new();
        if let Some(text) = read_lossy(&ctx.data.join("app_rules.tsv")) {
            for line in text.lines() {
                let f: Vec<&str> = line.split(|c| c == ' ' || c == '\t').filter(|s| !s.is_empty()).collect();
                if f.len() < 3 || f[0].starts_with('#') {
                    continue;
                }
                if let Ok(uid) = f[1].parse::<i64>() {
                    if uid >= 10000 && (f[2] == "allow" || f[2] == "block") {
                        m.insert(uid, f[2].to_string());
                    }
                }
            }
        }
        for v in m.values() {
            if v == "allow" {
                allow_n += 1;
            } else {
                block_n += 1;
            }
        }
    }
    p(format!("app_uid_allow={}", allow_n));
    p(format!("app_uid_block={}", block_n));
    p("app_uid_chain4=NORA_APP_UID".into());
    p("app_uid_chain6=NORA_APP_UID6".into());
    let qg = parse_kv(&ctx.data.join("run/ipblk.quicguard"));
    p(format!("ipblk_quic_guard={}", kv_get(&qg, "guard")));
    p(format!("ipblk_doq_guard={}", kv_get(&qg, "doq")));
    p(format!("ipblk_quic_guard_note={}", kv_get(&qg, "note")));
    p(format!("ipblk_chain_live4={}", kv_get(ss, "ipblk_chain_live4")));
    p(format!("ipblk_chain_live6={}", kv_get(ss, "ipblk_chain_live6")));
    let net_reason = if nb == "fail" {
        if fake_n > 0 {
            format!("解析被代理劫持（已滤掉 {} 个假地址）：{}", fake_n, kv_get(&net, "net_note"))
        } else {
            kv_get(&net, "net_note").to_string()
        }
    } else {
        "-".to_string()
    };
    p(format!("ipblk_net_reason={}", net_reason));
}

// ---------- 应用收集（packages.xml + packages.list + cmd 双开） ----------
struct AppEntry {
    pkg: String,
    uid: i64,
}
fn packages_xml(ctx: &Ctx) -> Vec<(String, i64, String, i64)> {
    packages_xml_mode(ctx, false)
}
fn packages_xml_mode(ctx: &Ctx, force: bool) -> Vec<(String, i64, String, i64)> {
    // (pkg, uid, apk_path, publicFlags)；按 mtime+size 缓存同 shell
    let px = env_path("NORA_PACKAGES_XML")
        .unwrap_or_else(|| PathBuf::from("/data/system/packages.xml"));
    let sig = std::fs::metadata(&px)
        .map(|m| {
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            format!("{}-{}", mt, m.len())
        })
        .unwrap_or_default();
    let cache = ctx.data.join("run/.packages_xml.cache");
    let stamp_path = ctx.data.join("run/.packages_xml.stamp");
    if !force {
        // r115: 开机 packages.xml 被系统重写、签名必变，旧版首开
        // 面板同步重解析整份 xml。有缓存先回缓存（应用表分钟级
        // 变化无感），后台 apps-refresh 刷新；无缓存才现解析。
        if let Some(text) = read_lossy(&cache) {
            let out = parse_packages_xml_cache(&text);
            if !out.is_empty() {
                let fresh = read_lossy(&stamp_path)
                    .map(|old| old.trim() == sig)
                    .unwrap_or(false);
                if !fresh {
                    spawn_apps_refresh(ctx);
                }
                return out;
            }
        }
    }
    let Some(text) = read_lossy(&px) else { return Vec::new() };
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("<package ") {
            continue;
        }
        let attr = |key: &str| -> String {
            let pat = format!("{}=\"", key);
            if let Some(i) = line.find(&pat) {
                let rest = &line[i + pat.len()..];
                if let Some(e) = rest.find('"') {
                    return rest[..e].to_string();
                }
            }
            String::new()
        };
        let name = attr("name");
        let mut path = attr("codePath");
        if !path.is_empty() && !path.ends_with(".apk") {
            path = format!("{}/base.apk", path);
        }
        let mut uid_s = attr("userId");
        if uid_s.is_empty() {
            uid_s = attr("sharedUserId");
        }
        let flags_s = attr("publicFlags");
        if !name.is_empty() {
            if let Ok(uid) = uid_s.parse::<i64>() {
                let flags = if flags_s.is_empty() { 0 } else { flags_s.parse().unwrap_or(0) };
                out.push((name, uid, path, flags));
            }
        }
    }
    if !out.is_empty() && !sig.is_empty() {
        let body: String = out
            .iter()
            .map(|(n, u, pth, f)| format!("{}\t{}\t{}\t{}\n", n, u, pth, f))
            .collect();
        if crate::util::write_file_atomic(&cache, body.as_bytes()).is_ok() {
            let _ = std::fs::write(&stamp_path, format!("{}\n", sig));
        }
    }
    out
}
fn parse_packages_xml_cache(text: &str) -> Vec<(String, i64, String, i64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() >= 2 {
            if let Ok(uid) = f[1].parse::<i64>() {
                out.push((
                    f[0].to_string(),
                    uid,
                    f.get(2).unwrap_or(&"").to_string(),
                    f.get(3).and_then(|s| s.parse().ok()).unwrap_or(0),
                ));
            }
        }
    }
    out
}

fn run_cmd(args: &[&str]) -> String {
    // r180: 面板读链走 gate, 预算 1.5s 内拿不到回空走缓存口径
    let _slot = if !args.is_empty() && crate::ipt::is_ipt_bin(args[0]) {
        match crate::ipt::ipt_slot_wait(std::time::Duration::from_millis(1500)) {
            Some(g) => Some(g),
            None => return String::new(),
        }
    } else { None };
    // r115: pm/cmd binder 在开机 system_server 忙时可挂十几秒，
    // 旧版无超时同步等 = 面板 core 顶满 8s 超时、退出重进好几次
    // 才读到配置。2s 硬超时杀掉回空，调用方走文件/缓存口径。
    let mut child = match std::process::Command::new(args[0])
        .args(&args[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return String::new(),
    };
    let deadline = Instant::now() + std::time::Duration::from_millis(2000);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return String::new();
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => return String::new(),
        }
    }
    use std::io::Read as _;
    let mut buf = Vec::new();
    if let Some(mut so) = child.stdout.take() {
        let _ = so.read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn spawn_apps_refresh(ctx: &Ctx) {
    // 单飞：锁目录 60s 内只起一份后台刷新
    let lock = ctx.data.join("run/.apps_refresh.lockdir");
    if lock.is_dir() {
        let stale = std::fs::metadata(&lock)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() > 60)
            .unwrap_or(false);
        if !stale {
            return;
        }
        let _ = std::fs::remove_dir_all(&lock);
    }
    if std::fs::create_dir(&lock).is_err() {
        return;
    }
    let exe = crate::util::self_exe_string(&(ctx.moddir.join("nora-adblockd")));
    spawn_detached(ctx, &[&exe, "apps-refresh"]);
}

pub fn apps_refresh_cmd(_args: &[String]) -> i32 {
    let ctx = Ctx::new();
    let _ = std::fs::remove_file(ctx.data.join("run/.apk_paths.stamp"));
    let _ = apk_paths_fallback(&ctx);
    let _ = packages_xml_mode(&ctx, true);
    let _ = apps_collect_mode(&ctx, true, true);
    let _ = std::fs::remove_dir_all(ctx.data.join("run/.apps_refresh.lockdir"));
    0
}

fn apps_collect(ctx: &Ctx) -> Vec<AppEntry> {
    apps_collect_mode(ctx, false, false)
}
// allow_binder=false（recent/core 首屏）：只用缓存+文件，绝不跑
// pm/cmd；force=true（后台刷新）：真枚举并回填缓存。
fn apps_collect_mode(ctx: &Ctx, allow_binder: bool, force: bool) -> Vec<AppEntry> {
    let pl = env_path("NORA_PACKAGES_LIST")
        .unwrap_or_else(|| PathBuf::from("/data/system/packages.list"));
    let px = env_path("NORA_PACKAGES_XML")
        .unwrap_or_else(|| PathBuf::from("/data/system/packages.xml"));
    // r111: 缓存先行。旧版每次先跑 pm list users（binder 往返，
    // vivo 实测 apps 段 269-674ms 主因）才查缓存。现只按
    // packages.xml/list 的 mtime+size 签名命中缓存（1h TTL 兜底
    // 用户增删），pm/cmd 枚举只在缓存失效时跑。
    let sig = format!("v2|{}|{}", file_sig(&px), file_sig(&pl));
    let cache = ctx.data.join("run/.apps_collect.cache");
    let stamp_path = ctx.data.join("run/.apps_collect.stamp");
    if let Some(old) = read_lossy(&stamp_path) {
        let mut lines = old.lines();
        let old_sig = lines.next().unwrap_or("");
        let old_at: i64 = lines.next().and_then(|l| l.trim().parse().ok()).unwrap_or(0);
        let fresh = old_sig == sig && now_epoch() - old_at < 3600;
        if fresh || !force {
            // r115: 签名变（开机重写 packages.xml）也先回旧缓存，
            // 后台刷新；旧版首开同步 pm/cmd 枚举拖死 core。
            if let Some(text) = read_lossy(&cache) {
                let mut out = Vec::new();
                for line in text.lines() {
                    let f: Vec<&str> = line.split('\t').collect();
                    if f.len() >= 2 {
                        if let Ok(uid) = f[1].parse::<i64>() {
                            out.push(AppEntry { pkg: f[0].to_string(), uid });
                        }
                    }
                }
                if !out.is_empty() {
                    if !fresh {
                        spawn_apps_refresh(ctx);
                    }
                    return out;
                }
            }
        }
    }
    // 用户枚举（双开）——仅后台刷新/工具页且无缓存时；core 首屏
    // allow_binder=false 直接跳过（文件口径已够 recent 归属）。
    let mut uraw = String::new();
    if allow_binder || force {
        uraw = run_cmd(&["pm", "list", "users"]);
        if !uraw.contains("UserInfo{") {
            uraw = run_cmd(&["cmd", "user", "list"]);
        }
    }
    let mut users: Vec<i64> = Vec::new();
    for line in uraw.lines() {
        if let Some(i) = line.find("UserInfo{") {
            let rest = &line[i + 9..];
            if let Some(e) = rest.find(':') {
                if let Ok(u) = rest[..e].parse::<i64>() {
                    users.push(u);
                }
            }
        }
    }
    users.sort_unstable();
    users.dedup();
    users.truncate(8);
    if !users.contains(&0) {
        users.insert(0, 0);
    }
    if !users.contains(&999) {
        users.push(999);
    }
    let mut out: Vec<AppEntry> = Vec::new();
    for (name, uid, _, _) in packages_xml_mode(ctx, force) {
        out.push(AppEntry { pkg: name, uid });
    }
    if let Some(text) = read_lossy(&pl) {
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 2 {
                if let Ok(uid) = f[1].parse::<i64>() {
                    out.push(AppEntry { pkg: f[0].to_string(), uid });
                }
            }
        }
    }
    for u in if allow_binder || force { &users[..] } else { &[][..] } {
        let text = run_cmd(&["cmd", "package", "list", "packages", "-U", "--user", &u.to_string()]);
        for line in text.lines() {
            // package:<pkg> uid:<uid>
            if let Some(rest) = line.strip_prefix("package:") {
                if let Some(i) = rest.rfind(" uid:") {
                    let pkg = &rest[..i];
                    if !pkg.contains(' ') {
                        if let Ok(uid) = rest[i + 5..].trim().parse::<i64>() {
                            out.push(AppEntry { pkg: pkg.to_string(), uid });
                        }
                    }
                }
            }
        }
    }
    if !out.is_empty() {
        let body: String =
            out.iter().map(|e| format!("{}\t{}\n", e.pkg, e.uid)).collect();
        if crate::util::write_file_atomic(&cache, body.as_bytes()).is_ok() {
            let _ = std::fs::write(&stamp_path, format!("{}\n{}\n", sig, now_epoch()));
        }
    }
    out
}

fn app_labels(ctx: &Ctx) -> HashMap<String, (String, i64, String)> {
    // pkg -> (apk_path, epoch, label)，末行胜
    let mut map = HashMap::new();
    if let Some(text) = read_lossy(&ctx.data.join("run/app_labels.tsv")) {
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() >= 3 {
                map.insert(
                    f[0].to_string(),
                    (
                        f[1].to_string(),
                        f[2].parse().unwrap_or(0),
                        f.get(3).unwrap_or(&"").to_string(),
                    ),
                );
            }
        }
    }
    map
}

fn warm_labels_bg(ctx: &Ctx) {
    if ctx.data.join("run/.app_labels.lockdir").is_dir() {
        return;
    }
    // r127: 缺名多为解析不出的系统包，warm 跑完仍缺名时旧版每次
    // panel-data 都再起一份预热进程抢 CPU（面板打开越久越卡）。
    // 10 分钟内只起一次；recent/top/用户应用缺名另有同步解析兜底。
    let stamp = ctx.data.join("run/.app_labels.warm.at");
    let now = now_epoch();
    if let Some(old) = read_lossy(&stamp) {
        if let Ok(at) = old.trim().parse::<i64>() {
            if now - at < 600 {
                return;
            }
        }
    }
    let _ = std::fs::write(&stamp, format!("{now}\n"));
    // r121: Rust 预热（分段读 APK），不再走 shell warm
    let exe = crate::util::self_exe_string(&(ctx.moddir.join("bin/nora-adblockd-arm64")));
    spawn_detached(ctx, &["nice", "-n", "10", &exe, "app-labels-warm"]);
}

/// r121: 缺名同步解析（并行、限时），解析到的合并进缓存。
/// 拦截记录/应用规则打开即有真名，不等后台预热下一轮。
fn resolve_labels_sync(
    ctx: &Ctx,
    labels: &mut HashMap<String, (String, i64, String)>,
    want: &[(String, String)], // (pkg, apk_path)
    budget_ms: u64,
) {
    let mut seen_want = std::collections::HashSet::new();
    let todo: Vec<(String, String)> = want
        .iter()
        .filter(|(pkg, _)| seen_want.insert(pkg.clone()))
        .filter(|(pkg, apk)| {
            !apk.is_empty()
                && labels.get(pkg).map(|t| t.2.is_empty()).unwrap_or(true)
        })
        .cloned()
        .collect();
    if todo.is_empty() {
        return;
    }
    let jobs = std::sync::Arc::new(std::sync::Mutex::new(
        std::collections::VecDeque::from(todo),
    ));
    let (tx, rx) = std::sync::mpsc::channel::<(String, String, String)>();
    for _ in 0..8 {
        let tx = tx.clone();
        let jobs = jobs.clone();
        std::thread::spawn(move || loop {
            let job = jobs.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
            match job {
                Some((pkg, apk)) => {
                    let label = crate::applabel::apk_label(&apk);
                    if tx.send((pkg, apk, label)).is_err() {
                        break;
                    }
                }
                None => break,
            }
        });
    }
    drop(tx);
    let deadline = Instant::now() + std::time::Duration::from_millis(budget_ms);
    let now = now_epoch();
    let mut got = false;
    loop {
        let Some(remain) = deadline.checked_duration_since(Instant::now()) else { break };
        match rx.recv_timeout(remain) {
            Ok((pkg, apk, label)) => {
                if !label.is_empty() {
                    labels.insert(pkg, (apk, now, label));
                    got = true;
                }
            }
            Err(_) => break,
        }
    }
    if got {
        // r146: 写前重读合并，防与 warm 并发时小 map 覆盖大缓存
        for (pkg, v) in app_labels(ctx) {
            labels.entry(pkg).or_insert(v);
        }
        let mut rows: Vec<String> = labels
            .iter()
            .map(|(p, (a, e, l))| format!("{p}\t{a}\t{e}\t{l}"))
            .collect();
        rows.sort();
        let _ = crate::util::write_file_atomic(
            &ctx.data.join("run/app_labels.tsv"),
            (rows.join("\n") + "\n").as_bytes(),
        );
    }
}

/// detached self-exec 本二进制子命令（ipblk 本体入口，不再经 adblock.sh）
fn spawn_self_detached(ctx: &Ctx, args: &[&str]) {
    let exe = crate::util::self_exe_string(&(ctx.moddir.join("nora-adblockd")));
    let mut argv: Vec<&str> = vec![&exe];
    argv.extend_from_slice(args);
    spawn_detached(ctx, &argv);
}
fn spawn_detached(ctx: &Ctx, argv: &[&str]) {
    // 经自身 --detach：setsid + 关全部继承 fd，防占管理器/面板管道（r102/r106）
    let exe = crate::util::self_exe_string(&(ctx.moddir.join("nora-adblockd")));
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--detach").arg("--");
    for a in argv {
        cmd.arg(a);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let _ = cmd.spawn();
}

// ---------- recent / daemon / cloud / lists / top / observe / doh / apps ----------
// r125: 用户软件优先。旧分类 uid>=100000 一律 user（双开/多用户下
// 系统应用混进用户页，diag 1139 图一 android/healthconnect 排最前），
// 且排序键 (label,pkg) 让空 label 排最前。分类按 appId+flags+路径，
// 排序用户>已设规则>有中文名>有名字>无名，系统味包名无名沉底。
fn app_cat(uid: i64, path: &str, flags: Option<i64>) -> &'static str {
    let app_id = if uid >= 0 { uid % 100000 } else { uid };
    if app_id < 10000 {
        return "system";
    }
    if let Some(fl) = flags {
        if fl >= 0 && fl % 2 == 1 {
            return "system";
        }
    }
    if !path.is_empty() && !path.starts_with("/data/app/") {
        return "system";
    }
    "user"
}
fn system_like_pkg(pkg: &str) -> bool {
    pkg == "android"
        || pkg.starts_with("com.android.")
        || pkg.starts_with("com.coloros.")
        || pkg.starts_with("com.heytap.")
        || pkg.starts_with("com.oplus.")
        || pkg.starts_with("com.google.android.")
}
fn app_sort_rank(cat: &str, has_rule: bool, label: &str, pkg: &str) -> (u8, u8, u8) {
    let cat_r = if cat == "user" { 0 } else { 1 };
    let rule_r = if has_rule { 0 } else { 1 };
    let label_r = if label.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) {
        0
    } else if !label.is_empty() {
        1
    } else if system_like_pkg(pkg) {
        3
    } else {
        2
    };
    (cat_r, rule_r, label_r)
}

// r126: 域名归属（recent 与 observe Top 共用）：uid 选最像用户软件
// 的包，uid 认不出用学习映射/厂商种子推断，label 为真应用名。
struct Attribution {
    pkg_by_uid: HashMap<i64, String>,
    labels: HashMap<String, (String, i64, String)>,
    apk_of: HashMap<String, String>,
    pflags: HashMap<String, i64>,
    uid_by_domain: Vec<(String, i64)>,
}
/// r146: Android 16 packages.xml 是 ABX 二进制，文本解析恒空，
/// apk_of 全空 -> 同步解析/预热无路径可读，最近拦截与统计 Top
/// 只剩包名/未知应用（diag 1737 app_labels.tsv 仅 2KB、无
/// .packages_xml.cache）。回退 cmd package list packages -f
/// 拿 APK 路径，缓存 1h，core 首屏只读缓存不跑 binder 枚举
/// 全量（缓存缺失才跑一次，2s 硬超时）。
fn apk_paths_fallback(ctx: &Ctx) -> HashMap<String, String> {
    let cache = ctx.data.join("run/.apk_paths.cache");
    let stamp = ctx.data.join("run/.apk_paths.stamp");
    let fresh = read_lossy(&stamp)
        .and_then(|t| t.trim().parse::<i64>().ok())
        .map(|at| now_epoch() - at < 3600)
        .unwrap_or(false);
    if let Some(text) = read_lossy(&cache) {
        let mut map = HashMap::new();
        for line in text.lines() {
            if let Some((pkg, path)) = line.split_once('\t') {
                if !pkg.is_empty() && !path.is_empty() {
                    map.insert(pkg.to_string(), path.to_string());
                }
            }
        }
        if !map.is_empty() && fresh {
            return map;
        }
        if !map.is_empty() {
            // 过期先回旧缓存，后台 apps-refresh 顺带刷新路径缓存
            spawn_apps_refresh(ctx);
            return map;
        }
    }
    let mut text = run_cmd(&["cmd", "package", "list", "packages", "-f"]);
    if !text.contains("package:") {
        text = run_cmd(&["pm", "list", "packages", "-f"]);
    }
    let mut map = HashMap::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("package:") else { continue };
        let Some(i) = rest.rfind('=') else { continue };
        let (path, pkg) = (&rest[..i], rest[i + 1..].trim());
        if !pkg.is_empty() && !pkg.contains('=') && !path.is_empty() {
            map.insert(pkg.to_string(), path.to_string());
        }
    }
    if !map.is_empty() {
        let mut rows: Vec<String> = map.iter().map(|(k, v)| format!("{k}\t{v}")).collect();
        rows.sort();
        if crate::util::write_file_atomic(&cache, (rows.join("\n") + "\n").as_bytes()).is_ok() {
            let _ = std::fs::write(&stamp, format!("{}\n", now_epoch()));
        }
    }
    map
}
fn seed_label(pkg: &str) -> &'static str {
    match pkg {
        "com.coloros.alarmclock" => "时钟",
        "com.google.android.gms" => "Google Play 服务",
        "com.oplus.aiunit" => "AI 引擎",
        "com.oplus.metis" => "系统智能服务",
        "com.oplus.framework.network.drs" => "网络服务",
        _ => "",
    }
}
fn seed_domain_label(domain: &str) -> &'static str {
    let d = domain.to_ascii_lowercase();
    if d == "dns.alidns.com" || d.ends_with(".alidns.com") {
        "系统 DNS（推断）"
    } else if d.ends_with(".heytapmobi.com") || d.ends_with(".heytapdownload.com")
        || d.ends_with(".oppomobile.com") || d.ends_with(".coloros.com")
    {
        "ColorOS 系统服务（推断）"
    } else if d.ends_with(".gdtimg.com") || d.ends_with(".beacon.qq.com") {
        "腾讯广告统计（推断）"
    } else {
        ""
    }
}
fn attribution(ctx: &Ctx) -> Attribution {
    let apps = apps_collect(ctx);
    let mut pflags: HashMap<String, i64> = HashMap::new();
    let mut apk_of: HashMap<String, String> = HashMap::new();
    for (name, _, path, flags) in packages_xml(ctx) {
        apk_of.insert(name.clone(), path);
        pflags.insert(name, flags);
    }
    if apk_of.values().all(|v| v.is_empty()) || apk_of.len() < apps.len() / 2 {
        for (pkg, path) in apk_paths_fallback(ctx) {
            apk_of.entry(pkg).or_insert(path);
        }
    }
    let labels = app_labels(ctx);
    let mut pkg_by_uid: HashMap<i64, String> = HashMap::new();
    let mut score_by_uid: HashMap<i64, (u8, u8, u8)> = HashMap::new();
    for e in &apps {
        let path = apk_of.get(&e.pkg).map(|s| s.as_str()).unwrap_or("");
        let cat = app_cat(e.uid, path, pflags.get(&e.pkg).copied());
        let label = labels.get(&e.pkg).map(|t| t.2.as_str()).unwrap_or("");
        let score = app_sort_rank(cat, false, label, &e.pkg);
        if score_by_uid.get(&e.uid).map(|s| score < *s).unwrap_or(true) {
            score_by_uid.insert(e.uid, score);
            pkg_by_uid.insert(e.uid, e.pkg.clone());
        }
    }
    let mut uid_by_domain: Vec<(String, i64)> = Vec::new();
    if let Some(text) = read_lossy(&ctx.data.join("run/app_domains.tsv")) {
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 2 {
                if let Ok(u) = f[0].parse::<i64>() {
                    uid_by_domain.push((f[1].to_ascii_lowercase(), u));
                }
            }
        }
    }
    Attribution { pkg_by_uid, labels, apk_of, pflags, uid_by_domain }
}
impl Attribution {
    fn infer_pkg(&self, domain: &str) -> Option<String> {
        let d = domain.to_ascii_lowercase();
        let mut best: Option<(usize, i64)> = None;
        for (dom, u) in &self.uid_by_domain {
            if d == *dom || d.ends_with(&format!(".{dom}")) {
                if best.map(|(l, _)| dom.len() > l).unwrap_or(true) {
                    best = Some((dom.len(), *u));
                }
            }
        }
        if let Some((_, u)) = best {
            if let Some(p) = self.pkg_by_uid.get(&u).or_else(|| self.pkg_by_uid.get(&(u % 100000))) {
                return Some(p.clone());
            }
        }
        let seeds: &[(&str, &str)] = &[
            ("googleapis.com", "com.google.android.gms"),
            ("gstatic.com", "com.google.android.gms"),
            ("google.com", "com.google.android.gms"),
        ];
        for (suf, pkg) in seeds {
            if (d == *suf || d.ends_with(&format!(".{suf}")))
                && self.pkg_by_uid.values().any(|p| p == pkg)
            {
                return Some(pkg.to_string());
            }
        }
        None
    }
    fn resolve(&self, domain: &str, uid: i64) -> (String, String, bool) {
        let mut pkg = self.pkg_by_uid.get(&uid).cloned().unwrap_or_else(|| "-".into());
        if pkg == "-" && uid >= 100000 {
            if let Some(p) = self.pkg_by_uid.get(&(uid % 100000)) {
                pkg = p.clone();
            }
        }
        let mut inferred = false;
        if pkg == "-" {
            if let Some(p) = self.infer_pkg(domain) {
                pkg = p;
                inferred = true;
            }
        }
        let mut label = self.labels.get(&pkg).map(|t| t.2.clone()).unwrap_or_default();
        if label.is_empty() {
            label = seed_label(&pkg).to_string();
        }
        if label.is_empty() && pkg == "-" {
            label = seed_domain_label(domain).to_string();
            if !label.is_empty() {
                inferred = true;
            }
        }
        if label.is_empty() && pkg == "-" {
            // r152: 系统 uid 不在应用表（packages.list 只含应用 uid），
            // 按 AID 命名，不再显示未知应用
            label = match uid % 100000 {
                0 => "系统（root）",
                1000 => "系统",
                1001 => "电话服务",
                1013 => "媒体服务",
                1017 => "密钥服务",
                1020 => "多播 DNS",
                1023 => "媒体存储",
                1027 => "NFC 服务",
                1036 => "日志服务",
                1041 => "音频服务",
                1047 => "相机服务",
                1051 => "网络服务",
                1065 => "系统更新",
                1073 => "网络栈",
                9999 => "系统应用",
                u if u < 10000 => "系统服务",
                _ => "",
            }
            .to_string();
        }
        if label.is_empty() {
            label = if pkg != "-" { pkg.clone() } else { format!("未知应用 uid={uid}") };
        }
        if inferred && !label.is_empty() && !label.contains("推断") {
            label = format!("{label}（推断）");
        }
        (pkg, label, inferred)
    }
}
fn sec_recent(ctx: &Ctx, out: &mut String) {
    let stats = ctx.data.join("run/blocked_stats");
    let Some(text) = read_lossy(&stats) else { return };
    let mut attr = attribution(ctx);
    let mut rows: Vec<(String, String, String, i64, String, String, String)> = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() < 2 || f[0].contains('=') {
            continue;
        }
        if rows.len() >= 30 {
            break;
        }
        let uid: i64 = f.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
        let (pkg, label, _inferred) = attr.resolve(f[0], uid);
        let path = attr.apk_of.get(&pkg).map(|s| s.as_str()).unwrap_or("");
        let cat = app_cat(uid, path, attr.pflags.get(&pkg).copied());
        rows.push((
            f[0].to_string(),
            f[1].to_string(),
            f.get(2).unwrap_or(&"0").to_string(),
            uid,
            pkg,
            label,
            cat.to_string(),
        ));
    }
    let want: Vec<(String, String)> = rows
        .iter()
        .filter(|r| r.4 != "-" && r.5.is_empty())
        .map(|r| (r.4.clone(), attr.apk_of.get(&r.4).cloned().unwrap_or_default()))
        .collect();
    if !want.is_empty() {
        resolve_labels_sync(ctx, &mut attr.labels, &want, 800); // r146: 路径回退后真解析，300ms 不够系统大包
        for r in rows.iter_mut() {
            if r.5.is_empty() {
                if let Some(t) = attr.labels.get(&r.4) {
                    r.5 = t.2.clone();
                }
            }
        }
    }
    if rows.iter().any(|r| r.4 != "-" && r.5.is_empty()) {
        warm_labels_bg(ctx);
    }
    for r in rows {
        out.push_str(&format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\n", r.0, r.1, r.2, r.3, r.4, r.5, r.6));
    }
}

fn sec_daemon(ctx: &Ctx, out: &mut String) {
    let (mv, _) = ctx.module_prop();
    let bv = binary_version(ctx);
    let (bv, src) = if bv.is_empty() {
        (mv, "module_fallback")
    } else {
        (bv, "cache")
    };
    let (pf_pid, pf_ver) = pidfile(ctx);
    let (running, curpid) = daemon_running(ctx);
    let current = running && curpid == pf_pid && pid_owned(ctx, &pf_pid);
    out.push_str(&format!("pidfile_version={}\n", pf_ver));
    out.push_str(&format!("binary_version={}\n", bv));
    out.push_str(&format!("binary_version_source={}\n", src));
    out.push_str(&format!("pid={}\n", pf_pid));
    out.push_str(&format!("current={}\n", if current { 1 } else { 0 }));
    out.push_str(&format!("latest_log_version={}\n", latest_started_version(ctx)));
    if running && !curpid.is_empty() {
        let exe = std::fs::read_link(format!("/proc/{}/exe", curpid))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push_str(&format!("exe={}\n", exe));
        let start_ticks: i64 = read_lossy(&PathBuf::from(format!("/proc/{}/stat", curpid)))
            .and_then(|t| {
                let rest = t.rsplit(") ").next()?.to_string();
                rest.split_whitespace().nth(19)?.parse().ok()
            })
            .unwrap_or(0);
        if start_ticks > 0 {
            let age = (uptime_s() - start_ticks / 100).max(0);
            out.push_str(&format!("uptime={}\n", age));
        } else {
            out.push_str("uptime=\n");
        }
    } else {
        out.push_str("exe=\nuptime=\n");
    }
    out.push_str(&format!("running={}\n", if running { 1 } else { 0 }));
    if !running {
        let (kind, line) = daemon_death_cause(&ctx.data);
        out.push_str(&format!("death_cause={}\n", kind));
        out.push_str(&format!("death_evidence={}\n", line.replace('\n', " ")));
    } else {
        out.push_str("death_cause=\ndeath_evidence=\n");
    }
    out.push_str(&root_info(ctx));
}

fn sec_cloud(ctx: &Ctx, out: &mut String) {
    out.push_str(&format!("cloud_source={}\n", ctx.cfg_raw("CLOUD_SOURCE")));
    // r111: tools 首段带 cfg_keys（core 在 status 段已有同值）。
    out.push_str(&format!("cfg_keys={}\n", ctx.cfg_keys));
    let status_path = ctx.data.join("run/cloud_status.txt");
    if status_path.exists() {
        let raw = String::from_utf8_lossy(&read_bytes(&status_path)).into_owned();
        out.push_str(&raw);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        // r118: 更新进行中 cloud_status 是 running 暂态、没有
        // cloud_block/disk_block，前端 numInt(缺键)=0 把最近拦截
        // 空态误判「规则为空」挂更新按钮（磁盘明明 15 万条，
        // diag 0306）。段尾补磁盘真条数（parseKV 末行胜）：
        // disk_* 恒为真值；cloud_* 缺失或为 0 而磁盘有货时
        // 用磁盘数填，规则真为空（磁盘也是 0）才报 0。
        let cnt = parse_kv(&ctx.data.join("run/counts.env"));
        let disk = |k: &str, f: &str| -> usize {
            cnt.get(k)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or_else(|| count_domains(&ctx.listdir.join(f)))
        };
        let (db, da, dwb, dwa) = (
            disk("block", "blocklist.txt"),
            disk("allow", "whitelist.txt"),
            disk("wild_block", "block_wildcard.txt"),
            disk("wild_allow", "allow_wildcard.txt"),
        );
        out.push_str(&format!(
            "disk_block={}\ndisk_allow={}\ndisk_block_wild={}\ndisk_allow_wild={}\n",
            db, da, dwb, dwa
        ));
        let has = |k: &str| -> bool {
            raw.lines().any(|l| {
                l.strip_prefix(k)
                    .map(|r| r.starts_with('=') && r[1..].trim() != "0" && !r[1..].trim().is_empty())
                    .unwrap_or(false)
            })
        };
        if db > 0 && !has("cloud_block") {
            out.push_str(&format!("cloud_block={}\n", db));
        }
        if da > 0 && !has("cloud_allow") {
            out.push_str(&format!("cloud_allow={}\n", da));
        }
        if dwb > 0 && !has("cloud_block_wild") {
            out.push_str(&format!("cloud_block_wild={}\n", dwb));
        }
        if dwa > 0 && !has("cloud_allow_wild") {
            out.push_str(&format!("cloud_allow_wild={}\n", dwa));
        }
        // r162: 面板 fmt_time 只认 epoch，cloud_status 的
        // last_success 是日期串导致「上次成功 —」；段尾用
        // last_success_ts 覆盖（parseKV 末行胜）。
        // 下载路线/条数差额长文已从面板去掉，不再下发。
        let cs = parse_kv(&status_path);
        let ts = kv_get(&cs, "last_success_ts");
        if !ts.is_empty() {
            out.push_str(&format!("last_success={}\n", ts));
        }
    } else {
        out.push_str("last_update=\nlast_success=\nstatus=never\n");
        out.push_str(&format!(
            "cloud_block={}\n",
            count_domains(&ctx.listdir.join("blocklist.txt"))
        ));
        out.push_str(&format!(
            "cloud_allow={}\n",
            count_domains(&ctx.listdir.join("whitelist.txt"))
        ));
        out.push_str(&format!(
            "cloud_block_wild={}\n",
            count_domains(&ctx.listdir.join("block_wildcard.txt"))
        ));
        out.push_str(&format!(
            "cloud_allow_wild={}\n",
            count_domains(&ctx.listdir.join("allow_wildcard.txt"))
        ));
        out.push_str("sources_ok=0\nsources_fail=0\n");
    }
}

fn sec_lists(ctx: &Ctx, out: &mut String) {
    out.push_str("@@item:userwhite\n");
    out.push_str(&String::from_utf8_lossy(&read_bytes(&ctx.data.join("lists/user_whitelist.txt"))));
    out.push_str("@@item:userblock\n");
    out.push_str(&String::from_utf8_lossy(&read_bytes(&ctx.data.join("lists/user_blocklist.txt"))));
    out.push_str("@@item:doh\n");
    out.push_str(&String::from_utf8_lossy(&read_bytes(&ctx.data.join("lists/doh_hosts.txt"))));
}

fn sec_top(ctx: &Ctx, out: &mut String) {
    out.push_str("@@item:top\n");
    let stats = ctx.data.join("run/blocked_stats");
    let Some(text) = read_lossy(&stats) else {
        out.push_str("none\n");
        return;
    };
    let mut rows: Vec<(i64, String, String)> = Vec::new(); // (count_num, domain, count_raw)
    for line in text.lines() {
        if line.contains('=') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 {
            // awk '{print $2,$1}' 空字段也出行；sort 后 head 再交换，
            // 空行最终成 " " 行——前端忽略。保持近似：跳过纯空行。
            if line.trim().is_empty() {
                continue;
            }
            rows.push((0, f.first().unwrap_or(&"").to_string(), String::new()));
            continue;
        }
        rows.push((f[1].parse().unwrap_or(0), f[0].to_string(), f[1].to_string()));
    }
    // sort -k1 -nr on "count domain"：数值降序，同数整行字典序降序
    rows.sort_by(|a, b| {
        b.0.cmp(&a.0).then_with(|| {
            format!("{} {}", b.2, b.1).cmp(&format!("{} {}", a.2, a.1))
        })
    });
    for r in rows.into_iter().take(500) {
        out.push_str(&format!("{} {}\n", r.1, r.2));
    }
}

fn sec_observe(ctx: &Ctx, out: &mut String) {
    // h= 行：hour_stats.tsv NF==3；缺失时用今日统计合成当前小时
    let mut has_h = false;
    if let Some(text) = read_lossy(&ctx.data.join("run/hour_stats.tsv")) {
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() == 3 {
                let j: i64 = f[1].parse().unwrap_or(0);
                let b: i64 = f[2].parse().unwrap_or(0);
                has_h = true;
                out.push_str(&format!("h={};j={};b={}\n", f[0], j, b));
            }
        }
    }
    if !has_h {
        let bs = parse_kv(&ctx.data.join("run/blocked_stats"));
        let (j, b) = (kv_i64(&bs, "judged"), kv_i64(&bs, "total"));
        if j > 0 || b > 0 {
            out.push_str(&format!("h={};j={};b={}\n", crate::sys::now_unix() / 3600, j, b));
        }
    }
    let Some(text) = read_lossy(&ctx.data.join("run/block_observe.tsv")) else {
        out.push_str("rows=0\n");
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    let tail = if lines.len() > 3000 { &lines[lines.len() - 3000..] } else { &lines[..] };
    // (hour, domain) -> (count, uid)
    let mut agg: HashMap<(String, String), (i64, i64)> = HashMap::new();
    let mut hour_total: HashMap<String, i64> = HashMap::new();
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
        let count: i64 = count_s.parse::<f64>().map(|v| v as i64).unwrap_or(0);
        let uid: i64 = uid_s.parse().unwrap_or(0);
        *hour_total.entry(hour.to_string()).or_insert(0) += count;
        let e = agg.entry((hour.to_string(), domain.to_string())).or_insert((0, uid));
        e.0 += count;
        if e.1 == 0 && uid > 0 {
            e.1 = uid;
        }
    }
    out.push_str(&format!("rows={}\n", rows));
    let mut hours: Vec<&String> = hour_total.keys().collect();
    hours.sort();
    for h in &hours {
        out.push_str(&format!("b={};t={}\n", h, hour_total[*h]));
    }
    // r126: Top 直接带应用名（与 recent 同归属口径），前端主行
    // 显应用名、域名退副行；旧版只给 uid/pkg，前端没法显名。
    let mut attr = attribution(ctx);
    let mut top_rows: Vec<(String, String, i64, i64, String, String)> = Vec::new();
    for h in &hours {
        let mut items: Vec<(&String, i64, i64)> = agg
            .iter()
            .filter(|((hh, _), _)| hh == *h)
            .map(|((_, d), (c, u))| (d, *c, *u))
            .collect();
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        for (d, c, u) in items.into_iter().take(10) {
            let (pkg, label, _inf) = attr.resolve(d, u);
            top_rows.push((h.to_string(), d.clone(), c, u, pkg, label));
        }
    }
    let want: Vec<(String, String)> = top_rows
        .iter()
        .filter(|r| r.4 != "-" && r.5.is_empty())
        .map(|r| (r.4.clone(), attr.apk_of.get(&r.4).cloned().unwrap_or_default()))
        .collect();
    if !want.is_empty() {
        resolve_labels_sync(ctx, &mut attr.labels, &want, 800); // r146: 路径回退后真解析，300ms 不够系统大包
        for r in top_rows.iter_mut() {
            if r.5.is_empty() {
                if let Some(t) = attr.labels.get(&r.4) {
                    r.5 = t.2.clone();
                }
            }
        }
    }
    if top_rows.iter().any(|r| r.4 != "-" && r.5.is_empty()) {
        warm_labels_bg(ctx);
    }
    for (h, d, c, u, pkg, label) in top_rows {
        let label = label.replace([';', '=', '\t', '\n'], " ");
        let pkg = if pkg == "-" { String::new() } else { pkg };
        out.push_str(&format!("r={h};d={d};c={c};u={u};p={pkg};l={label}\n"));
    }
}
fn sec_doh(ctx: &Ctx, out: &mut String) {
    out.push_str("@@item:dohwatch\n");
    let text = read_tail(&ctx.data.join("log/doh_watch.log"), 262144);
    if text.is_empty() {
        out.push_str("none\n");
        return;
    }
    let mut agg: HashMap<String, (String, usize)> = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let domain = f.get(2).unwrap_or(&"").to_string();
        let uid = f.get(3).unwrap_or(&"").to_string();
        let e = agg.entry(domain).or_insert((String::new(), 0));
        e.0 = uid;
        e.1 += 1;
    }
    let mut rows: Vec<(String, String, usize)> =
        agg.into_iter().map(|(d, (u, c))| (d, u, c)).collect();
    rows.sort_by(|a, b| {
        b.2.cmp(&a.2).then_with(|| {
            format!("{} {} {}", b.0, b.1, b.2).cmp(&format!("{} {} {}", a.0, a.1, a.2))
        })
    });
    for r in rows.into_iter().take(20) {
        out.push_str(&format!("{} {} {}\n", r.0, r.1, r.2));
    }
}

fn sec_apps(ctx: &Ctx, out: &mut String) {
    // r111: 整段缓存。输入全是文件（packages.xml/list、labels、
    // app_rules、allow_sync），签名不变直接回上次输出，apps 段
    // 目标 <100ms；5min TTL 兜底 cmd 回退路径的变化。
    let px = env_path("NORA_PACKAGES_XML")
        .unwrap_or_else(|| PathBuf::from("/data/system/packages.xml"));
    let pl = env_path("NORA_PACKAGES_LIST")
        .unwrap_or_else(|| PathBuf::from("/data/system/packages.list"));
    let sig = format!(
        "v2|{}|{}|{}|{}|{}",
        file_sig(&px),
        file_sig(&pl),
        file_sig(&ctx.data.join("run/app_labels.tsv")),
        file_sig(&ctx.data.join("app_rules.tsv")),
        file_sig(&ctx.data.join("run/app_allow_sync.tsv"))
    );
    let cache = ctx.data.join("run/.apps_sec.cache");
    let stamp_path = ctx.data.join("run/.apps_sec.stamp");
    if let Some(old) = read_lossy(&stamp_path) {
        let mut lines = old.lines();
        let old_sig = lines.next().unwrap_or("");
        let old_at: i64 = lines.next().and_then(|l| l.trim().parse().ok()).unwrap_or(0);
        let labels_missing = lines.next().map(|l| l.trim() == "1").unwrap_or(false);
        // 缺名缓存也先回(tools 首开减负): 同步解析 2s/次是首开慢主因,
        // 先回包名版+后台预热补名, 下轮签名/TTL 到期自然换真名版。
        if old_sig == sig && now_epoch() - old_at < 900 { // r127: 签名已覆盖输入，TTL 只兜底
            if labels_missing {
                warm_labels_bg(ctx);
            }
            if let Some(text) = read_lossy(&cache) {
                if !text.is_empty() {
                    out.push_str(&text);
                    return;
                }
            }
        }
    }
    let mut body = String::new();
    let labels_missing = sec_apps_compute(ctx, &mut body);
    // r136: compute 中途会重写 app_labels.tsv, stamp 存计算后签名,
    // 否则下一轮签名必变、缓存自失效 (diag 1619 apps 段 444ms)。
    let sig = format!(
        "v2|{}|{}|{}|{}|{}",
        file_sig(&px),
        file_sig(&pl),
        file_sig(&ctx.data.join("run/app_labels.tsv")),
        file_sig(&ctx.data.join("app_rules.tsv")),
        file_sig(&ctx.data.join("run/app_allow_sync.tsv"))
    );
    if !body.is_empty()
        && crate::util::write_file_atomic(&cache, body.as_bytes()).is_ok()
    {
        let _ = std::fs::write(
            &stamp_path,
            format!("{}\n{}\n{}\n", sig, now_epoch(), labels_missing as u8),
        );
    }
    out.push_str(&body);
}

/// 返回是否有应用缺 label（需后台补缓存）。
fn sec_apps_compute(ctx: &Ctx, out: &mut String) -> bool {
    let apps = apps_collect_mode(ctx, true, false);
    let xml = packages_xml(ctx);
    let mut apk: HashMap<String, String> = HashMap::new();
    let mut pflags: HashMap<String, i64> = HashMap::new();
    for (name, _, path, flags) in &xml {
        apk.insert(name.clone(), path.clone());
        pflags.insert(name.clone(), *flags);
    }
    if apk.values().all(|v| v.is_empty()) || apk.len() < apps.len() / 2 {
        // r152: ABX packages.xml 文本解析为空/路径全空时应用列表
        // 无路径解析应用名，只剩包名。走缓存回退（与 attribution 同口径）
        for (pkg, path) in apk_paths_fallback(ctx) {
            apk.entry(pkg.clone()).or_insert(path);
            pflags.entry(pkg).or_insert(-1);
        }
    }
    let mut labels = app_labels(ctx);
    // r127: 旧版对全部缺名包（含几百个解析不出的系统包）同步解析
    // 限时 2s，diag 1307 实测 apps 段常冲 0.6-2.2s 且每次签名变
    // （labels 文件被 warm 重写）就重烧一遍。现只同步补用户应用
    // 缺名（上限 32、限时 300ms），系统包缺名走后台预热补齐。
    {
        let mut uid_of: HashMap<&str, i64> = HashMap::new();
        for e in &apps {
            uid_of.entry(e.pkg.as_str()).or_insert(e.uid);
        }
        let mut want: Vec<(String, String)> = apk
            .iter()
            .filter(|(pkg, path)| {
                labels.get(*pkg).map(|t| t.2.is_empty()).unwrap_or(true)
                    && uid_of
                        .get(pkg.as_str())
                        .map(|uid| app_cat(*uid, path, pflags.get(*pkg).copied()) == "user")
                        .unwrap_or(false)
            })
            .map(|(p, a)| (p.clone(), a.clone()))
            .collect();
        want.truncate(64);
        if !want.is_empty() {
            resolve_labels_sync(ctx, &mut labels, &want, 800); // r152: 用户应用名同步解析预算加大
        }
    }
    let mut rule_by_uid: HashMap<i64, String> = HashMap::new();
    if let Some(text) = read_lossy(&ctx.data.join("app_rules.tsv")) {
        for line in text.lines() {
            let f: Vec<&str> =
                line.trim_end_matches('\r').split(|c| c == ' ' || c == '\t').filter(|s| !s.is_empty()).collect();
            if f.len() >= 3 {
                if let Ok(uid) = f[1].parse::<i64>() {
                    if uid >= 10000 && (f[2] == "allow" || f[2] == "block") {
                        rule_by_uid.insert(uid, f[2].to_string());
                    }
                }
            }
        }
    }
    let mut sync_by_uid: HashMap<i64, String> = HashMap::new();
    if let Some(text) = read_lossy(&ctx.data.join("run/app_allow_sync.tsv")) {
        for line in text.lines() {
            let f: Vec<&str> =
                line.split(|c| c == ' ' || c == '\t').filter(|s| !s.is_empty()).collect();
            if f.len() >= 3 {
                if let Ok(uid) = f[0].parse::<i64>() {
                    sync_by_uid.insert(uid, f[2].to_string());
                }
            }
        }
    }
    let mut seen: HashSet<(String, i64)> = HashSet::new();
    let mut share: HashMap<i64, usize> = HashMap::new();
    for e in &apps {
        if seen.insert((e.pkg.clone(), e.uid)) {
            *share.entry(e.uid).or_insert(0) += 1;
        }
    }
    seen.clear();
    let mut labels_missing = false;
    let mut rows: Vec<String> = Vec::new();
    let mut sort_keys: Vec<((u8, u8, u8), String, String)> = Vec::new();
    for e in &apps {
        if !seen.insert((e.pkg.clone(), e.uid)) {
            continue;
        }
        let path = apk.get(&e.pkg).cloned().unwrap_or_default();
        let cat = app_cat(e.uid, &path, pflags.get(&e.pkg).copied());
        let (mut label, done) = match labels.get(&e.pkg) {
            Some((capk, _, lab)) => {
                (lab.clone(), if path.is_empty() || *capk == path { 1 } else { 0 })
            }
            None => (String::new(), 0),
        };
        if label.is_empty() {
            label = seed_label(&e.pkg).to_string();
        }
        if label.is_empty() {
            labels_missing = true;
        }
        // r125 用户软件优先：用户>已设规则>中文名>有名字>无名沉底，
        // 同级按名字（无名按包名）排。
        let rank = app_sort_rank(cat, rule_by_uid.contains_key(&e.uid), &label, &e.pkg);
        let name_key = if label.is_empty() { e.pkg.clone() } else { label.clone() };
        sort_keys.push((rank, name_key, e.pkg.clone()));
        rows.push(format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            e.pkg,
            e.uid,
            label,
            rule_by_uid.get(&e.uid).cloned().unwrap_or_default(),
            cat,
            done,
            sync_by_uid.get(&e.uid).cloned().unwrap_or_default(),
            share.get(&e.uid).copied().unwrap_or(0)
        ));
    }
    let mut idx: Vec<usize> = (0..rows.len()).collect();
    idx.sort_by(|&a, &b| sort_keys[a].cmp(&sort_keys[b]));
    for i in idx {
        out.push_str(&rows[i]);
        out.push('\n');
    }
    if labels_missing {
        warm_labels_bg(ctx);
    }
    labels_missing
}

// ---------- Rust 写的配置（r107 清理旧配置换新） ----------
/// 规范默认配置：全部键一处定义，config-init 原子落盘。
/// 与旧种子表同键同值（DOT/DOH 默认开、档位 1、云端 12h）。
pub const DEFAULT_CONFIG: &str = "\
# nora-adblockd 配置（Rust 生成，面板开关改这里）
ENABLED=1
DNS_FILTER=1
DNS_CAPTURE_ROOT=1
SNI_FILTER=1
QUIC_FILTER=1
LOGGING=1
CLOUD_RULES=1
CLOUD_AUTO=1
CLOUD_INTERVAL_HOURS=12
CLOUD_SOURCE=auto
PROXY_UIDS=0
PROXY_PACKAGES=com.boxproxy.box
PROXY_MARKS=16777216,33554432,50331648
THEME_MODE=auto
LIQUID_GLASS=1
BLUR=1
PANEL_BG=aurora
PANEL_BG_OPACITY=100
PANEL_BG_BLUR=0
DOT_FILTER=1
DOH_FILTER=1
DOH_WATCH=1
SNI_REASM=1
QUIC_MODE=1
QUIC_EXEMPT_PACKAGES=
BLOCK_OBSERVE=1
BLOCK_OBSERVE_KEEP=7
BLOCK_OBSERVE_UID=1
TEMP_ALLOW_MIN=10
CONN_LOG=0
CONN_LOG_KEEP=3600
CONN_LOG_MAX=200
RULE_DROP_GUARD=1
RULE_DROP_GUARD_PCT=30
RULE_DROP_GUARD_MIN=1000
REQUIRE_EXACT_SYNC=1
IPBLK_MODE=1
IPBLK_MAX=0
IPBLK_NET_BYPASS=1
IPBLK_CHAIN4=NORA_AD_IP
IPBLK_CHAIN6=NORA_AD_IP6
IPBLOCK_ENABLE=0
IPBLOCK_UPSTREAM=223.5.5.5
IPBLOCK_UPSTREAM2=119.29.29.29
IPBLOCK_TTL_MIN=900
IPBLOCK_TTL_MAX=86400
IPBLOCK_BUDGET_S=60
IPBLOCK_CONCURRENCY=64
IPBLOCK_ALLOW_MAX=6000
IPBLOCK_SET4=NORA_AD_IP
IPBLOCK_SET6=NORA_AD_IP6
IPBLOCK_INTERVAL_H=2
IPBLOCK_NEG_SEED=0
IPBLOCK_DOH=1
NIGHT_IP_OFF=0
NIGHT_START=23:00
NIGHT_END=07:00
NIGHT_SAVED_MODE=
PRIVATE_DNS_AUTO=1
WIFI_CAPTIVE_FIX=1
LEARN_AI=1
";

/// 默认表键值（DEFAULT_CONFIG 解析，顺序即表序）。
pub fn default_config_pairs() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in DEFAULT_CONFIG.lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.push((k.to_string(), v.to_string()));
        }
    }
    out
}

/// r116 配置规范化：整文件原子重写为规范顺序（默认表序），
/// 用户值原样保留（IPBLK_MODE=2 不动、派生键按它同步；IPBLK_MODE
/// 缺失时从 QUIC_MODE 派生不降档），未知键（PANEL_PORT 等）按原
/// 序附尾，已删键 MONET/PANEL_ACCENT/CAPTURE 与重复注释段清掉。
/// 内容已规范时不写盘。返回补齐的缺失键数。单飞锁防并发。
pub fn ensure_config_keys(cfg_path: &Path) -> usize {
    let Ok(body) = std::fs::read(cfg_path) else { return 0 };
    if body.is_empty() {
        return 0;
    }
    // 快速路径：已规范直接返回，不拿锁（panel-data 高频调用）
    let (canonical, _) = canonical_config(&body);
    if canonical.as_bytes() == body.as_slice() {
        return 0;
    }
    let lock = cfg_path.with_file_name(".config_merge.lockdir");
    if std::fs::create_dir(&lock).is_err() {
        let stale = std::fs::metadata(&lock)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() > 10)
            .unwrap_or(false);
        if !stale {
            return 0;
        }
        let _ = std::fs::remove_dir_all(&lock);
        if std::fs::create_dir(&lock).is_err() {
            return 0;
        }
    }
    // 锁内重读重算（等锁期间别人可能已规范化）
    let added = match std::fs::read(cfg_path) {
        Ok(cur) if !cur.is_empty() => {
            let (canonical, added) = canonical_config(&cur);
            if canonical.as_bytes() != cur.as_slice() {
                let _ = crate::util::write_file_atomic(cfg_path, canonical.as_bytes());
            }
            added
        }
        _ => 0,
    };
    let _ = std::fs::remove_dir_all(&lock);
    added
}

fn canonical_config(body: &[u8]) -> (String, usize) {
    let text = String::from_utf8_lossy(body).into_owned();
    // 现有键值（末行优先）+ 未知键原序
    let defaults = default_config_pairs();
    let known: std::collections::HashSet<&str> =
        defaults.iter().map(|(k, _)| k.as_str()).collect();
    let mut have: HashMap<String, String> = HashMap::new();
    let mut unknown_order: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let Some(eq) = line.find('=') else { continue };
        let k = line[..eq].trim();
        if k.is_empty()
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || matches!(k, "MONET" | "PANEL_ACCENT" | "CAPTURE" | "IPBLK_EBPF")
        {
            continue;
        }
        let v = line[eq + 1..].trim().to_string();
        if !known.contains(k) && !have.contains_key(k) {
            unknown_order.push(k.to_string());
        }
        have.insert(k.to_string(), v);
    }
    let missing_n = defaults.iter().filter(|(k, _)| !have.contains_key(k)).count();
    // 档位派生：IPBLK_MODE 有效以它为准同步派生键；缺失/无效时
    // 从 QUIC_MODE 派生（旧配置只有派生键不降档），再缺用默认 1。
    let mode = match have.get("IPBLK_MODE").map(|s| s.as_str()) {
        Some(m @ ("0" | "1" | "2")) => m.to_string(),
        _ => match have.get("QUIC_MODE").map(|s| s.as_str()) {
            Some(m @ ("0" | "1" | "2")) => m.to_string(),
            _ => "1".to_string(),
        },
    };
    have.insert("IPBLK_MODE".into(), mode.clone());
    have.insert("QUIC_MODE".into(), mode.clone());
    have.insert(
        "QUIC_FILTER".into(),
        if mode == "0" { "0".into() } else { "1".into() },
    );
    have.insert(
        "IPBLOCK_ENABLE".into(),
        if mode == "2" { "1".into() } else { "0".into() },
    );
    let mut added = missing_n;
    let mut out = String::from("# nora-adblockd 配置（Rust 生成，面板开关改这里）\n");
    for (k, dv) in &defaults {
        match have.get(k) {
            Some(v) => out.push_str(&format!("{k}={v}\n")),
            None => {
                out.push_str(&format!("{k}={dv}\n"));
            }
        }
    }
    for k in &unknown_order {
        if let Some(v) = have.get(k) {
            out.push_str(&format!("{k}={v}\n"));
        }
    }
    (out, added)
}

/// config-init [--force]：写规范配置到 $DATA/config。
/// 无 --force 且已有非空 config 时不覆盖（幂等）；--force 清旧换新。
/// 同时清旧配置派生缓存（面板/status/ipblk 缓存、merge 日志、.bak），
/// 不动用户名单/按应用规则/云名单。
pub fn config_init_cmd(args: &[String]) -> i32 {
    let ctx = Ctx::new();
    let force = args.iter().any(|a| a == "--force" || a == "force");
    let cfg_path = ctx.data.join("config");
    if !force && file_size(&cfg_path) > 0 {
        // r111 merge 模式：不覆盖已有值，只补缺失默认键。
        let added = ensure_config_keys(&cfg_path);
        let mut have: HashMap<String, String> = HashMap::new();
        parse_cfg_into(&cfg_path, &mut have);
        println!("ok merged added={} keys={}", added, have.len());
        return 0;
    }
    let _ = std::fs::create_dir_all(&ctx.data);
    // 清旧配置与派生缓存（不留 .bak）
    for name in [
        "config.merge.log",
        "config.merge.log.1",
        ".panel_core.cache",
        ".panel_core.cache.ts",
        ".panel_tools.cache",
        ".panel_tools.cache.ts",
        ".status_slow.env",
        ".ipblk_status.cache",
        ".ipblk_status.cache.ts",
        ".counts_rebuild.stamp",
    ] {
        let _ = std::fs::remove_file(crate::paths::data_path(&ctx.data, name));
    }
    if let Ok(rd) = std::fs::read_dir(&ctx.data) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.ends_with(".bak") || n.contains(".guard.bak.") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    match crate::util::write_file_atomic(&cfg_path, DEFAULT_CONFIG.as_bytes()) {
        Ok(()) => {
            println!("ok written keys={}", DEFAULT_CONFIG.lines().filter(|l| l.contains('=') && !l.starts_with('#')).count());
            0
        }
        Err(e) => {
            eprintln!("error: config-init write failed: {}", e);
            1
        }
    }
}

// ---------- panel-data 入口 ----------
fn stamp_touch(path: &Path, now: i64) {
    let old: i64 = read_lossy(path)
        .and_then(|t| t.split_whitespace().next().map(|s| s.parse().unwrap_or(0)))
        .unwrap_or(0);
    if old <= 0 || old > now || now - old >= 30 {
        let _ = std::fs::write(path, format!("{}\n", now));
    }
}

fn ensure_trigger(ctx: &Ctx) {
    // 守护未运行/面板打开时后台 ensure-all（15s 节流，同 shell 口径）
    let stamp = ctx.data.join("run/.panel_ensure.stamp");
    let at: i64 = read_lossy(&stamp)
        .and_then(|t| t.split_whitespace().next().map(|s| s.parse().unwrap_or(0)))
        .unwrap_or(0);
    let up = uptime_s();
    let age = up - at;
    if (0..15).contains(&age) {
        return;
    }
    if (0..60).contains(&age) {
        let (pid, _) = pidfile(ctx);
        if !pid.is_empty() && Path::new(&format!("/proc/{}", pid)).exists() {
            return;
        }
    }
    let _ = std::fs::write(&stamp, format!("{}\n", up));
    spawn_detached(
        ctx,
        &[&ctx.moddir.join("nora-adblockd").to_string_lossy(), "ensure-all"],
    );
}

pub fn panel_data_cmd(args: &[String]) -> i32 {
    let t0 = Instant::now();
    let mut fmt_json = false;
    let mut secs_arg = "core".to_string();
    let mut it = args.iter();
    if let Some(a) = it.next() {
        if a == "--json" {
            fmt_json = true;
            if let Some(b) = it.next() {
                secs_arg = b.clone();
            }
        } else {
            secs_arg = a.clone();
        }
    }
    let list: Vec<String> = match secs_arg.as_str() {
        "core" => vec!["status".into(), "recent".into()],
        "tools" => ["cloud", "lists", "top", "observe", "doh", "apps"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        "settings" => Vec::new(),
        "all" => ["status", "recent", "cloud", "lists", "top", "observe", "doh", "apps"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        other => other.split(',').map(|s| s.to_string()).collect(),
    };
    let ctx = Ctx::new();
    let up = uptime_s();
    stamp_touch(&ctx.data.join("run/.panel_open"), up);
    if secs_arg == "tools" {
        stamp_touch(&ctx.data.join("run/.panel_tools_open"), up);
    }
    let mut out = String::new();
    let mut secs_ms: Vec<String> = Vec::new();
    for sec in &list {
        let s0 = Instant::now();
        out.push_str(&format!("@@sec:{}\n", sec));
        match sec.as_str() {
            "status" => sec_status(&ctx, &mut out),
            "daemon" => sec_daemon(&ctx, &mut out),
            "recent" => sec_recent(&ctx, &mut out),
            "cloud" => sec_cloud(&ctx, &mut out),
            "lists" => sec_lists(&ctx, &mut out),
            "top" => sec_top(&ctx, &mut out),
            "observe" => sec_observe(&ctx, &mut out),
            "apps" => sec_apps(&ctx, &mut out),
            "doh" => sec_doh(&ctx, &mut out),
            other => out.push_str(&format!("error: bad section {}\n", other)),
        }
        secs_ms.push(format!("{}={}", sec, s0.elapsed().as_millis()));
    }
    // 写面板缓存文件（service 预热按缓存龄判断；面板本身现读现算不读它）
    if !fmt_json && (secs_arg == "core" || secs_arg == "tools") {
        let cache = ctx.data.join(format!("run/.panel_{}.cache", secs_arg));
        if crate::util::write_file_atomic(&cache, out.as_bytes()).is_ok() {
            let _ = std::fs::write(
                ctx.data.join(format!("run/.panel_{}.cache.ts", secs_arg)),
                format!("{}\n", up),
            );
        }
    }
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    if fmt_json {
        let _ = lock.write_all(to_json(&out).as_bytes());
    } else {
        let _ = lock.write_all(out.as_bytes());
    }
    let _ = lock.flush();
    drop(lock);
    // r115: ensure-all（大脚本+可能重启守护/清链）改到回包之后
    // 再触发，不与首屏取数抢 CPU/锁，开机首开先读到配置。
    if secs_arg == "core" {
        ensure_trigger(&ctx);
    }
    // panel.log 一行（诊断口径同 shell，封顶 200 行）
    let ms = t0.elapsed().as_millis();
    let head: String = out.lines().take(3).collect::<Vec<_>>().join("|").chars().take(200).collect();
    // r111: tools 段无 status，旧版从输出里捞 cfg_keys 恒 "?"；
    // 直接用 ctx 的真实键数。
    let cfg_keys = ctx.cfg_keys.to_string();
    let now_s = stamp(now_epoch() + tz_offset_s());
    let log_path = ctx.data.join("log/panel.log");
    let mut log_text = read_lossy(&log_path).unwrap_or_default();
    log_text.push_str(&format!(
        "{} panel-data args={} format={} ms={} secs_ms={} rc=0 bytes={} cfg_keys={} head={} stderr=(none) engine=rust\n",
        now_s,
        secs_arg,
        if fmt_json { "json" } else { "sections" },
        ms,
        secs_ms.join(","),
        out.len(),
        cfg_keys,
        head
    ));
    let lines: Vec<&str> = log_text.lines().collect();
    if lines.len() > 200 {
        log_text = lines[lines.len() - 200..].join("\n") + "\n";
    }
    let _ = std::fs::write(&log_path, log_text);
    0
}

fn to_json(sections: &str) -> String {
    // 与 shell awk --json 同口径：段->键值，重复键末行胜，非 kv 行进 __raw__
    let esc = |s: &str| -> String {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\t', " ")
            .replace('\r', "")
            .replace('\n', "\\n")
    };
    let mut order: Vec<String> = Vec::new();
    let mut kv: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut raw: HashMap<String, String> = HashMap::new();
    let mut sec = String::new();
    for line in sections.lines() {
        if let Some(s) = line.strip_prefix("@@sec:") {
            sec = s.to_string();
            if !order.contains(&sec) {
                order.push(sec.clone());
            }
            continue;
        }
        if line.starts_with("@@item:") || sec.is_empty() {
            continue;
        }
        if let Some(eq) = line.find('=') {
            if eq > 0 {
                let k: String = line[..eq]
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let v = line[eq + 1..].to_string();
                let entry = kv.entry(sec.clone()).or_default();
                if let Some(slot) = entry.iter_mut().find(|(ek, _)| *ek == k) {
                    slot.1 = v;
                } else {
                    entry.push((k, v));
                }
                continue;
            }
        }
        raw.entry(sec.clone()).or_default().push_str(line);
        raw.get_mut(&sec).unwrap().push('\n');
    }
    let mut out = String::from("{");
    for (i, s) in order.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!("\"{}\":{{", esc(s)));
        let mut first = true;
        if let Some(entry) = kv.get(s) {
            for (k, v) in entry {
                if !first {
                    out.push(',');
                }
                out.push_str(&format!("\"{}\":\"{}\"", esc(k), esc(v)));
                first = false;
            }
        }
        if let Some(r) = raw.get(s) {
            if !r.is_empty() {
                if !first {
                    out.push(',');
                }
                out.push_str(&format!("\"__raw__\":\"{}\"", esc(r)));
            }
        }
        out.push('}');
    }
    out.push_str("}\n");
    out
}

// ---------- 慢数据 Rust 计算（.status_slow.env，替代 shell status_slow） ----------
fn ipt_out(bin: &str, args: &[&str]) -> String {
    run_cmd(&[&[bin], args].concat())
}
pub(crate) fn parse_ipt_count(s: &str) -> i64 {
    // r168: iptables -L -v 计数会缩写成 12K/3M, parse::<i64> 失败
    // 恒 0 (诊断 1457 connmark hits 全 0 无法定性旁路)。-x 精确
    // 计数为主, 缩写解析兜底。
    if let Ok(n) = s.parse::<i64>() {
        return n;
    }
    let (num, mult) = match s.chars().last() {
        Some('K') => (&s[..s.len() - 1], 1_000f64),
        Some('M') => (&s[..s.len() - 1], 1_000_000f64),
        Some('G') => (&s[..s.len() - 1], 1_000_000_000f64),
        _ => return 0,
    };
    num.parse::<f64>().map(|n| (n * mult) as i64).unwrap_or(0)
}
/// r195: 一次 dump 解析全部 connmark 计数。旧版每 mark 每族
/// 一条 iptables -L (慢刷新一轮 6 条), vivo legacy 上抢
/// xtables 锁拖卡网络/Box。现 mangle/filter 各族一条共 4 条,
/// allow/drop/filter_allow 同文本解析。
fn connmark_hits_all() -> (i64, i64, i64) {
    let (mut allow, mut drop, mut filter_allow) = (0i64, 0i64, 0i64);
    for (table, chain) in [("mangle", "NORA_ADBLOCK"), ("filter", "NORA_ADBLOCK_REJ")] {
        for bin in ["iptables", "ip6tables"] {
            let text = ipt_out(bin, &["-w", "1", "-t", table, "-L", chain, "-v", "-n", "-x"]);
            for line in text.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 3 || !line.contains("connmark match") {
                    continue;
                }
                if f[2] == "RETURN" && line.contains("0x4e520001") {
                    if table == "filter" {
                        filter_allow += parse_ipt_count(f[0]);
                    } else {
                        allow += parse_ipt_count(f[0]);
                    }
                } else if f[2] == "DROP" && line.contains("0x4e520002") && table == "mangle" {
                    drop += parse_ipt_count(f[0]);
                }
            }
        }
    }
    (allow, drop, filter_allow)
}
fn queue_drops(q: &str) -> i64 {
    let path = std::env::var("NORA_NFQUEUE_FILE")
        .unwrap_or_else(|_| "/proc/net/netfilter/nfnetlink_queue".into());
    if let Some(text) = read_lossy(Path::new(&path)) {
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.first() == Some(&q) {
                // 列序: queue peer queue_total copy_mode copy_range
                // queue_dropped user_dropped id。丢包=f[5]+f[6]
                // (r136 修: 旧版漏 copy_mode 把 copy_range 当丢包)。
                if f.len() >= 7 {
                    return f[5].parse::<i64>().unwrap_or(0)
                        + f[6].parse::<i64>().unwrap_or(0);
                }
                return 0;
            }
        }
    }
    0
}
/// (entries, drop_pkts, active_chain) 同 ipblk_ipt_live 口径
fn ipt_live(ctx: &Ctx, fam: &str) -> (i64, i64, String) {
    let bin = if fam == "6" { "ip6tables" } else { "iptables" };
    let ch = if fam == "6" {
        valid_chain(&ctx.cfgv("IPBLK_CHAIN6", "NORA_AD_IP6"), "NORA_AD_IP6")
    } else {
        valid_chain(&ctx.cfgv("IPBLK_CHAIN4", "NORA_AD_IP"), "NORA_AD_IP")
    };
    let base: String = ch.chars().take(20).collect();
    let p = format!("{}_", base);
    let text = ipt_out(bin, &["-w", "1", "-t", "filter", "-L", "-v", "-x", "-n"]);
    if text.is_empty() {
        return (0, 0, String::new());
    }
    let mut cur = String::new();
    let mut act = String::new();
    let (mut e, mut d) = (0i64, 0i64);
    let (mut ea, mut da, mut et, mut dt, mut en, mut dn) = (0i64, 0i64, 0i64, 0i64, 0i64, 0i64);
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 2 && f[0] == "Chain" {
            cur = f[1].to_string();
            continue;
        }
        if cur == "OUTPUT" && f.len() >= 3 {
            let t = f[2];
            if t == ch || t == format!("{}_t", ch) || t == format!("{}_n", ch) {
                if t == ch {
                    act = ch.clone();
                } else if act.is_empty() {
                    act = t.to_string();
                }
                continue;
            }
        }
        if f.len() >= 3 && f[2] == "DROP" && !line.contains("owner") {
            let pkts: i64 = f[0].parse().unwrap_or(0);
            if cur == ch || cur == format!("{}_t", ch) || cur == format!("{}_n", ch) {
                e += 1;
                d += pkts;
            } else if cur.starts_with(&p) {
                let rest = &cur[p.len()..];
                if rest.len() >= 2 {
                    let g = &rest[..1];
                    let tail = &rest[1..];
                    if matches!(g, "a" | "t" | "n")
                        && !tail.is_empty()
                        && tail.chars().all(|c| c.is_ascii_hexdigit())
                    {
                        match g {
                            "a" => {
                                ea += 1;
                                da += pkts;
                            }
                            "t" => {
                                et += 1;
                                dt += pkts;
                            }
                            _ => {
                                en += 1;
                                dn += pkts;
                            }
                        }
                    }
                }
            }
        }
    }
    if act == ch {
        e += ea;
        d += da;
    } else if act == format!("{}_t", ch) {
        e += et;
        d += dt;
    } else if act == format!("{}_n", ch) {
        e += en;
        d += dn;
    } else {
        e = 0;
        d = 0;
    }
    (e, d, act)
}
fn rules_state(ctx: &Ctx, fam: &str, backend: &str) -> i64 {
    let need = 12usize;
    let count = match backend {
        "nft" => {
            let vs = if fam == "4" { "@ip4 " } else { "@ip6 " };
            run_cmd(&["nft", "list", "chain", "inet", "nora_quic_ip", "output"])
                .lines()
                .filter(|l| l.contains(vs))
                .count()
        }
        "kernel" | "xkernel" | "ipset" | "iptables" | "unknown" => {
            let bin = if fam == "6" { "ip6tables" } else { "iptables" };
            let ch = if fam == "6" {
                valid_chain(&ctx.cfgv("IPBLK_CHAIN6", "NORA_AD_IP6"), "NORA_AD_IP6")
            } else {
                valid_chain(&ctx.cfgv("IPBLK_CHAIN4", "NORA_AD_IP"), "NORA_AD_IP")
            };
            let suffix = format!("-j {}", ch);
            ipt_out(bin, &["-w", "1", "-t", "filter", "-S", "OUTPUT"])
                .lines()
                .filter(|l| l.trim_end().ends_with(&suffix))
                .count()
        }
        _ => 0,
    };
    if count >= need { 1 } else { 0 }
}

/// r220 文件清理保护名单 (纯判定可测): 用户名单/配置/AI 学习
/// 成果/诊断待发包/统计/状态文件永不删, 白名单式清理的双保险。
pub(crate) fn file_cleanup_protected(name: &str) -> bool {
    if name.ends_with(".bak") || name.contains(".bak.") {
        return false;
    }
    name == "config"
        || name.starts_with("config.")
        || name.starts_with("user_")
        || name.starts_with("learnai.")
        || name.starts_with("custom_")
        || name.ends_with(".tar.gz")
        || name.ends_with(".tgz")
        || name.ends_with(".zip")
        || matches!(
            name,
            "blocklist.txt" | "whitelist.txt" | "allow_wildcard.txt"
                | "block_wildcard.txt" | "safety_whitelist.txt"
                | "doh_hosts.txt" | "doh_nets.txt" | "rule_sources.txt"
                | "ipcache.tsv" | "ipverdict_learn.tsv" | "app_rules.tsv"
                | "daemon.pid" | "daemon.log" | "blocked.log" | "ipblk.log"
                | "blocked_stats" | "blocked_stats.txt" | "hour_stats.tsv"
                | "block_observe.tsv" | "captive_ips.txt" | "sysctl.orig"
                | ".installed-vc" | "proc_cleanup.state" | "file_cleanup.state"
                | "boxproxy.state" | "root_mode.state" | "root_mode.user"
                | "rules_sync.state" | "ipblock.state" | "temp_allow.tsv"
                | "app_domains.tsv" | "app_labels.tsv" | "app_allow_domains.txt"
                | "daemon.lock" | "config.lock" | ".ksu_runtime"
        )
}

/// r220: 无用文件分类 (纯判定可测)。返回 (类别, 最小龄秒):
/// log=轮转/旧日志, temp=残留临时, cache=过期缓存。
pub(crate) fn file_cleanup_class(name: &str) -> Option<(&'static str, i64)> {
    if file_cleanup_protected(name) {
        return None;
    }
    // 轮转日志 *.log.N: .1 留 3 天 (诊断回溯), .2+ 留 1 天。
    if let Some((_, suffix)) = name.rsplit_once(".log.") {
        if suffix.chars().all(|c| c.is_ascii_digit()) && !suffix.is_empty() {
            return Some(("log", if suffix == "1" { 86400 } else { 3600 }));
        }
    }
    // 非活跃旧日志 3 天 (活跃 daemon/blocked/ipblk 已保护)。
    if name.ends_with(".log") || name == "daemon.stderr" || name.starts_with("daemon.stderr.") {
        return Some(("log", 3 * 86400));
    }
    // r221 可再生缓存/戳/探针结果: 1 小时后删, 用时重算。
    if name.ends_with(".cache") || name.ends_with(".cache.ts")
        || name.ends_with(".stamp") || name == ".status_slow.env"
        || name == "src_probe_cache.txt" || name == "src_probe.txt"
        || name == "src_probe.done" || name.starts_with("src_probe_ms_")
        || name == ".app_labels.warm.at" || name == ".panel_open"
        || name == ".panel_tools_open" || name == ".boot_stage"
        || name == ".egress_plan" || name == ".upl" || name == ".binver"
        || name == ".cloud_cleared" || name == ".route_last_ok"
        || name == ".rules_heal_at" || name == ".src_last_ok"
    {
        return Some(("cache", 3600));
    }
    // r221 中间件/合并产物/下载残片: 10 分钟后删 (名单本体受保护)。
    if name.ends_with("_merged.txt") || name.starts_with("dl_")
        || name.starts_with("diff_") || name.starts_with("parsed_")
        || name.starts_with("tx_") || name.starts_with("meta_")
        || name.starts_with(".cloud_fp") || name == "cloud_progress.txt"
        || name == "doh_dl.txt" || name == "doh_nets_dl.txt"
        || name.ends_with(".in") || name.ends_with(".plain")
        || name.ends_with(".wild") || name.ends_with(".b64")
        || name.starts_with("custom_dl_") || name.starts_with(".custom_cache_")
        || name.starts_with(".ensure") || name.starts_with(".guard_poll")
        || name == "binaries.txt" || name == "rules_verify.txt"
    {
        return Some(("temp", 600));
    }
    // r221 旧版残留状态 (eBPF 已取消/旧守护/旧入口): 1 小时后删。
    if name == "ipblk.ebpf.state" || name == "ebpf-experiment.log"
        || name == "dohfill.sh" || name == ".netfilter.stamp"
        || name == "ipblock.log" || name == "daemon-state.txt"
        || name == "status.txt" || name == "self-check.txt"
        || name == "watchdog.txt" || name == ".daemon_down"
        || name == ".daemon_down.stamp" || name == "restart.note"
        || name.ends_with(".state")
    {
        return Some(("temp", 3600));
    }
    // 过期缓存: 面板/IP 状态缓存 1 天, 应用清单类 7 天。
    if matches!(
        name,
        ".panel_core.cache" | ".panel_core.cache.ts" | ".panel_tools.cache"
            | ".panel_tools.cache.ts" | ".ipblk_status.cache"
            | ".ipblk_status.cache.ts" | ".status_slow.env"
    ) {
        return Some(("cache", 86400));
    }
    if matches!(
        name,
        ".packages_xml.cache" | ".apk_paths.cache" | ".apps_collect.cache"
            | ".apps_sec.cache" | ".daemon_scan.cache" | "doh.cache"
    ) {
        return Some(("cache", 7 * 86400));
    }
    // 残留临时文件 >1h。
    if name.starts_with(".diag.")
        || name.starts_with(".cloud_tmp")
        || name.starts_with(".probe_src")
        || name.starts_with(".sources_view.")
        || name.starts_with(".netprobe.")
        || name.starts_with(".guard_poll")
        || name.starts_with(".wd_capture.")
        || name.starts_with(".app_labels.apks.")
        || name.starts_with(".app_labels.todo.")
        || name.starts_with(".app_labels.batch.")
        || name.starts_with(".app_labels.sorted.")
        || name.starts_with(".packages_xml.cache.tmp.")
        || name.contains(".tmp.")
        || name.contains(".tmp-")
        || name.ends_with(".tmp")
        || name.ends_with(".part")
        || name.ends_with(".bak")
        || name.contains(".guard.bak.")
    {
        return Some(("temp", 3600));
    }
    None
}

/// r116+r220: 清残留临时文件/目录与无用文件 (旧日志/过期缓存,
/// 见 file_cleanup_class; 保护名单见 file_cleanup_protected)。
/// 只扫自家数据目录顶层, 不递归用户目录。结果落
/// file_cleanup.state + daemon.log, 诊断/自检可见清了多少。
pub fn cleanup_stale_temps(data: &Path) -> usize {
    let mut cleaned = 0usize;
    let (mut n_log, mut n_temp, mut n_cache, mut n_lock, mut bytes) =
        (0usize, 0usize, 0usize, 0usize, 0u64);
    let age_s = |path: &Path| -> i64 {
        std::fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    };
    // r222: 扫旧顶层残留 + lists/run/log 三子目录顶层
    for dir in [data.to_path_buf(), data.join("lists"), data.join("run"), data.join("log")] {
     if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            if dir == data && matches!(name.as_str(), "lists" | "run" | "log") {
                continue;
            }
            // 过期锁目录: 持有者早该结束(慢刷新/标签预热/配置合并/
            // apps 刷新都分钟级), >10min 必是残留, 不清会永久挡功能。
            let is_stale_lock = path.is_dir()
                && (name.ends_with(".lock") || name.ends_with(".lockdir"))
                && age_s(&path) > 600;
            let class = file_cleanup_class(&name);
            let hit = is_stale_lock
                || class
                    .map(|(_, min_age)| !name.contains("lock") && age_s(&path) > min_age)
                    .unwrap_or(false);
            if hit {
                let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let ok = if path.is_dir() {
                    std::fs::remove_dir_all(&path).is_ok()
                } else {
                    std::fs::remove_file(&path).is_ok()
                };
                if ok {
                    cleaned += 1;
                    bytes += size;
                    if is_stale_lock {
                        n_lock += 1;
                    } else {
                        match class.map(|c| c.0) {
                            Some("log") => n_log += 1,
                            Some("cache") => n_cache += 1,
                            _ => n_temp += 1,
                        }
                    }
                }
            }
        }
     }
    }
    // IP 刷新残留锁: pid 已死且锁龄 >600s(与 ipblk_refresh_state 同口径)
    let (_, _, _, stale) = ipblk_refresh_state(data);
    if stale {
        let _ = std::fs::remove_dir_all(data.join("run/ipblk.refresh.lock"));
        let _ = std::fs::remove_file(data.join("run/ipblk.refresh.pid"));
        cleaned += 1;
    }
    // 守护活着时 .daemon_down 是旧残留, 不清面板恒报未运行原因
    let pid: i64 = read_lossy(&data.join("run/daemon.pid"))
        .and_then(|t| t.split_whitespace().next().map(|v| v.parse().unwrap_or(0)))
        .unwrap_or(0);
    if proc_alive(pid) && data.join("run/.daemon_down").exists() {
        let _ = std::fs::remove_file(data.join("run/.daemon_down"));
        cleaned += 1;
    }
    // 云更新已结束时 per-kind 进度对齐终态，不留 download/pct=0
    let cs = parse_kv(&data.join("run/cloud_status.txt"));
    let st = kv_get(&cs, "status");
    if matches!(st, "ok" | "partial" | "fail") {
        for kind in ["block", "allow"] {
            let f = data.join(format!("run/cloud_progress_{kind}.txt"));
            let cur = parse_kv(&f);
            if kv_get(&cur, "phase") == "download" {
                let phase = if st == "fail" { "fail" } else { "done" };
                let pct = if st == "fail" { 0 } else { 100 };
                let _ = crate::util::write_file_atomic(
                    &f,
                    format!("phase={phase}\nkind={kind}\npct={pct}\ngot=0\ntotal=0\nspeed_bps=0\n")
                        .as_bytes(),
                );
                cleaned += 1;
            }
        }
    }
    if cleaned > 0 {
        crate::logf!(
            "file cleanup r222: files={cleaned} bytes={bytes} logs={n_log} temp={n_temp} cache={n_cache} locks={n_lock}"
        );
    }
    let state_path = data.join("run/file_cleanup.state");
    let stale_state = std::fs::metadata(&state_path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs() > 3600)
        .unwrap_or(true);
    if cleaned > 0 || stale_state {
        let body = format!(
            "at={}\ntotal={cleaned}\nbytes={bytes}\nlogs={n_log}\ntemp={n_temp}\ncache={n_cache}\nlocks={n_lock}\n",
            crate::sys::now_unix()
        );
        let _ = crate::util::write_file_atomic(&state_path, body.as_bytes());
    }
    cleaned
}

/// r221 升级存量清扫: 删已删薄壳 + data 无用类 (不看龄, 只留必需)。
/// 配置/名单/用户名单/按应用/AI 学习/统计/活跃日志永不删
/// (file_cleanup_protected 双保险)。返回删掉个数。
pub fn sweep_useless(data: &Path, moddir: &Path) -> usize {
    let mut n = 0usize;
    for w in crate::install::DELETED_WRAPPERS {
        if std::fs::remove_file(moddir.join(w)).is_ok() { n += 1; }
    }
    // data 旧目录残留 (旧版备份/临时/ staging), 整目录删。
    // r222: lists/ 是新布局名单目录, 绝不整删。
    for d in ["old_data", "tmp", "stage"] {
        let p = data.join(d);
        if p.is_dir() && std::fs::remove_dir_all(&p).is_ok() { n += 1; }
    }
    // r222: 扫旧顶层残留 + lists/run/log 三子目录顶层
    for dir in [data.to_path_buf(), data.join("lists"), data.join("run"), data.join("log")] {
     if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if dir == data && matches!(name.as_str(), "lists" | "run" | "log") { continue; }
            if file_cleanup_protected(&name) { continue; }
            let path = e.path();
            let hit = file_cleanup_class(&name).is_some()
                || name.ends_with(".lock.stale") || name.contains(".lock.stale.")
                || name.contains(".old.") || name.contains(".new.")
                || name.starts_with(".diag.") || name.starts_with(".cloud_tmp")
                || name.starts_with(".sources_view.") || name.starts_with(".netprobe.");
            // 活跃锁目录/锁文件不碰 (daemon.lock/config.lock 已保护)。
            if hit && !name.contains("lock") {
                let ok = if path.is_dir() {
                    std::fs::remove_dir_all(&path).is_ok()
                } else {
                    std::fs::remove_file(&path).is_ok()
                };
                if ok { n += 1; }
            }
        }
     }
    }
    if n > 0 {
        crate::logf!("file sweep r222: removed={n} (wrappers+useless data)");
    }
    n
}

/// /proc/net/ipv6_route: 目的前缀全 0 且前缀长 0 = 默认路由。
fn ipv6_default_route() -> bool {
    read_lossy(Path::new("/proc/net/ipv6_route"))
        .map(|t| {
            t.lines().any(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.len() >= 2
                    && f[0].chars().all(|c| c == '0')
                    && f[1] == "00"
            })
        })
        .unwrap_or(false)
}
/// /proc/net/if_inet6: scope 00 = global 地址。
fn ipv6_global_addr_count() -> usize {
    read_lossy(Path::new("/proc/net/if_inet6"))
        .map(|t| {
            t.lines()
                .filter(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    f.len() >= 4 && f[3] == "00"
                })
                .count()
        })
        .unwrap_or(0)
}

/// panel-slow-refresh：Rust 算慢数据落 .status_slow.env（单飞锁）。
pub fn panel_slow_refresh_cmd(_args: &[String]) -> i32 {
    let ctx = Ctx::new();
    let lock = ctx.data.join("run/.status_slow.lock");
    if std::fs::create_dir(&lock).is_err() {
        let age = std::fs::metadata(&lock)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(9999);
        if age < 60 {
            println!("ok busy");
            return 0;
        }
        let _ = std::fs::remove_dir_all(&lock);
        if std::fs::create_dir(&lock).is_err() {
            println!("ok busy");
            return 0;
        }
    }
    cleanup_stale_temps(&ctx.data);
    // BoxProxy 检测（r154 与 daemon/install 同一口径：进程三认
    // + 模式识别 + uid 实时解析，不再自带宽松判定）
    let (bp_present, bp_why) = crate::boxproxy::detect_box_proxy_detail();
    let bp = if bp_present { "present" } else { "absent" };
    let bp_cfg_marks: Vec<u32> = ctx
        .cfgv("PROXY_MARKS", "16777216,33554432,50331648")
        .split(',')
        .filter_map(|v| crate::boxproxy::parse_mark_value(v.trim()))
        .collect();
    let bp_mode_info = crate::boxproxy::detect_proxy_mode(bp_present, &bp_cfg_marks);
    let bp_uids: Vec<i32> = if bp_present {
        let mut uids = vec![0];
        for u in crate::config::resolve_package_uids(&["com.boxproxy.box".to_string()]) {
            if !uids.contains(&u) {
                uids.push(u);
            }
        }
        uids
    } else {
        vec![0]
    };
    let bp_uid = bp_uids
        .iter()
        .copied()
        .filter(|u| *u != 0)
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let bp_eff_marks = crate::boxproxy::effective_marks(&bp_cfg_marks, &bp_mode_info.tproxy_marks);
    // observe 文件统计
    let (mut orows, mut ocols, mut osample) = (0usize, 0usize, String::new());
    if let Some(text) = read_lossy(&ctx.data.join("run/block_observe.tsv")) {
        orows = text.lines().count();
        if let Some(first) = text.lines().next() {
            if !first.is_empty() {
                ocols = first.split('\t').count();
                osample = first.replace('\t', "|").chars().take(120).collect();
            }
        }
    }
    // verdict_fail：守护 --status
    let mut verdict_fail = 0i64;
    let (running, _) = daemon_running(&ctx);
    if running {
        let exe = crate::util::self_exe_string(&(ctx.moddir.join("nora-adblockd")));
        let text = run_cmd(&[&exe, "--status"]);
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("verdict_fail=") {
                verdict_fail = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let backend = {
        let kv = parse_kv(&ctx.data.join("run/ipblk.backend"));
        let b = kv_get(&kv, "backend");
        if b.is_empty() { "unknown".to_string() } else { b.to_string() }
    };
    let (e4, p4, act4) = ipt_live(&ctx, "4");
    let (e6, p6, act6) = ipt_live(&ctx, "6");
    let live_total = if backend == "nft" {
        let apply = parse_kv(&ctx.data.join("run/ipblk.apply"));
        kv_i64(&apply, "applied_total")
    } else {
        e4 + e6
    };
    let list_total = read_lossy(&ctx.data.join("run/ipblock.list"))
        .map(|t| t.lines().filter(|l| l.starts_with('4') || l.starts_with('6')).count())
        .unwrap_or(0);
    let (cm_allow, cm_drop, cm_filter_allow) = connmark_hits_all();
    let body = format!(
        "at={}\nconnmark_allow_hits={}\nconnmark_drop_hits={}\nconnmark_filter_allow_hits={}\nqueue_0_drops={}\nqueue_1_drops={}\nqueue_2_drops={}\nqueue_3_drops={}\nipv6_default_route={}\nipv6_global_addr={}\nboxproxy={}\nproxy_uid={}\nbox_mode={}\nrunning_version_log={}\nobserve_rows={}\nobserve_cols={}\nobserve_sample={}\nverdict_fail={}\nipblk_pkt4={}\nipblk_pkt6={}\nipblk_set_entries={}\nipblk_chain_live4={}\nipblk_chain_live6={}\nipblk_rules4={}\nipblk_rules6={}\nipblk_list_total={}\n",
        now_epoch(),
        cm_allow,
        cm_drop,
        cm_filter_allow,
        queue_drops("0"),
        queue_drops("1"),
        queue_drops("2"),
        queue_drops("3"),
        ipv6_default_route() as u8,
        ipv6_global_addr_count(),
        bp,
        bp_uid,
        bp_mode_info.mode.word(),
        latest_started_version(&ctx),
        orows,
        ocols,
        osample,
        verdict_fail,
        p4,
        p6,
        live_total,
        act4,
        act6,
        rules_state(&ctx, "4", &backend),
        rules_state(&ctx, "6", &backend),
        list_total
    );
    let _ = crate::util::write_file_atomic(&ctx.data.join("run/.status_slow.env"), body.as_bytes());
    // r111: 同步刷新 boxproxy.state（checked=现在），status 两口径
    // 不再一新一旧互相打架。
    crate::boxproxy::write_box_proxy_state_full(
        &ctx.data,
        &crate::boxproxy::BoxState {
            present: bp_present,
            mode: bp_mode_info.mode,
            proxy_uids: bp_uids.clone(),
            marks: bp_eff_marks.clone(),
            evidence: bp_mode_info.evidence.clone(),
            reason: bp_why.to_string(),
        },
    );
    let _ = std::fs::remove_dir_all(&lock);
    println!("ok");
    0
}

// ---------- r115: 档位写入全 Rust 原子一次落盘 ----------
// 旧路径 panel -> adblock.sh set（解析 495KB 脚本）-> 4 次 cfg_set
// （各 grep+sync+mv）-> converge。开机/面板忙时慢且派生键有中间态，
// 面板回读可能看到 IPBLK_MODE=2 而 IPBLOCK_ENABLE 还是 0（后端
// 0 条、像没识别选的 2）。这里四键一次原子写，写完后台收敛。
pub fn config_set_cmd(args: &[String]) -> i32 {
    let (key, val) = match (args.get(0), args.get(1)) {
        (Some(k), Some(v)) => (k.as_str(), v.as_str()),
        _ => {
            eprintln!("error: usage config-set KEY VALUE");
            return 1;
        }
    };
    if !matches!(key, "IPBLK_MODE" | "QUIC_MODE" | "QUIC_FILTER") {
        eprintln!("error: bad key");
        return 1;
    }
    let ctx = Ctx::new();
    let cur = ctx.cfg_raw("IPBLK_MODE");
    let mode: i32 = match (key, val) {
        ("QUIC_FILTER", "0") => 0,
        ("QUIC_FILTER", "1") => {
            if cur == "2" { 2 } else { 1 }
        }
        (_, "0") => 0,
        (_, "1") => 1,
        (_, "2") => 2,
        _ => {
            eprintln!("error: bad value");
            return 1;
        }
    };
    let (qf, ie) = match mode {
        0 => ("0", "0"),
        2 => ("1", "1"),
        _ => ("1", "0"),
    };
    // 夜间手动优先（与 shell set 同口径）：时段内手动改档位，
    // 当晚不再自动切、清定时状态与 NIGHT_SAVED_MODE。
    let night_manual = ctx.cfg_raw("NIGHT_IP_OFF") == "1" && in_night_window(&ctx);
    let cfg_path = ctx.data.join("config");
    let body = read_lossy(&cfg_path).unwrap_or_default();
    let mut updates: Vec<(&str, String)> = vec![
        ("IPBLK_MODE", mode.to_string()),
        ("QUIC_MODE", mode.to_string()),
        ("QUIC_FILTER", qf.to_string()),
        ("IPBLOCK_ENABLE", ie.to_string()),
    ];
    if night_manual {
        updates.push(("NIGHT_SAVED_MODE", String::new()));
    }
    // 保留其余行原样，目标键只留一行（原位或追加），一次原子 mv。
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = String::new();
    for line in body.lines() {
        let k = line.split('=').next().unwrap_or("").trim();
        if let Some((_, v)) = updates.iter().find(|(uk, _)| *uk == k) {
            if seen.insert(updates.iter().find(|(uk, _)| *uk == k).unwrap().0) {
                out.push_str(&format!("{}={}\n", k, v));
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    for (k, v) in &updates {
        if !seen.contains(k) {
            out.push_str(&format!("{}={}\n", k, v));
        }
    }
    if let Err(e) = crate::util::write_file_atomic(&cfg_path, out.as_bytes()) {
        eprintln!("error: save config failed: {}", e);
        return 1;
    }
    if night_manual {
        let _ = std::fs::write(
            ctx.data.join("run/.night_ip.override"),
            format!("manual {}\n", mode),
        );
        let _ = std::fs::remove_file(ctx.data.join("run/.night_ip.state"));
    }
    // 清面板/ipblk 缓存，下轮回读必是新档位（不留 .bak）
    for name in [
        ".panel_core.cache",
        ".panel_tools.cache",
        ".ipblk_status.cache",
        ".ipblk_status.cache.ts",
    ] {
        let _ = std::fs::remove_file(crate::paths::data_path(&ctx.data, name));
    }
    // 后台收敛：mode2 灌 IP 层、mode<2 清链+guard（ipblk 本体）
    spawn_self_detached(&ctx, &["mode-converge", &mode.to_string()]);
    println!("ok");
    0
}

fn in_night_window(ctx: &Ctx) -> bool {
    let parse = |s: &str, d: i64| -> i64 {
        let mut it = s.split(':');
        let h: i64 = it.next().and_then(|x| x.parse().ok()).unwrap_or(d / 60);
        let m: i64 = it.next().and_then(|x| x.parse().ok()).unwrap_or(d % 60);
        h * 60 + m
    };
    let start = parse(&ctx.cfgv("NIGHT_START", "23:00"), 23 * 60);
    let end = parse(&ctx.cfgv("NIGHT_END", "07:00"), 7 * 60);
    let local = now_epoch() + tz_offset_s();
    let mins = local.rem_euclid(86400) / 60;
    if start <= end {
        mins >= start && mins < end
    } else {
        mins >= start || mins < end
    }
}
